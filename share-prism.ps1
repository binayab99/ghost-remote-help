<#
.SYNOPSIS
Lets Fetchdeck on your phone reach Prism Download Manager on this Windows computer.

.DESCRIPTION
Prism only accepts connections from the computer it runs on, on a port and with a key that change
every time it starts. This script installs a small helper that passes the phone's requests on:

- it is compiled here, from the source at the end of this script, with the compiler that is part of Windows
- it runs without a window, as you and not as administrator, and starts when you sign in
- it asks for the code this script prints, and only passes on what Fetchdeck uses: listing, adding,
  pausing, resuming and taking downloads off the list, the speed limit, starting and stopping queues, and statistics
- a firewall rule admits the local network and 100.64.0.0/10, which NetBird and Tailscale use, and nothing else

The connection itself isn't encrypted, so use it at home or over a VPN, and never forward the port
on your router.

.PARAMETER NewCode
Makes a new code. Every phone has to enter it again.

.PARAMETER PrismData
Prism's data folder, if it isn't the usual one. The portable version keeps it in "data", next to prism.exe.

.PARAMETER Remove
Takes everything back.

.EXAMPLE
pwsh -ExecutionPolicy Bypass -File share-prism.ps1
#>
param([int]$Port = 24381, [string]$PrismData = '', [switch]$NewCode, [switch]$Remove)

$ErrorActionPreference = 'Stop'
$name = 'Fetchdeck helper for Prism'

function Build-Helper([string]$Target) {
    $source = [IO.Path]::ChangeExtension($Target, '.cs')
    [IO.File]::WriteAllText($source, $helper)
    $compiler = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path $compiler)) { $compiler = Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
    if (-not (Test-Path $compiler)) { throw 'The .NET Framework compiler that comes with Windows is missing.' }
    $output = & $compiler /nologo /target:winexe /optimize+ /r:System.Web.Extensions.dll "/out:$Target" $source
    if ($LASTEXITCODE) { throw "The helper could not be compiled: $output" }
}

function New-Code {
    $letters = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $bytes = New-Object byte[] 16
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    -join ($bytes | ForEach-Object { $letters[$_ % 32] })
}

$helper = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

/// Passes Fetchdeck's requests on to Prism, which listens on this computer only.
static class Helper
{
    const int MaxHeader = 8 * 1024, MaxBody = 1024 * 1024;
    static readonly HashSet<string> Allowed = new HashSet<string> { "info", "list", "add", "pause", "resume", "remove", "limit", "queues", "queue", "stats" };
    static readonly string[] Schemes = { "http://", "https://", "ftp://", "ftps://", "magnet:" };
    static readonly SemaphoreSlim Slots = new SemaphoreSlim(24);
    static string code, ipcFile;

    class Problem : Exception
    {
        public readonly int Status; public readonly string Code;
        public Problem(int status, string code, string message) : base(message) { Status = status; Code = code; }
    }

    static int Main()
    {
        var settings = new Dictionary<string, string>();
        foreach (var line in File.ReadAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "helper.conf")))
        {
            int at = line.IndexOf('=');
            if (at > 0) settings[line.Substring(0, at).Trim()] = line.Substring(at + 1).Trim();
        }
        code = settings["code"];
        if (code.Length < 16) return 2;
        string data = settings.ContainsKey("data") ? settings["data"] : "";
        if (data == "") data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Prism");
        ipcFile = Path.Combine(data, "ipc.json");
        var address = settings.ContainsKey("listen") ? IPAddress.Parse(settings["listen"]) : IPAddress.Any;
        ServicePointManager.DefaultConnectionLimit = 32;
        ServicePointManager.Expect100Continue = false;
        ThreadPool.SetMinThreads(16, 16);

        var listener = new TcpListener(address, int.Parse(settings["port"]));
        listener.Start();
        while (true)
        {
            TcpClient client;
            try { client = listener.AcceptTcpClient(); }
            catch (SocketException) { Thread.Sleep(200); continue; }
            if (!Slots.Wait(0)) { client.Close(); continue; }
            ThreadPool.QueueUserWorkItem(delegate { try { Serve(client); } catch { } finally { client.Close(); Slots.Release(); } });
        }
    }

    static void Serve(TcpClient client)
    {
        client.ReceiveTimeout = 10000; client.SendTimeout = 20000; client.NoDelay = true;
        var stream = client.GetStream();
        byte[] answer; int status = 200;
        try { answer = Pass(Read(stream)); }
        catch (Problem e)
        {
            status = e.Status;
            answer = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(new { ok = false, error = new { code = e.Code, message = e.Message } }));
        }
        var head = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + " " + (status == 200 ? "OK" : "Error") +
            "\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + answer.Length + "\r\n\r\n");
        stream.Write(head, 0, head.Length);
        stream.Write(answer, 0, answer.Length);
        client.Client.Shutdown(SocketShutdown.Send);
    }

    static Problem Bad(string message) { return new Problem(400, "bad_request", message); }

    /// The body of an allowed request. Nothing is looked at before the code is known to be right.
    static byte[] Read(Stream stream)
    {
        // Nobody gets to hold a connection open by sending one byte at a time.
        var until = DateTime.UtcNow.AddSeconds(20);
        var head = new MemoryStream();
        var one = new byte[1];
        int ends = 0;
        while (ends < 4)
        {
            if (head.Length > MaxHeader || DateTime.UtcNow > until || stream.Read(one, 0, 1) == 0) throw Bad("not a request");
            head.WriteByte(one[0]);
            ends = one[0] == (ends % 2 == 0 ? '\r' : '\n') ? ends + 1 : (one[0] == '\r' ? 1 : 0);
        }
        var lines = Encoding.ASCII.GetString(head.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.None);
        string given = ""; int length = -1;
        for (int i = 1; i < lines.Length; i++)
        {
            int at = lines[i].IndexOf(':');
            if (at < 1) continue;
            string value = lines[i].Substring(at + 1).Trim();
            switch (lines[i].Substring(0, at).ToLowerInvariant())
            {
                case "authorization": if (value.StartsWith("Bearer ")) given = value.Substring(7).Trim(); break;
                case "content-length": if (!int.TryParse(value, out length)) length = -1; break;
            }
        }
        if (!Same(given, code)) { Thread.Sleep(300); throw new Problem(401, "unauthorized", "wrong code"); }
        if (!lines[0].StartsWith("POST /v1/control ")) throw new Problem(404, "not_found", "nothing here");
        if (length < 0 || length > MaxBody) throw Bad("the request is too long");
        var body = new byte[length];
        for (int got = 0; got < length; )
        {
            int n = DateTime.UtcNow > until ? 0 : stream.Read(body, got, length - got);
            if (n == 0) throw Bad("the request ended early");
            got += n;
        }
        return body;
    }

    static bool Same(string a, string b)
    {
        int different = a.Length ^ b.Length;
        for (int i = 0; i < a.Length && i < b.Length; i++) different |= a[i] ^ b[i];
        return different == 0;
    }

    static byte[] Pass(byte[] body)
    {
        var json = new JavaScriptSerializer { MaxJsonLength = MaxBody };
        Dictionary<string, object> request;
        try { request = json.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(body)); }
        catch (ArgumentException) { request = null; }
        catch (InvalidOperationException) { request = null; }
        object value;
        string type = request != null && request.TryGetValue("type", out value) ? value as string : null;
        if (type == null || !Allowed.Contains(type)) throw Bad("Fetchdeck's helper doesn't pass that on");
        if (type == "add")
        {
            // Prism would also open files on this computer; a phone has no business with those.
            string url = request.TryGetValue("url", out value) ? value as string : null;
            url = url == null ? "" : url.Trim();
            if (request.ContainsKey("urls") || !Array.Exists(Schemes, s => url.StartsWith(s, StringComparison.OrdinalIgnoreCase)))
                throw Bad("Prism takes http, https, ftp and magnet links");
        }
        // Written out again, so Prism reads exactly what was checked.
        return Ask(Encoding.UTF8.GetBytes(json.Serialize(request)), type == "add" ? 155000 : 20000);
    }

    static byte[] Ask(byte[] body, int timeout)
    {
        var offline = new Problem(503, "offline", "Prism isn't running on the computer");
        int port; string token; bool proves;
        try
        {
            string text;
            using (var file = new FileStream(ipcFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(file, Encoding.UTF8)) text = reader.ReadToEnd();
            var info = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(text);
            port = Convert.ToInt32(info["port"]); token = (string)info["token"];
            proves = info.ContainsKey("challenge") && Equals(info["challenge"], true);
        }
        catch (Exception) { throw offline; }
        string home = "http://127.0.0.1:" + port + "/v1/";
        try
        {
            // The file outlives a Prism that crashed, and another program may have its port by now.
            // So Prism first shows that it knows the token, before it is sent.
            if (proves)
            {
                var random = new byte[32];
                using (var source = RandomNumberGenerator.Create()) source.GetBytes(random);
                string challenge = Hex(random), proof;
                var health = Request(home + "health", 3000);
                health.Headers["x-prism-challenge"] = challenge;
                using (var response = health.GetResponse())
                {
                    var said = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(All(response)));
                    proof = said.ContainsKey("proof") ? said["proof"] as string : null;
                }
                using (var mac = new HMACSHA256(Encoding.UTF8.GetBytes(token)))
                    if (proof == null || !Same(proof, Hex(mac.ComputeHash(Encoding.UTF8.GetBytes("prism-ipc-health-v1:" + challenge))))) throw offline;
            }
            var request = Request(home + "control", timeout);
            request.Method = "POST"; request.ContentType = "application/json"; request.ContentLength = body.Length;
            request.Headers["Authorization"] = "Bearer " + token;
            using (var stream = request.GetRequestStream()) stream.Write(body, 0, body.Length);
            using (var response = request.GetResponse()) return All(response);
        }
        catch (WebException e)
        {
            var response = e.Response as HttpWebResponse;
            if (response != null && response.StatusCode == HttpStatusCode.NotFound) throw new Problem(502, "outdated", "This version of Prism can't be controlled yet. Update Prism.");
            if (e.Status == WebExceptionStatus.Timeout) throw new Problem(504, "timeout", "Prism didn't answer in time");
            throw offline;
        }
        catch (ArgumentException) { throw offline; }
        catch (IOException) { throw offline; }
    }

    static HttpWebRequest Request(string url, int timeout)
    {
        var request = (HttpWebRequest)WebRequest.Create(url);
        request.Proxy = null; request.AllowAutoRedirect = false; request.Timeout = timeout; request.ReadWriteTimeout = timeout;
        return request;
    }

    static byte[] All(WebResponse response)
    {
        using (var stream = response.GetResponseStream())
        using (var copy = new MemoryStream()) { stream.CopyTo(copy); return copy.ToArray(); }
    }

    static string Hex(byte[] data)
    {
        var text = new StringBuilder(data.Length * 2);
        foreach (byte b in data) text.Append(b.ToString("x2"));
        return text.ToString();
    }
}
'@

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Changing the firewall needs administrator rights. Start PowerShell with "Run as administrator" and try again.' -ForegroundColor Yellow
    exit 1
}

# Prism belongs to whoever is signed in, who may not be the administrator running this.
$desktop = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" |
    Where-Object SessionId -eq ([Diagnostics.Process]::GetCurrentProcess().SessionId) | Select-Object -First 1
$sid = if ($desktop) { (Invoke-CimMethod -InputObject $desktop -MethodName GetOwnerSid).Sid }
if (-not $sid) { $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$account = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value
$home_ = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid").ProfileImagePath
$folder = Join-Path $home_ 'AppData\Local\Fetchdeck'
$exe = Join-Path $folder 'fetchdeck-prism-helper.exe'
$conf = Join-Path $folder 'helper.conf'

function Clear-Share {
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
    Get-Process -Name 'fetchdeck-prism-helper' -ErrorAction SilentlyContinue | Where-Object Path -eq $exe | ForEach-Object {
        Stop-Process -Id $_.Id -Force
        $_.WaitForExit(5000) | Out-Null
    }
}

if ($Remove) {
    Clear-Share
    foreach ($file in $exe, [IO.Path]::ChangeExtension($exe, '.cs'), $conf) { if (Test-Path $file) { Remove-Item $file -Force } }
    if ((Test-Path $folder) -and -not (Get-ChildItem $folder -Force)) { Remove-Item $folder }
    Write-Host 'Removed. Phones can no longer reach Prism.'
    exit 0
}

$code = ''
if (-not $NewCode -and (Test-Path $conf)) {
    $code = Get-Content $conf | Where-Object { $_ -like 'code=*' } | Select-Object -First 1 | ForEach-Object { $_.Substring(5) }
}
if ($code -notmatch '^[A-Z2-9]{16}$') { $code = New-Code }

Clear-Share
New-Item -ItemType Directory -Force $folder | Out-Null
Build-Helper $exe
if ($PrismData) { $PrismData = (Resolve-Path $PrismData).ProviderPath }
[IO.File]::WriteAllLines($conf, [string[]]("port=$Port", "code=$code", "data=$PrismData"))

New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -Program $exe `
    -RemoteAddress LocalSubnet, '100.64.0.0/10' -Description 'Fetchdeck phone app to Prism' | Out-Null
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $name -Description 'Lets the Fetchdeck phone app reach Prism. Remove it with share-prism.ps1 -Remove.' `
    -Action (New-ScheduledTaskAction -Execute $exe) -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $account) `
    -Principal (New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited) -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $name

# Ask it something, the way the phone will.
$answer = $null
foreach ($try in 1..20) {
    Start-Sleep -Milliseconds 500
    $client = New-Object Net.WebClient
    $client.Proxy = $null
    $client.Headers['Authorization'] = "Bearer $code"
    try { $answer = $client.UploadString("http://127.0.0.1:$Port/v1/control", '{"type":"info"}') | ConvertFrom-Json; break }
    catch {
        $web = $_.Exception
        while ($web -and $web -isnot [Net.WebException]) { $web = $web.InnerException }
        if ($web -and $web.Response) { $answer = 'offline'; break }
    }
    finally { $client.Dispose() }
}
if (-not $answer) {
    Clear-Share
    Write-Host "The helper did not start on port $Port; something else may be using it. Try -Port 24391, and enter the address with :24391 on the phone." -ForegroundColor Red
    exit 1
}

$suffix = if ($Port -eq 24381) { '' } else { ":$Port" }
Write-Host "`nReady. In Fetchdeck, choose Prism and enter one of these addresses:`n" -ForegroundColor Green
Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
    Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } |
    ForEach-Object { '  {0}{1}   ({2})' -f $_.IPAddress, $suffix, $_.InterfaceAlias }
Write-Host "`nand this code:`n"
Write-Host ('  ' + ($code -replace '(.{4})(?=.)', '$1-')) -ForegroundColor Cyan
if ($answer -is [string]) { Write-Host "`nPrism isn't running now. Start it before you connect." -ForegroundColor Yellow }
if ($answer -is [string] -or -not $answer.enabled) {
    Write-Host "`nIn Prism, turn on Settings > MCP & CLI > Let AI agents and scripts use Prism. Without it Prism refuses the phone." -ForegroundColor Yellow
}
Write-Host "`nKeep the code to yourself. To undo all this, run the script with -Remove."
