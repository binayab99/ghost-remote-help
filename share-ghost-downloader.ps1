<#
.SYNOPSIS
Lets Fetchdeck on your phone reach Ghost Downloader on this Windows computer.

.DESCRIPTION
Ghost Downloader only accepts connections from the computer it runs on. This script adds one
Windows port forward (24380 to Ghost Downloader's own port) and one firewall rule for it. The rule
admits the local network and 100.64.0.0/10, which NetBird and Tailscale use, and nothing else.

Every phone still has to be allowed in Ghost Downloader before it can do anything. The connection
itself isn't encrypted, so use it at home or over a VPN, and never forward the port on your router.

Run it again after changing the port in Ghost Downloader. Both changes survive a restart.

.PARAMETER Remove
Takes both changes back.

.EXAMPLE
pwsh -ExecutionPolicy Bypass -File share-ghost-downloader.ps1
#>
param([int]$Port = 24380, [int]$GhostPort = 0, [switch]$Remove)

$ErrorActionPreference = 'Stop'
$rule = 'Ghost Remote'  # The app's old name, kept so that running this again replaces the earlier rule.

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Changing the firewall needs administrator rights. Start PowerShell with "Run as administrator" and try again.' -ForegroundColor Yellow
    exit 1
}

# Draws the same as a QR code, so that nobody has to type it. The window needs about 50 columns.
function Show-Code([string]$Text) {
    if (-not ('FetchdeckCode' -as [type])) { Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Text;

/// A QR code of bytes, versions 1 to 9 with error correction M. true is dark.
public static class FetchdeckCode
{
    // For each version: correction bytes per block, blocks, and the data bytes in the first of them. The last LongBlocks hold one more.
    static readonly int[] Ec = { 10, 16, 26, 18, 24, 16, 18, 22, 22 }, Blocks = { 1, 1, 1, 2, 2, 4, 4, 4, 5 }, Data = { 16, 28, 44, 32, 43, 27, 31, 38, 36 }, LongBlocks = { 0, 0, 0, 0, 0, 0, 0, 2, 2 };

    static int Times(int a, int b)
    {
        int r = 0;
        for (int i = 7; i >= 0; i--) { r = (r << 1) ^ ((r >> 7) * 0x11D); r ^= ((b >> i) & 1) * a; }
        return r;
    }

    static byte[] Correct(byte[] data, int count)
    {
        var divisor = new int[count]; divisor[count - 1] = 1;
        int root = 1;
        for (int i = 0; i < count; i++)
        {
            for (int j = 0; j < count; j++) { divisor[j] = Times(divisor[j], root); if (j + 1 < count) divisor[j] ^= divisor[j + 1]; }
            root = Times(root, 2);
        }
        var rest = new byte[count];
        foreach (byte b in data)
        {
            int factor = b ^ rest[0];
            Array.Copy(rest, 1, rest, 0, count - 1); rest[count - 1] = 0;
            for (int i = 0; i < count; i++) rest[i] ^= (byte)Times(divisor[i], factor);
        }
        return rest;
    }

    public static bool[][] Make(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        int v = 0, room = 0;
        for (; v < 9; v++) { room = Blocks[v] * Data[v] + LongBlocks[v]; if (bytes.Length + 2 <= room) break; }
        if (v == 9) return null;

        // Four bits for the kind, eight for the length, the bytes, and filling.
        var bits = new List<int>();
        Action<int, int> put = (value, count) => { for (int i = count - 1; i >= 0; i--) bits.Add((value >> i) & 1); };
        put(4, 4); put(bytes.Length, 8);
        foreach (byte b in bytes) put(b, 8);
        put(0, 4);
        for (int pad = 0xEC; bits.Count < room * 8; pad ^= 0xEC ^ 0x11) put(pad, 8);
        var all = new byte[room];
        for (int i = 0; i < room * 8; i++) all[i / 8] |= (byte)(bits[i] << (7 - i % 8));

        var parts = new List<byte[]>(); var checks = new List<byte[]>();
        for (int b = 0, at = 0; b < Blocks[v]; b++)
        {
            var part = new byte[Data[v] + (b >= Blocks[v] - LongBlocks[v] ? 1 : 0)];
            Array.Copy(all, at, part, 0, part.Length); at += part.Length;
            parts.Add(part); checks.Add(Correct(part, Ec[v]));
        }
        var stream = new List<byte>();
        for (int i = 0; i <= Data[v]; i++) foreach (var part in parts) if (i < part.Length) stream.Add(part[i]);
        for (int i = 0; i < Ec[v]; i++) foreach (var check in checks) stream.Add(check[i]);

        int version = v + 1, size = version * 4 + 17;
        var dark = new bool[size][]; var isFixed = new bool[size][];
        for (int i = 0; i < size; i++) { dark[i] = new bool[size]; isFixed[i] = new bool[size]; }
        Action<int, int, bool> set = (x, y, on) => { if (x >= 0 && y >= 0 && x < size && y < size) { dark[y][x] = on; isFixed[y][x] = true; } };
        for (int i = 0; i < size; i++) { set(6, i, i % 2 == 0); set(i, 6, i % 2 == 0); }
        foreach (var corner in new[] { new[] { 3, 3 }, new[] { size - 4, 3 }, new[] { 3, size - 4 } })
            for (int dy = -4; dy <= 4; dy++) for (int dx = -4; dx <= 4; dx++) { int d = Math.Max(Math.Abs(dx), Math.Abs(dy)); set(corner[0] + dx, corner[1] + dy, d != 2 && d != 4); }
        if (version > 1)
        {
            int last = size - 7;
            var places = version < 7 ? new[] { 6, last } : new[] { 6, (6 + last) / 2, last };
            foreach (int y in places) foreach (int x in places)
            {
                if ((x == 6 && y == 6) || (x == 6 && y == last) || (x == last && y == 6)) continue;
                for (int dy = -2; dy <= 2; dy++) for (int dx = -2; dx <= 2; dx++) set(x + dx, y + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
            }
        }
        if (version >= 7)
        {
            int rest = version;
            for (int i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >> 11) * 0x1F25);
            int info = version << 12 | rest;
            for (int i = 0; i < 18; i++) { bool on = ((info >> i) & 1) != 0; set(size - 11 + i % 3, i / 3, on); set(i / 3, size - 11 + i % 3, on); }
        }
        // Mask 0, whose five bits with correction M are 00000.
        const int format = 0x5412;
        for (int i = 0; i < 15; i++)
        {
            bool on = ((format >> i) & 1) != 0;
            if (i < 6) set(8, i, on); else if (i < 8) set(8, i + 1, on); else if (i == 8) set(7, 8, on); else set(14 - i, 8, on);
            if (i < 8) set(size - 1 - i, 8, on); else set(8, size - 15 + i, on);
        }
        set(8, size - 8, true);

        int next = 0;
        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (int step = 0; step < size; step++) for (int j = 0; j < 2; j++)
            {
                int x = right - j, y = ((right + 1) & 2) == 0 ? size - 1 - step : step;
                if (isFixed[y][x]) continue;
                bool on = next < stream.Count * 8 && ((stream[next / 8] >> (7 - next % 8)) & 1) != 0;
                next++;
                dark[y][x] = on ^ ((x + y) % 2 == 0);
            }
        }
        return dark;
    }
}
'@ }
    $dark = [FetchdeckCode]::Make($Text)
    if (-not $dark) { return }
    # Two rows in each line, light on black, with the empty edge that cameras look for.
    $size = $dark.Length
    $isLight = { param($x, $y) $x -lt 0 -or $y -lt 0 -or $x -ge $size -or $y -ge $size -or -not $dark[$y][$x] }
    for ($y = -2; $y -lt $size + 2; $y += 2) {
        $line = -join (-2..($size + 1) | ForEach-Object {
            $top = & $isLight $_ $y; $bottom = & $isLight $_ ($y + 1)
            if ($top -and $bottom) { [char]0x2588 } elseif ($top) { [char]0x2580 } elseif ($bottom) { [char]0x2584 } else { ' ' }
        })
        Write-Host "  $line" -ForegroundColor White -BackgroundColor Black
    }
}

function Clear-Share {
    Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$Port 2>&1 | Out-Null
}

if ($Remove) {
    Clear-Share
    Write-Host 'Removed. Phones can no longer reach Ghost Downloader.'
    exit 0
}

if (-not $GhostPort) {
    # Ghost Downloader takes the first of these that is free.
    $running = Get-Process -Name 'Ghost-Downloader-3' -ErrorAction SilentlyContinue
    if ($running) {
        $GhostPort = Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -ErrorAction SilentlyContinue |
            Where-Object { $_.OwningProcess -in $running.Id -and $_.LocalPort -in 14370, 24370, 34370, 44370, 38370 } |
            Select-Object -First 1 -ExpandProperty LocalPort
    }
}
if (-not $GhostPort) {
    Write-Host 'Ghost Downloader is not listening. Start it, turn on Settings > Browser Extension > Enable Browser Extension, then run this again.' -ForegroundColor Yellow
    Write-Host 'If it uses a port of your own choice, add -GhostPort <port>.'
    exit 1
}

Clear-Share
Set-Service iphlpsvc -StartupType Automatic
Start-Service iphlpsvc
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=$Port connectaddress=127.0.0.1 connectport=$GhostPort | Out-Null
if ($LASTEXITCODE) { Write-Host 'Windows refused the port forward.' -ForegroundColor Red; exit 1 }
New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port `
    -RemoteAddress LocalSubnet, '100.64.0.0/10' -Description 'Fetchdeck phone app to Ghost Downloader' | Out-Null

Start-Sleep -Milliseconds 500
$probe = [Net.Sockets.TcpClient]::new()
try { $probe.Connect('127.0.0.1', $Port) }
catch {
    Clear-Share
    Write-Host "Windows did not open port $Port; something may have reserved it. Try -Port 24390, and enter the address with :24390 on the phone." -ForegroundColor Red
    exit 1
}
finally { $probe.Dispose() }

$suffix = if ($Port -eq 24380) { '' } else { ":$Port" }
Write-Host "`nReady. Enter one of these addresses in Fetchdeck:`n" -ForegroundColor Green
# The one that leads to the internet first: that is the network the phone is most likely on.
$way = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 -ExpandProperty InterfaceIndex
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
    Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } | Sort-Object { $_.InterfaceIndex -ne $way })
$addresses | ForEach-Object { '  {0}{1}   ({2})' -f $_.IPAddress, $suffix, $_.InterfaceAlias }
Write-Host "`nOr choose Take a picture of the code in Fetchdeck and take one of this:`n"
$hosts_ = ($addresses | Select-Object -First 4 -ExpandProperty IPAddress) -join ','
Show-Code "fetchdeck:ghost?host=$hosts_&port=$Port"
Write-Host "`nThen allow the pairing request in Ghost Downloader. To undo all this, run the script with -Remove."
