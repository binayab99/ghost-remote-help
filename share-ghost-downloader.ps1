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
Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
    Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } |
    ForEach-Object { '  {0}{1}   ({2})' -f $_.IPAddress, $suffix, $_.InterfaceAlias }
Write-Host "`nThen allow the pairing request in Ghost Downloader. To undo all this, run the script with -Remove."
