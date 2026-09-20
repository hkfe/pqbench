<#
.SYNOPSIS
    Expose a port served inside WSL2 to the rest of the network.

.DESCRIPTION
    A Windows PC reaches a WSL2 server at http://127.0.0.1:PORT with no setup:
    WSL2 forwards localhost automatically. OTHER devices cannot, because WSL2
    sits behind a NAT on a private Hyper-V network. This script bridges that
    gap: it points a Windows port-proxy at the current WSL2 address and opens
    the Windows firewall for the port.

    The WSL2 address changes whenever WSL restarts, so re-run this after a
    reboot or a `wsl --shutdown`.

    Start the server inside WSL bound to all interfaces first:
        pqbench watch --host 0.0.0.0 --port 8787

    Then, in a Windows PowerShell running AS ADMINISTRATOR:
        powershell -ExecutionPolicy Bypass -File \\wsl.localhost\Ubuntu\home\heliosfr\pqbench\scripts\wsl-expose.ps1

.PARAMETER Port
    TCP port to forward. Default 8787 (the pqbench watch default).

.PARAMETER Remove
    Tear down the port-proxy entry and the firewall rule instead of creating them.

.EXAMPLE
    .\wsl-expose.ps1
    .\wsl-expose.ps1 -Port 9000
    .\wsl-expose.ps1 -Remove
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8787,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$ruleName = "pqbench watch $Port"

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "This script changes the port-proxy table and the firewall, so it must run in an elevated PowerShell (Run as administrator)."
    }
}

function Get-WslAddress {
    # `hostname -I` lists the distro's addresses; the first is the eth0 address
    # the Hyper-V switch assigned.
    $raw = (wsl.exe -- hostname -I 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($raw)) {
        throw "Could not ask WSL for its address. Is the distro running? Try: wsl -- hostname -I"
    }
    $address = ($raw -split '\s+' | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1)
    if (-not $address) { throw "WSL returned no IPv4 address: '$raw'" }
    return $address
}

Assert-Administrator

if ($Remove) {
    netsh interface portproxy delete v4tov4 listenport=$Port listenaddress=0.0.0.0 | Out-Null
    Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Host "Removed the port-proxy entry and firewall rule for port $Port." -ForegroundColor Green
    netsh interface portproxy show v4tov4
    return
}

$wslAddress = Get-WslAddress
Write-Host "WSL2 address: $wslAddress" -ForegroundColor Cyan

# Replace any stale entry (the WSL address changes across restarts).
netsh interface portproxy delete v4tov4 listenport=$Port listenaddress=0.0.0.0 2>$null | Out-Null
netsh interface portproxy add v4tov4 listenport=$Port listenaddress=0.0.0.0 connectport=$Port connectaddress=$wslAddress | Out-Null

if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort $Port -Profile Private | Out-Null
    Write-Host "Added firewall rule '$ruleName' (private networks only)." -ForegroundColor Green
} else {
    Write-Host "Firewall rule '$ruleName' already exists." -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "Reachable at:" -ForegroundColor Green
Write-Host "  http://127.0.0.1:$Port            (this PC)"
Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object {
        $_.IPAddress -notlike '127.*' -and
        $_.InterfaceAlias -notlike '*WSL*' -and
        $_.InterfaceAlias -notlike '*Default Switch*' -and
        $_.InterfaceAlias -notlike '*Loopback*'
    } |
    ForEach-Object { "  http://{0}:{1}  ({2})" -f $_.IPAddress, $Port, $_.InterfaceAlias }
Write-Host ""
Write-Host "The server must be bound to all interfaces inside WSL:" -ForegroundColor Yellow
Write-Host "  pqbench watch --host 0.0.0.0 --port $Port"
Write-Host "Its JSON API is unauthenticated (read-only). Re-run this script after a WSL restart."
