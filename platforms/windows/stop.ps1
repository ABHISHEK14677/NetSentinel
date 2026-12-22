<#
.SYNOPSIS
    Stops running NetSentinel server processes on Windows without altering unrelated firewall rules.
#>

$ErrorActionPreference = "SilentlyContinue"
$procs = Get-CimInstance Win32_Process | Where-Object {
    $_.CommandLine -match "netsentinel" -and ($_.Name -match "python|netsentinel")
}

if (-not $procs) {
    Write-Host "[*] No running NetSentinel process found." -ForegroundColor Yellow
    exit 0
}

foreach ($p in $procs) {
    Write-Host "[*] Stopping PID $($p.ProcessId) ($($p.Name))..." -ForegroundColor Cyan
    Stop-Process -Id $p.ProcessId -Force
}
Write-Host "[+] NetSentinel stopped." -ForegroundColor Green
