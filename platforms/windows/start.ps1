<#
.SYNOPSIS
    Starts NetSentinel on Windows.
#>

param(
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $RepoRoot

$venvCli = Join-Path $RepoRoot ".venv\Scripts\netsentinel.exe"
if (Test-Path $venvCli) {
    Write-Host "[*] Starting NetSentinel on http://${BindHost}:${Port}..." -ForegroundColor Cyan
    & $venvCli serve --host $BindHost --port $Port
} else {
    Write-Host "[*] .venv not found; launching with system python..." -ForegroundColor Yellow
    python -m cli.main serve --host $BindHost --port $Port
}
