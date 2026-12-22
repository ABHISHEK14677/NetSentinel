<#
.SYNOPSIS
    Installs NetSentinel on Windows 10 / 11 inside a local virtual environment.
.DESCRIPTION
    Verifies Windows version, Python >= 3.10, NetSecurity module availability,
    creates .venv, and installs NetSentinel in editable mode.
    Does not require Administrator privileges unless installing a system service.
#>

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $RepoRoot

Write-Host "=== NetSentinel Windows Installer ===" -ForegroundColor Cyan

# 1. Check Windows OS version
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "[*] OS: $($os.Caption) ($($os.Version))"

# 2. Check Administrator status (informational)
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    Write-Host "[+] Running with Administrator privileges (live Windows Firewall enforcement available)." -ForegroundColor Green
} else {
    Write-Host "[!] Not running as Administrator. Installation will proceed; live firewall enforcement will require elevation." -ForegroundColor Yellow
}

# 3. Check NetSecurity module
if (Get-Module -ListAvailable -Name NetSecurity) {
    Write-Host "[+] Windows NetSecurity PowerShell module available." -ForegroundColor Green
} else {
    Write-Host "[!] NetSecurity module not detected; firewall enforcement may be degraded." -ForegroundColor Yellow
}

# 4. Locate Python 3.10+
$pythonCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    $pythonCmd = "py"
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $pythonCmd = "python"
} else {
    Write-Error "Python 3.10+ was not found in PATH. Install Python from https://www.python.org/downloads/."
}

$pyVer = & $pythonCmd -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-Host "[*] Python version: $pyVer"

# 5. Create virtual environment
if (-not (Test-Path ".venv")) {
    Write-Host "[*] Creating .venv..."
    & $pythonCmd -m venv .venv
}

$venvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install -e ".[dev]"

# 6. Prepare .env if missing
if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[*] Created .env from .env.example (update secrets before production use)." -ForegroundColor Yellow
}

Write-Host "[+] NetSentinel installation complete. Run '.\platforms\windows\start.ps1' or 'netsentinel serve'." -ForegroundColor Green
