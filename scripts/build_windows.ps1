# Build NetSentinel.exe and NetSentinel-Setup.exe on Windows
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $RootDir

if ($env:OS -ne "Windows_NT") {
    throw "scripts/build_windows.ps1 must be run on Windows."
}

$Python = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }

Write-Host "Installing build dependencies..." -ForegroundColor Cyan
& $Python -m pip install --upgrade pip
& $Python -m pip install -e . pyinstaller

Write-Host "Building standalone NetSentinel.exe via PyInstaller..." -ForegroundColor Cyan
pyinstaller --clean --noconfirm packaging\windows\netsentinel-cli.spec

if (-not (Test-Path "dist\NetSentinel.exe")) {
    throw "PyInstaller build failed: dist\NetSentinel.exe not found."
}

# Smoke test portable executable
& "dist\NetSentinel.exe" version --json | Out-Host

# Generate SHA-256 checksum for NetSentinel.exe
$ExeHash = (Get-FileHash "dist\NetSentinel.exe" -Algorithm SHA256).Hash.ToLower()
"$ExeHash  NetSentinel.exe" | Out-File -Encoding ascii "dist\NetSentinel.exe.sha256"

# Build NetSentinel-Setup.exe if Inno Setup (ISCC.exe) is installed
$Iscc = Get-Command iscc -ErrorAction SilentlyContinue
if (-not $Iscc -and (Test-Path "C:\Program Files (x86)\Inno Setup 6\ISCC.exe")) {
    $Iscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
}
if ($Iscc) {
    Write-Host "Building NetSentinel-Setup.exe via Inno Setup..." -ForegroundColor Cyan
    & $Iscc packaging\windows\netsentinel-setup.iss
    if (Test-Path "dist\NetSentinel-Setup.exe") {
        $SetupHash = (Get-FileHash "dist\NetSentinel-Setup.exe" -Algorithm SHA256).Hash.ToLower()
        "$SetupHash  NetSentinel-Setup.exe" | Out-File -Encoding ascii "dist\NetSentinel-Setup.exe.sha256"
    }
} else {
    Write-Warning "Inno Setup (ISCC.exe) not found; skipping NetSentinel-Setup.exe build."
}

Write-Host "Windows build artifacts in dist\:" -ForegroundColor Green
Get-ChildItem dist | Format-Table Name, Length
