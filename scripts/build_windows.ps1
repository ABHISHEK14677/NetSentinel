# Build Windows GUI (NetSentinel.exe, NetSentinel-Windows-Setup.exe) and standalone CLI (netsentinel-windows-amd64.exe)
[CmdletBinding()]
param(
    [switch]$SkipGui,
    [switch]$SkipCli,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $RootDir

if ($env:OS -ne "Windows_NT") {
    throw "scripts/build_windows.ps1 must be run on Windows."
}

$Python = if (Test-Path ".venv\Scripts\python.exe") {
    (Resolve-Path ".venv\Scripts\python.exe").Path
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    (Get-Command py).Source
} else {
    (Get-Command python -ErrorAction Stop).Source
}

Write-Host "Using Python: $Python" -ForegroundColor Cyan
Write-Host "Installing build dependencies..." -ForegroundColor Cyan
& $Python -m pip install --upgrade pip
& $Python -m pip install -e ".[windows]" pyinstaller

New-Item -ItemType Directory -Force -Path "dist" | Out-Null

# 1. Standalone CLI: dist\netsentinel-windows-amd64.exe
if (-not $SkipCli) {
    Write-Host "Building standalone CLI dist\netsentinel-windows-amd64.exe..." -ForegroundColor Cyan
    & $Python -m PyInstaller --clean --noconfirm packaging\windows\netsentinel-cli.spec
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller CLI build failed." }

    $CliExe = "dist\netsentinel-windows-amd64.exe"
    if (-not (Test-Path $CliExe)) { throw "Expected CLI executable not found: $CliExe" }

    # Smoke test CLI binary in isolated temp directories
    $TmpDir = Join-Path $env:TEMP "netsentinel_cli_smoke_$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null
    $prevEnv = @{
        NETSENTINEL_DATA_DIR = $env:NETSENTINEL_DATA_DIR
        NETSENTINEL_CONFIG_DIR = $env:NETSENTINEL_CONFIG_DIR
        NETSENTINEL_LOGS_DIR = $env:NETSENTINEL_LOGS_DIR
        NETSENTINEL_EVIDENCE_DIR = $env:NETSENTINEL_EVIDENCE_DIR
        NETSENTINEL_UPDATES_DIR = $env:NETSENTINEL_UPDATES_DIR
        NETSENTINEL_DB_PATH = $env:NETSENTINEL_DB_PATH
        NETSENTINEL_FIREWALL_BACKEND = $env:NETSENTINEL_FIREWALL_BACKEND
    }
    try {
        $env:NETSENTINEL_DATA_DIR = Join-Path $TmpDir "data"
        $env:NETSENTINEL_CONFIG_DIR = Join-Path $TmpDir "config"
        $env:NETSENTINEL_LOGS_DIR = Join-Path $TmpDir "logs"
        $env:NETSENTINEL_EVIDENCE_DIR = Join-Path $TmpDir "evidence"
        $env:NETSENTINEL_UPDATES_DIR = Join-Path $TmpDir "updates"
        $env:NETSENTINEL_DB_PATH = Join-Path $TmpDir "data\netsentinel.db"
        $env:NETSENTINEL_FIREWALL_BACKEND = "simulator"

        Write-Host "Smoke testing $CliExe..." -ForegroundColor Cyan
        foreach ($cmd in @(
            @("version", "--json"),
            @("status", "--json"),
            @("health", "--json"),
            @("doctor", "--json"),
            @("audit", "verify", "--json")
        )) {
            & $CliExe @cmd | Out-Host
            if ($LASTEXITCODE -ne 0) { throw "CLI smoke test '$($cmd -join ' ')' failed." }
        }
    } finally {
        foreach ($k in $prevEnv.Keys) {
            if ($null -eq $prevEnv[$k]) {
                Remove-Item "Env:$k" -ErrorAction SilentlyContinue
            } else {
                Set-Item "Env:$k" $prevEnv[$k]
            }
        }
        Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
    }

    $CliHash = (Get-FileHash $CliExe -Algorithm SHA256).Hash.ToLower()
    "$CliHash  netsentinel-windows-amd64.exe" | Out-File -Encoding ascii "dist\netsentinel-windows-amd64.exe.sha256"

    # Package standardized Windows CLI archive: dist\netsentinel-cli-windows-x64.zip
    $CliStage = Join-Path $env:TEMP "netsentinel_cli_win_pkg_$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Force -Path $CliStage | Out-Null
    try {
        Copy-Item $CliExe (Join-Path $CliStage "netsentinel.exe") -Force
        Copy-Item "README.md" (Join-Path $CliStage "README.md") -Force
        Copy-Item "LICENSE" (Join-Path $CliStage "LICENSE") -Force
        $CliZip = "dist\netsentinel-cli-windows-x64.zip"
        if (Test-Path $CliZip) { Remove-Item $CliZip -Force }
        Compress-Archive -Path (Join-Path $CliStage "*") -DestinationPath $CliZip -Force
        $CliZipHash = (Get-FileHash $CliZip -Algorithm SHA256).Hash.ToLower()
        "$CliZipHash  netsentinel-cli-windows-x64.zip" | Out-File -Encoding ascii "dist\netsentinel-cli-windows-x64.zip.sha256"
        Write-Host "Packaged Windows CLI archive: $CliZip" -ForegroundColor Green
    } finally {
        Remove-Item -Recurse -Force $CliStage -ErrorAction SilentlyContinue
    }
}

# 2. Portable GUI: dist\NetSentinel.exe & onedir dist\NetSentinel\NetSentinel.exe
if (-not $SkipGui) {
    $IconPath = "platforms\windows\packaging\assets\netsentinel.ico"
    if (-not (Test-Path $IconPath)) {
        & $Python "platforms\windows\packaging\generate_icon.py"
    }

    Write-Host "Building portable GUI dist\NetSentinel.exe..." -ForegroundColor Cyan
    & $Python -m PyInstaller --clean --noconfirm platforms\windows\packaging\netsentinel-portable.spec
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller portable GUI build failed." }

    $GuiExe = "dist\NetSentinel.exe"
    if (-not (Test-Path $GuiExe)) { throw "Expected portable GUI executable not found: $GuiExe" }

    $GuiHash = (Get-FileHash $GuiExe -Algorithm SHA256).Hash.ToLower()
    "$GuiHash  NetSentinel.exe" | Out-File -Encoding ascii "dist\NetSentinel.exe.sha256"

    if (-not $SkipInstaller) {
        Write-Host "Building onedir GUI for installer..." -ForegroundColor Cyan
        & $Python -m PyInstaller --clean --noconfirm platforms\windows\packaging\netsentinel.spec
        if ($LASTEXITCODE -ne 0) { throw "PyInstaller onedir GUI build failed." }

        $SetupExe = (Resolve-Path "dist").Path + "\NetSentinel-Setup-Windows-x64.exe"
        $Makensis = $null
        $cmdNs = Get-Command makensis -ErrorAction SilentlyContinue
        if ($cmdNs) {
            $Makensis = $cmdNs.Source
        } else {
            foreach ($cand in @(
                "${env:ProgramFiles(x86)}\NSIS\makensis.exe",
                "${env:ProgramFiles}\NSIS\makensis.exe",
                (Join-Path $env:LOCALAPPDATA "Programs\NSIS\makensis.exe")
            )) {
                if (Test-Path $cand) { $Makensis = $cand; break }
            }
        }

        if ($Makensis) {
            Write-Host "Building dist\NetSentinel-Setup-Windows-x64.exe via NSIS ($Makensis)..." -ForegroundColor Cyan
            $SourceDir = (Resolve-Path "dist\NetSentinel").Path
            & $Makensis "/DSOURCE_DIR=$SourceDir" "/DOUTPUT_EXE=$SetupExe" "platforms\windows\packaging\installer.nsi"
            if ($LASTEXITCODE -ne 0) { throw "NSIS installer build failed." }
        } else {
            $Iscc = $null
            $cmdIs = Get-Command iscc -ErrorAction SilentlyContinue
            if ($cmdIs) {
                $Iscc = $cmdIs.Source
            } else {
                foreach ($cand in @(
                    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
                    "C:\Program Files\Inno Setup 6\ISCC.exe",
                    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
                )) {
                    if (Test-Path $cand) { $Iscc = $cand; break }
                }
            }
            if ($Iscc) {
                Write-Host "Building dist\NetSentinel-Setup-Windows-x64.exe via Inno Setup ($Iscc)..." -ForegroundColor Cyan
                & $Iscc "packaging\windows\netsentinel-setup.iss"
                if ($LASTEXITCODE -ne 0) { throw "Inno Setup installer build failed." }
            } else {
                Write-Warning "Neither NSIS (makensis.exe) nor Inno Setup (ISCC.exe) found; skipping NetSentinel-Setup-Windows-x64.exe."
            }
        }

        if (Test-Path $SetupExe) {
            $SetupHash = (Get-FileHash $SetupExe -Algorithm SHA256).Hash.ToLower()
            "$SetupHash  NetSentinel-Setup-Windows-x64.exe" | Out-File -Encoding ascii "dist\NetSentinel-Setup-Windows-x64.exe.sha256"
        }
    }
}

Write-Host "Windows build artifacts in dist\:" -ForegroundColor Green
Get-ChildItem dist -File | Format-Table Name, Length
