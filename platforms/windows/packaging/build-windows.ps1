<#
.SYNOPSIS
    Automated Windows x64 Build & Installer Pipeline for NetSentinel.
.DESCRIPTION
    1. Validates repository structure
    2. Installs/verifies Python dependencies
    3. Runs pytest verification suite
    4. Generates Windows icon if missing
    5. Builds NetSentinel.exe (onedir) and NetSentinel-Portable-x64.exe (onefile) via PyInstaller
    6. Compiles NetSentinel-Setup-x64.exe via NSIS (makensis)
    7. Generates SHA-256 checksums and verifies all output artifacts
#>

[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipPortable,
    [switch]$InstallDeps
)

$ErrorActionPreference = "Stop"

$WinDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $WinDir "..\..\..")).Path
$DistDir = Join-Path $WinDir "dist"
$BuildDir = Join-Path $WinDir "build"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " NetSentinel Windows x64 Desktop Build Pipeline" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

Push-Location $RepoRoot
try {
    # 1. Validate repository
    $RequiredFiles = @(
        "netsentinel\main.py",
        "netsentinel\desktop\app.py",
        "netsentinel\config\config.py",
        "web\templates\index.html",
        "platforms\windows\packaging\netsentinel.spec",
        "platforms\windows\packaging\installer.nsi"
    )
    foreach ($f in $RequiredFiles) {
        if (-not (Test-Path $f)) {
            throw "Required file missing: $f"
        }
    }
    Write-Host "[1/7] Repository structure validated." -ForegroundColor Green

    # 2. Verify Python & optionally install dependencies
    $PythonExe = (Get-Command python -ErrorAction Stop).Source
    Write-Host "[2/7] Using Python: $PythonExe" -ForegroundColor Green
    if ($InstallDeps) {
        & $PythonExe -m pip install --upgrade pip
        & $PythonExe -m pip install -e ".[windows]" pyinstaller
    }

    # 3. Run automated tests
    if (-not $SkipTests) {
        Write-Host "[3/7] Running pytest test suite..." -ForegroundColor Yellow
        & $PythonExe -m pytest -q
        if ($LASTEXITCODE -ne 0) {
            throw "Pytest suite failed with exit code $LASTEXITCODE"
        }
        Write-Host "[3/7] All tests passed." -ForegroundColor Green
    } else {
        Write-Host "[3/7] Skipping tests (--SkipTests)." -ForegroundColor Yellow
    }

    # 4. Ensure icon exists
    $IconPath = Join-Path $WinDir "assets\netsentinel.ico"
    if (-not (Test-Path $IconPath)) {
        & $PythonExe (Join-Path $WinDir "generate_icon.py")
    }
    Write-Host "[4/7] Application icon ready: $IconPath" -ForegroundColor Green

    # Clean previous build outputs
    if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
    if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

    # 5. Build NetSentinel.exe (onedir) via PyInstaller
    Write-Host "[5/7] Building NetSentinel.exe (onedir)..." -ForegroundColor Yellow
    & $PythonExe -m PyInstaller --noconfirm --clean `
        --distpath $DistDir --workpath $BuildDir `
        (Join-Path $WinDir "netsentinel.spec")
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller onedir build failed." }

    $AppExe = Join-Path $DistDir "NetSentinel\NetSentinel.exe"
    if (-not (Test-Path $AppExe)) { throw "Expected executable not found: $AppExe" }
    Write-Host "[5/7] Built $AppExe" -ForegroundColor Green

    # Optional Portable EXE
    if (-not $SkipPortable) {
        Write-Host "[5b/7] Building NetSentinel-Portable-x64.exe (onefile)..." -ForegroundColor Yellow
        & $PythonExe -m PyInstaller --noconfirm --clean `
            --distpath $DistDir --workpath $BuildDir `
            (Join-Path $WinDir "netsentinel-portable.spec")
        if ($LASTEXITCODE -ne 0) { throw "PyInstaller portable build failed." }
    }

    # 6. Build NSIS Installer
    Write-Host "[6/7] Compiling NSIS installer (NetSentinel-Setup-x64.exe)..." -ForegroundColor Yellow
    $Makensis = $null
    $Cmd = Get-Command makensis -ErrorAction SilentlyContinue
    if ($Cmd) {
        $Makensis = $Cmd.Source
    } elseif (Test-Path "${env:ProgramFiles(x86)}\NSIS\makensis.exe") {
        $Makensis = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    } elseif (Test-Path "${env:ProgramFiles}\NSIS\makensis.exe") {
        $Makensis = "${env:ProgramFiles}\NSIS\makensis.exe"
    }
    if (-not $Makensis) {
        throw "NSIS (makensis.exe) not found. Install NSIS 3.x and ensure makensis is on PATH."
    }

    & $Makensis `
        "/DSOURCE_DIR=$DistDir\NetSentinel" `
        "/DOUTPUT_EXE=$DistDir\NetSentinel-Setup-x64.exe" `
        (Join-Path $WinDir "installer.nsi")
    if ($LASTEXITCODE -ne 0) { throw "NSIS installer build failed." }

    # 7. Verify artifacts & write SHA256SUMS.txt
    Write-Host "[7/7] Verifying artifacts and generating SHA-256 checksums..." -ForegroundColor Yellow
    $Artifacts = @(
        (Join-Path $DistDir "NetSentinel\NetSentinel.exe"),
        (Join-Path $DistDir "NetSentinel-Setup-x64.exe")
    )
    if (-not $SkipPortable) {
        $Artifacts += (Join-Path $DistDir "NetSentinel-Portable-x64.exe")
    }

    $ChecksumLines = @()
    foreach ($art in $Artifacts) {
        if (-not (Test-Path $art)) { throw "Missing artifact: $art" }
        $hash = (Get-FileHash -Path $art -Algorithm SHA256).Hash.ToLower()
        $name = Split-Path -Leaf $art
        $ChecksumLines += "$hash  $name"
        Write-Host "  OK: $name ($hash)" -ForegroundColor Cyan
    }
    $ChecksumLines | Out-File -FilePath (Join-Path $DistDir "SHA256SUMS.txt") -Encoding ascii

    Write-Host "============================================================" -ForegroundColor Green
    Write-Host " Build Complete! Artifacts in: $DistDir" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
}
finally {
    Pop-Location
}
