@echo off
setlocal enabledelayedexpansion

REM NetSentinel Windows x64 Build Wrapper
set SCRIPT_DIR=%~dp0

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build-windows.ps1" %*
if errorlevel 1 (
    echo [ERROR] NetSentinel Windows build failed with exit code %errorlevel%.
    exit /b %errorlevel%
)

echo [OK] NetSentinel Windows build finished successfully.
exit /b 0
