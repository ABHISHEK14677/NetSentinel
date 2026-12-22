# NetSentinel for Windows 10 / 11 (x64)

## Overview
NetSentinel runs as a native Windows desktop application (`NetSentinel.exe`) with:
- Embedded FastAPI + Uvicorn local security engine (`127.0.0.1`, automatic free-port selection)
- Native desktop window (Edge WebView2 via `pywebview`, with automatic Edge `--app` fallback)
- Native Windows Defender Firewall enforcement (`netsh advfirewall`) with safe unprivileged simulation mode
- Persistent user configuration in `%APPDATA%\NetSentinel\settings.json`
- Persistent SQLite WAL database, ML models, evidence, and logs in `%LOCALAPPDATA%\NetSentinel\`
- Portable mode (`NetSentinel-Portable-x64.exe` or `--portable` flag) storing data beside the executable
- SHA-256 verified auto-update staging (`desktop/updater.py`)

## Build Environment Requirements (Windows)
- **OS**: Windows 10 64-bit or Windows 11 64-bit
- **Python**: Python 3.11+ (64-bit) on `PATH`
- **NSIS**: NSIS 3.x (`makensis.exe` on `PATH` or installed in `C:\Program Files (x86)\NSIS`)
- **Optional (Live Packet Capture)**: [Npcap](https://npcap.com/) installed in WinPcap API-compatible mode

## Building from Source
1. Install Python dependencies:
   ```powershell
   python -m pip install -r requirements-windows.txt
   ```
2. Run the automated build script:
   ```powershell
   .\windows\build-windows.bat
   ```
   Or with PowerShell directly:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\windows\build-windows.ps1
   ```
3. Generated artifacts in `windows\dist\`:
   - `NetSentinel-Setup-x64.exe` — Full Windows installer (Program Files, Start Menu, Desktop shortcut, Uninstaller)
   - `NetSentinel-Portable-x64.exe` — Standalone portable executable
   - `NetSentinel\NetSentinel.exe` — Unpacked application binary & supporting files
   - `SHA256SUMS.txt` — SHA-256 verification digests

## Installation & Upgrades
- Double-click `NetSentinel-Setup-x64.exe` to install.
- Upgrades preserve all existing SQLite databases, audit ledgers, and user settings in `%APPDATA%\NetSentinel` and `%LOCALAPPDATA%\NetSentinel`.
- Running as **Administrator** enables live Windows Defender Firewall (`netsh`) rule enforcement; standard user mode operates safely with simulated firewall state.
