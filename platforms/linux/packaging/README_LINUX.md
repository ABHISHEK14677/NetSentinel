# NetSentinel Linux Software & Packaging

This directory contains everything needed to build and distribute **NetSentinel** as native Linux software (analogous to Windows `.exe` and `.msi`/NSIS installers).

## Build Artifacts

Running `./linux/build-linux.sh` produces:

1. **Standalone ELF Executable** (`dist/netsentinel-standalone`)
   - Single-file native Linux binary (the direct Linux equivalent of a standalone `.exe`).
   - Run directly: `./dist/netsentinel-standalone`
   - Portable mode (stores DB/config/logs beside binary): `./dist/netsentinel-standalone --portable`
   - Headless server mode: `./dist/netsentinel-standalone --headless --port 8000`

2. **Debian / Ubuntu / Kali `.deb` Installer** (`dist/netsentinel_14.0.0_amd64.deb`)
   - Installs the application to `/opt/netsentinel/`
   - Exposes `/usr/bin/netsentinel` in `PATH`
   - Registers `/usr/share/applications/netsentinel.desktop` + hicolor icons so NetSentinel appears in your Desktop Application Menu
   - Installs `netsentinel.service` for optional `systemd` background operation
   - Install with:
     ```bash
     sudo dpkg -i dist/netsentinel_14.0.0_amd64.deb
     ```
   - Uninstall with:
     ```bash
     sudo apt remove netsentinel
     ```

3. **Portable `.tar.gz` Bundle** (`dist/netsentinel-14.0.0-linux-amd64-portable.tar.gz`)
   - Extract anywhere and run `./run-portable.sh`. All data is stored locally in `data/`.

## Data & Configuration Paths

When running as an installed Linux application, NetSentinel follows the XDG Base Directory specification:
- Config: `~/.config/netsentinel/settings.json`
- Database & ML models: `~/.local/share/netsentinel/`
- Evidence / PCAPs: `~/.local/share/netsentinel/evidence/`
- Logs: `~/.local/state/netsentinel/logs/`
