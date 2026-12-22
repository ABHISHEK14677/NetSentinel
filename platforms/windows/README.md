# NetSentinel — Windows Platform Support

This directory contains Windows 10/11 installation, lifecycle, and Windows Defender Firewall integration scripts.

- `install.ps1` — Checks Windows version, Python 3.10+, NetSecurity module, creates `.venv`, and installs NetSentinel.
- `start.ps1` — Launches the NetSentinel FastAPI server and dashboard.
- `stop.ps1` — Stops running NetSentinel server processes cleanly.
- `firewall.py` — Exports `WindowsDefenderAdapter` (`netsentinel.firewall.windows`).

See [docs/WINDOWS.md](../../docs/WINDOWS.md) for full Windows setup, elevation, and limitations.
