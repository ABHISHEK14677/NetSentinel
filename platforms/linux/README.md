# NetSentinel — Linux & Kali Linux Platform Support

This directory contains Linux installation, lifecycle, systemd, and nftables integration scripts.

- `install.sh` — Checks Python 3.10+ and `nftables`, creates `.venv`, and installs NetSentinel.
- `start.sh` — Launches the NetSentinel FastAPI server and dashboard.
- `stop.sh` — Stops running NetSentinel server processes cleanly.
- `firewall.py` — Exports `LinuxNftablesAdapter` (`netsentinel.firewall.linux`).
- `systemd/netsentinel.service` — Optional systemd unit with `CAP_NET_ADMIN` and `CAP_NET_RAW`.

See [docs/LINUX.md](../../docs/LINUX.md) for full Linux/Kali setup and nftables details.
