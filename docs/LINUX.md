# NetSentinel on Linux & Kali Linux

## Prerequisites

- Linux (Kali Linux, Debian, Ubuntu, or compatible distribution)
- Python 3.10+
- `nftables` (`sudo apt install nftables`)
- Root privileges or `CAP_NET_ADMIN` + `CAP_NET_RAW` for live nftables enforcement and packet capture

## Installation

```bash
./platforms/linux/install.sh
```

Or manually:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running

```bash
./platforms/linux/start.sh
# Or via CLI:
netsentinel serve
```

Stop the server:

```bash
./platforms/linux/stop.sh
```

## Optional systemd Service

1. Copy the repository to `/opt/netsentinel` and run `./platforms/linux/install.sh`.
2. Install the unit file:
   ```bash
   sudo cp platforms/linux/systemd/netsentinel.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now netsentinel
   ```

## Firewall Adapter Behavior

- Manages only the dedicated `inet netsentinel` table (`netsentinel_input`, `netsentinel_forward`, `netsentinel_output`, `blocked_ipv4`, `blocked_outbound_ipv4`, `ratelimit_ipv4`).
- Never flushes or modifies existing system tables.
- Verifies rule presence via `nft list set inet netsentinel <set>`.
- Uses explicit argument arrays (`subprocess.run(["nft", ...])`) without shell interpolation.
