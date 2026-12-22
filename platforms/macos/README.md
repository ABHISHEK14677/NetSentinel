# NetSentinel — macOS Platform Guide

NetSentinel supports macOS (Apple Silicon `arm64` and Intel `x86_64`) for:

- Cross-platform terminal CLI (`netsentinel`)
- FastAPI server & web operations dashboard
- Threat ingestion, ML anomaly detection, risk scoring, and correlation
- Protection policy engine (`MONITOR_ONLY`, `ASSISTED_PROTECTION`, `AUTOMATIC_TEMPORARY`, `STRICT_PREVENTION`)
- HMAC-SHA256 tamper-evident audit ledger and SQLite storage
- Native macOS firewall capability inspection (`pfctl` and `ApplicationFirewall`)

> **Important:** macOS does **not** have Linux `nftables`. Native packet-filter enforcement on macOS uses `MacOSFirewallAdapter` (`pfctl` anchor `netsentinel`) and requires `root` (`sudo`) plus explicit opt-in (`NETSENTINEL_MACOS_PF_ENABLE=1`).

## Quick Start

```bash
./platforms/macos/install.sh
./platforms/macos/start.sh
```

See [docs/MACOS.md](../../docs/MACOS.md) for architecture support, data directories, and `pf` anchor setup.
