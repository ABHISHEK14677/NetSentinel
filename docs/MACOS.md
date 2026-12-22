# NetSentinel on macOS

NetSentinel provides full terminal CLI, FastAPI server, web operations dashboard, threat correlation, ML anomaly detection, policy enforcement, and tamper-evident audit logging on **macOS** (Apple Silicon `arm64` and Intel `x86_64`).

## Capabilities & Limitations

- **Supported:** `netsentinel` CLI, `netsentinel serve`, FastAPI REST API, web dashboard, ML risk scoring, SQLite WAL storage, HMAC-SHA256 audit ledger, and native firewall capability inspection (`pfctl` and `/usr/libexec/ApplicationFirewall/socketfilterfw`).
- **Not Linux `nftables`:** macOS does **not** have `nftables`. `MacOSFirewallAdapter` never claims `nftables` support and never disables macOS security controls or Application Firewall settings.
- **Native Enforcement:** Live blocking on macOS uses a scoped `pfctl` anchor (`netsentinel`) and requires `root` (`sudo`) plus explicit opt-in via `NETSENTINEL_MACOS_PF_ENABLE=1`. Without those, enforcement calls fail closed and report the exact capability gap.

## Installation

```bash
./platforms/macos/install.sh
```

Or install directly via Python 3.10+:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Runtime Directories (Packaged / `NETSENTINEL_USE_MACOS_DIRS=1`)

- Configuration: `~/Library/Application Support/NetSentinel/config`
- Database & Evidence: `~/Library/Application Support/NetSentinel/data`
- Logs: `~/Library/Logs/NetSentinel`
- Update Cache: `~/Library/Caches/NetSentinel/updates`

## Standalone Binary Build (macOS Runner)

```bash
bash scripts/build_macos.sh
```

This produces `dist/netsentinel-<version>-macos-<arch>.tar.gz` and its `.sha256` checksum. Code signing and notarization require Apple Developer certificates in CI.
