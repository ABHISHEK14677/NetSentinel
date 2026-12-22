# NetSentinel

**NetSentinel** is a cross-platform, policy-controlled Network Intrusion Detection and Prevention System (NIDS/NIPS) with one shared Python backend, detection/ML engine, FastAPI web dashboard, and terminal CLI, paired with OS-specific firewall adapters for **Linux (`nftables`)** and **Windows (`Windows Defender Firewall`)**.

---

## 1. Overview & Value Proposition

Rather than maintaining separate codebases for Linux, Windows, and CLI usage, NetSentinel keeps **one shared core (`netsentinel/`)** for threat detection, correlation, risk scoring, policy enforcement, audit logging, and API/dashboard delivery, while isolating OS-specific firewall enforcement behind a typed `FirewallAdapter` interface (`netsentinel/firewall/`).

## 2. Features & Architecture

- **Multi-Factor Detection & Correlation**: Port scans, brute-force attempts, DoS rate anomalies, suspicious DNS, malware C2, data exfiltration, threat intelligence matching, and Isolation Forest ML anomaly detection.
- **Calibrated Risk Scoring**: 0–100 scoring across Informational, Low, Medium, High, and Critical bands with AI-anomaly safeguards.
- **Four Protection Modes**: `MONITOR_ONLY`, `ASSISTED_PROTECTION`, `AUTOMATIC_TEMPORARY`, and `STRICT_PREVENTION`.
- **Cross-Platform Firewall Enforcement**: Dedicated `inet netsentinel` table on Linux (`nftables`) and scoped `NetSentinel Managed Rules` on Windows (`NetSecurity`), with post-enforcement verification, mandatory expiry, rollback, and emergency stop.
- **Tamper-Evident Audit Ledger**: HMAC-SHA256 hash-chained audit trail verifiable from the CLI and API.
- **Observability**: FastAPI REST API, web operations dashboard, `/metrics` Prometheus exposition, and system health diagnostics.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architectural details.

## 3. Support Matrix

| Component | Windows 10/11 | Linux / Kali Linux | Terminal CLI |
|---|---|---|---|
| Detection, ML & Risk Scoring | Shared (`netsentinel/`) | Shared (`netsentinel/`) | Shared (`netsentinel/`) |
| Policy Engine, DB & Audit Ledger | Shared (`netsentinel/`) | Shared (`netsentinel/`) | Shared (`netsentinel/`) |
| FastAPI Server & Web Dashboard | Shared (`netsentinel.main`) | Shared (`netsentinel.main`) | `netsentinel serve` |
| Firewall Adapter | `WindowsDefenderAdapter` (`NetSecurity`) | `LinuxNftablesAdapter` (`nftables`) | Uses host OS adapter |
| Installer & Lifecycle Scripts | `platforms/windows/*.ps1` | `platforms/linux/*.sh` + `systemd` | `netsentinel` console script |

## 4. Prerequisites

- **Python**: 3.10+
- **Windows**: Windows 10/11 x64, PowerShell with `NetSecurity` module (Administrator privileges for live firewall rules)
- **Linux / Kali**: `nftables` (`nft`) installed (root or `CAP_NET_ADMIN` for live firewall rules)

## 5. Installation

### Linux / Kali Linux
```bash
./platforms/linux/install.sh
```
See [docs/LINUX.md](docs/LINUX.md) for systemd setup and Linux details.

### Windows (PowerShell)
```powershell
.\platforms\windows\install.ps1
```
See [docs/WINDOWS.md](docs/WINDOWS.md) for Windows elevation and Npcap details.

## 6. Virtual Environment Setup

### Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Windows PowerShell
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## 7. Configuration & Environment Variables

Copy `.env.example` to `.env` and update secrets before production deployment. See [examples/sample_config.yaml](examples/sample_config.yaml) for reference defaults.

Key variables:
- `NETSENTINEL_STRICT_AUTH` (`false` in dev, `true` in production)
- `NETSENTINEL_ADMIN_USER` / `NETSENTINEL_ADMIN_PASSWORD`
- `JWT_SECRET` / `NETSENTINEL_AUDIT_SECRET`
- `NETSENTINEL_DATABASE_URL` (optional PostgreSQL URL; defaults to SQLite WAL)
- `NETSENTINEL_FIREWALL_BACKEND` (`auto` | `linux` | `windows` | `simulator`)
- `NETSENTINEL_FIREWALL_FAIL_CLOSED` (`false` | `true`)
- `NETSENTINEL_CAPTURE_ENABLED` (`false` | `true`)

## 8. Windows Quick Start

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
netsentinel --help
netsentinel status
netsentinel serve
```

## 9. Linux Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
netsentinel --help
netsentinel status
netsentinel serve
```

## 10. Terminal / CLI Quick Start

```bash
netsentinel version
netsentinel status
netsentinel doctor
netsentinel mode show
netsentinel threats list
netsentinel blocks list
netsentinel audit verify
```

Full CLI reference: [docs/CLI.md](docs/CLI.md).

## 11. Web Dashboard & API Usage

Start the server with `netsentinel serve` (default `http://127.0.0.1:8000`).
- Web Console: `http://127.0.0.1:8000/` (Login at `/login`)
- OpenAPI Docs: `http://127.0.0.1:8000/docs`
- Prometheus Metrics: `http://127.0.0.1:8000/metrics`

## 12. Protection Modes

1. `MONITOR_ONLY` (Default): Observes and scores threats; never modifies firewall rules.
2. `ASSISTED_PROTECTION`: Generates rule previews and queues operator approvals.
3. `AUTOMATIC_TEMPORARY`: Applies scoped temporary blocks with mandatory expiry and automatic rollback.
4. `STRICT_PREVENTION`: Enforces immediate boundary blocks for high/critical threats while preserving allowlists.

## 13. Threat Ingestion & Integrations

- API ingestion (`POST /api/threats/ingest`, batch ingestion, and `scripts/simulate_traffic.py`)
- Hardware & gateway integrations in `netsentinel/integrations/`: ESP32 auxiliary controller, Raspberry Pi gateway manager, Android ADB tester, and PC host protector.

## 14. Firewall Safety, Allowlists, Expiry & Rollback

- NetSentinel never flushes system-wide firewall rules or disables Windows Defender Firewall.
- Protected IPs/subnets (`127.0.0.0/8`, `::1/128`) and management ports (`22`, `53`, `67`, `68`, `8000`) are allowlisted.
- Temporary blocks expire automatically via the background worker (`netsentinel/main.py`) and can be manually rolled back (`netsentinel blocks rollback <TARGET>`).

## 15. Testing & Verification

```bash
pytest tests/
# Or via runner:
python3 scripts/test_runner.py
```

## 16. Security Model & Privilege Requirements

Read-only CLI commands (`status`, `doctor`, `audit verify`, `blocks list`) run without root/Administrator privileges. Live firewall enforcement requires root/`CAP_NET_ADMIN` on Linux or Administrator elevation on Windows. See [docs/SECURITY.md](docs/SECURITY.md).

## 17. Known Limitations

- Live packet capture requires `scapy` (`pip install -e ".[capture]"`) and `NETSENTINEL_CAPTURE_ENABLED=true` (plus Npcap on Windows).
- Windows Defender Firewall does not natively support nftables-style kernel packet rate-limiting sets; `RATE_LIMIT` maps to timed connection blocks.
- When running unprivileged with `NETSENTINEL_FIREWALL_FAIL_CLOSED=false` (default), firewall adapters report `simulated=true` instead of modifying kernel state.

## 18. Troubleshooting

See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## 19. Development & Contribution

```bash
pip install -e ".[dev]"
pytest tests/
ruff check netsentinel cli tests
```
