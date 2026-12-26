# NetSentinel

**NetSentinel** is a cross-platform, policy-controlled Network Intrusion Detection and Prevention System (NIDS/NIPS) with one shared Python core (`netsentinel/`), one FastAPI web operations dashboard, and one unified terminal CLI (`netsentinel`) supporting **Windows**, **Linux**, and **macOS**.

---

## 1. Overview & Value Proposition

NetSentinel eliminates duplicate per-OS codebases by keeping threat detection, correlation, ML anomaly scoring, policy enforcement, SQLite/PostgreSQL persistence, and HMAC-SHA256 audit logging in one shared core (`netsentinel/`), while isolating OS-specific firewall operations behind a typed `FirewallAdapter` interface (`netsentinel/firewall/`).

## 2. Architecture

```mermaid
flowchart TD
    CLI["Cross-Platform CLI (netsentinel/cli/main.py)"] --> Core
    Web["FastAPI Server & Web Dashboard (netsentinel/main.py, web/)"] --> Core
    Sensors["External Sensors (ESP32, Raspberry Pi, ADB, PC Host)"] --> Core

    subgraph Core["Shared Core (netsentinel/)"]
        Engine["Threat Detector, Correlator, ML & Risk Scorer"]
        Policy["Protection Policy Engine (Modes A-D, Allowlists, Approvals, Rollback)"]
        Audit["SQLite/PostgreSQL DB & HMAC-SHA256 Audit Ledger"]
        Engine --> Policy --> Audit
    end

    Policy --> Factory["FirewallAdapter Factory"]
    Factory --> Win["WindowsDefenderAdapter (NetSecurity)"]
    Factory --> Lin["LinuxNftablesAdapter (inet netsentinel)"]
    Factory --> Mac["MacOSFirewallAdapter (pfctl inspection / scoped anchor)"]
    Factory --> Sim["SimulatorFirewallAdapter (dev & tests)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architectural details.

## 3. Download NetSentinel

Download prebuilt software directly from **[GitHub Releases](https://github.com/ABHISHEK14677/NetSentinel/releases)** (no repository cloning required once a tagged release is published).

### 1. GUI Downloads (Desktop / Installer)

| # | Platform | Architecture | Release Asset | Notes |
|---|---|---|---|---|
| 1 | **Windows** | `x64` | `NetSentinel-Setup-Windows-x64.exe` | Installer with Start Menu & optional Desktop shortcuts, upgrade & uninstall support. **Unsigned.** |
| 2 | **Linux** | `amd64` (Debian / Ubuntu / Kali) | `netsentinel-linux-amd64.deb` | System package with desktop launcher, systemd unit & isolated venv. |
| 3 | **macOS** | `arm64` (Apple Silicon) | `NetSentinel-macOS.dmg` | Contains `NetSentinel.app`. **Unsigned & unnotarized** unless Apple signing secrets are configured in CI. |

### 2. Terminal CLI Downloads

| # | Platform | Architecture | Release Asset |
|---|---|---|---|
| 4 | **Windows** | `x64` | `netsentinel-cli-windows-x64.zip` |
| 5 | **Linux** | `x64` | `netsentinel-cli-linux-x64.tar.gz` |
| 6 | **macOS** | `arm64` (Apple Silicon) | `netsentinel-cli-macos-arm64.tar.gz` |
| 7 | **macOS** | `x64` (`x86_64`) | `netsentinel-cli-macos-x64.tar.gz` |

### 3. Source Code

8. **Source code (zip)** — GitHub-generated archive on each Release page
9. **Source code (tar.gz)** — GitHub-generated archive on each Release page

### Integrity Verification

Every GitHub Release includes a unified **`SHA256SUMS`** file covering all published assets:

```bash
# Linux / macOS
sha256sum -c SHA256SUMS          # Linux
shasum -a 256 -c SHA256SUMS      # macOS
```

```powershell
# Windows PowerShell
Get-FileHash .\NetSentinel-Windows-Setup.exe -Algorithm SHA256
```

Detailed platform guides: [docs/WINDOWS.md](docs/WINDOWS.md) | [docs/LINUX.md](docs/LINUX.md) | [docs/MACOS.md](docs/MACOS.md) | [docs/CLI.md](docs/CLI.md)

## 4. Windows Installation & Build

- **Recommended (Installer):** Download `NetSentinel-Windows-Setup.exe` from [Releases](https://github.com/ABHISHEK14677/NetSentinel/releases) and run it. Upgrades preserve `%APPDATA%\NetSentinel\` and `%LOCALAPPDATA%\NetSentinel\`.
- **Portable GUI:** Download and launch `NetSentinel.exe`.
- **Standalone CLI:** Download `netsentinel-windows-amd64.exe` and run `.\netsentinel-windows-amd64.exe doctor` or `.\netsentinel-windows-amd64.exe serve`.
- **Build from source (PowerShell):**

```powershell
git clone https://github.com/ABHISHEK14677/NetSentinel.git
cd NetSentinel
.\scripts\build_windows.ps1
```

Package layout & safeguards:
- **Configuration (preserved on upgrade/uninstall):** `%APPDATA%\NetSentinel\`
- **Persistent data, evidence & logs (preserved on upgrade/uninstall):** `%LOCALAPPDATA%\NetSentinel\`
- **Privileges:** Read-only CLI commands and UI launch work without elevation; live Windows Defender Firewall rule changes (`NetSentinel Managed Rules`) require Administrator privileges. Standard user sessions safely fall back to simulated mode.
- Installer/uninstaller **never** disables Windows Defender globally or removes unrelated firewall rules.

## 5. Linux `.deb` Installation

- **Recommended:** Download `NetSentinel-Linux-amd64.deb` from [Releases](https://github.com/ABHISHEK14677/NetSentinel/releases) and install:

```bash
sudo apt update && sudo apt install -y ./NetSentinel-Linux-amd64.deb && netsentinel doctor && netsentinel ui
```

- **Build from source (Debian / Ubuntu / Kali Linux):**

```bash
git clone https://github.com/ABHISHEK14677/NetSentinel.git && cd NetSentinel && bash scripts/build_deb.sh && sudo apt install -y ./dist/NetSentinel-Linux-amd64.deb && netsentinel doctor && netsentinel ui
```

Package layout:
- CLI & Desktop UI entry point: `/usr/bin/netsentinel` (`netsentinel ui`, `netsentinel serve`)
- Desktop launcher: `/usr/share/applications/netsentinel.desktop`
- Configuration (preserved on upgrade/remove): `/etc/netsentinel/netsentinel.env`
- Persistent data & logs: `/var/lib/netsentinel/` and `/var/log/netsentinel/`
- Systemd unit (least-privilege `netsentinel` user with `CAP_NET_ADMIN` / `CAP_NET_RAW`): `/lib/systemd/system/netsentinel.service`

Package install/upgrade/removal **never** flushes or alters unrelated `nftables` rules.

## 6. Terminal Installation (Optional Developer Workflow)

### Linux / Kali / Ubuntu / Debian
```bash
git clone https://github.com/ABHISHEK14677/NetSentinel.git
cd NetSentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
netsentinel doctor
netsentinel ui
```

*OS prerequisites:* `python3 (>= 3.10)`, `python3-venv`, `python3-pip`, and optionally `nftables` for live Linux enforcement.

### Windows PowerShell
```powershell
git clone https://github.com/ABHISHEK14677/NetSentinel.git
cd NetSentinel
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
netsentinel doctor
netsentinel ui
```

*Prerequisites:* Python 3.10+ (`py` launcher or `python` on `PATH`). If PowerShell blocks script activation, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke `.\.venv\Scripts\netsentinel.exe` directly without activating.

### macOS Terminal
```bash
git clone https://github.com/ABHISHEK14677/NetSentinel.git
cd NetSentinel
./platforms/macos/install.sh
./.venv/bin/netsentinel ui
```

*Prerequisites:* macOS with Python 3.10+ (e.g., `brew install python@3.12`).

> **Note:** On macOS, release `.dmg`/`.zip` apps are **unsigned and unnotarized** unless Apple Developer signing credentials are supplied in CI. To run an unsigned local build, right-click `NetSentinel.app` and choose **Open** (or inspect Gatekeeper status).

## 7. CLI Command Reference

All commands support `--help` and `--json` for machine-readable output, and `--api-url` / `--api-key` for remote server control:

- `netsentinel --help` — Show CLI help
- `netsentinel version` — Show version, OS, arch, and firewall backend
- `netsentinel doctor` — Run diagnostics (OS, Python, DB, audit chain, firewall capabilities)
- `netsentinel status` — Show protection mode, firewall state, and operational counts
- `netsentinel health` — Check system resource health and firewall adapter status
- `netsentinel start [--foreground]` — Start NetSentinel (background service by default, or foreground server)
- `netsentinel stop` — Gracefully stop the NetSentinel background service
- `netsentinel dashboard` — Open the NetSentinel web dashboard in the default browser
- `netsentinel serve --host 0.0.0.0 --port 8000 [--open-browser]` — Start FastAPI server & web dashboard (env: `HOST`, `PORT`, `NETSENTINEL_OPEN_BROWSER`)
- `netsentinel threats list` — List recent threat events
- `netsentinel threats ingest --source-ip 203.0.113.45 --category PORT_SCAN` — Ingest a threat event
- `netsentinel mode show` — Show current protection mode
- `netsentinel mode set <MODE>` — Change protection mode (audited)
- `netsentinel blocks list` — List active database blocks and managed firewall rules
- `netsentinel blocks inspect <TARGET>` — Verify live firewall rule state for a target
- `netsentinel blocks rollback <TARGET>` — Roll back active block(s)
- `netsentinel approvals list` — List pending Mode B operator approvals
- `netsentinel audit verify` — Verify HMAC-SHA256 audit log chain integrity

## 8. First-Run Configuration

Copy `.env.example` to `.env` (or edit `/etc/netsentinel/netsentinel.env` for `.deb` installs). See [examples/sample_config.yaml](examples/sample_config.yaml).

Key variables:
- `NETSENTINEL_STRICT_AUTH` (`false` in dev, `true` in production)
- `NETSENTINEL_ADMIN_USER` / `NETSENTINEL_ADMIN_PASSWORD`
- `JWT_SECRET` / `NETSENTINEL_AUDIT_SECRET`
- `HOST` / `PORT` (server bind defaults: `0.0.0.0` and `8000`; CLI flags override env vars, which override defaults)
- `NETSENTINEL_LAN_ACCESS_ENABLED` (`true` by default; set `false` to restrict access to `127.0.0.1`)
- `NETSENTINEL_CORS_ORIGINS` (optional comma-separated allowed origins; `allow_credentials` is disabled automatically if `*` is present)
- `NETSENTINEL_OPEN_BROWSER` (`false` by default; set `true` or pass `--open-browser` to auto-open dashboard)
- `NETSENTINEL_DATABASE_URL` (optional PostgreSQL URL; defaults to SQLite WAL)
- `NETSENTINEL_FIREWALL_BACKEND` (`auto` | `linux` | `windows` | `macos` | `simulator`)
- `NETSENTINEL_FIREWALL_FAIL_CLOSED` (`false` | `true`)

## 9. Dashboard and API Startup

**Windows (PowerShell):**

```powershell
# Activate the virtual environment first
.\.venv\Scripts\Activate.ps1
netsentinel serve --host 0.0.0.0 --port 8000

# Or run directly without activating
.\.venv\Scripts\netsentinel.exe serve --host 0.0.0.0 --port 8000
```

**Windows (Command Prompt):**

```cmd
:: Activate the virtual environment first
.venv\Scripts\activate.bat
netsentinel serve --host 0.0.0.0 --port 8000

:: Or run directly without activating
.venv\Scripts\netsentinel.exe serve --host 0.0.0.0 --port 8000
```

**Linux / macOS:**

```bash
# Activate the virtual environment first
source .venv/bin/activate
netsentinel serve --host 0.0.0.0 --port 8000

# Or run directly without activating
.venv/bin/netsentinel serve --host 0.0.0.0 --port 8000
```

Open `http://127.0.0.1:8000` locally, or use the printed **Network URL** (e.g. `http://<LOCAL_LAN_IP>:8000`) to access the dashboard from another device on the same LAN. Prometheus metrics are exposed at `/metrics` and health status at `/health`.

## 10. Protection Modes & Security Policies

1. `MONITOR_ONLY` (Mode A — Safe Default): Logs threats without modifying firewall rules.
2. `ASSISTED_PROTECTION` (Mode B): Queues high-risk actions for explicit operator approval.
3. `AUTOMATIC_TEMPORARY` (Mode C): Applies time-bounded blocks with automatic expiry and rollback.
4. `STRICT_PREVENTION` (Mode D): Immediate enforcement for critical threats.

All modes enforce allowlists, protected management networks, duplicate rule checks, expiry, manual rollback, emergency stop, and post-action firewall verification.

## 11. Threat Ingestion & External Sensor Integrations

NetSentinel accepts events from built-in packet capture (`scapy`), the REST API (`/api/threats/ingest`), the CLI (`netsentinel threats ingest`), and auxiliary integrations under `netsentinel/integrations/` (`esp32`, `raspberry_pi`, `android_adb`, `pc_host`).

## 12. Firewall Adapter Capabilities

- **Linux (`LinuxNftablesAdapter`):** Dedicated `inet netsentinel` table with timed sets; never flushes unrelated tables.
- **Windows (`WindowsDefenderAdapter`):** Scoped `NetSentinel_IN_*` / `NetSentinel_OUT_*` rules under `NetSentinel Managed Rules`; never disables Defender globally.
- **macOS (`MacOSFirewallAdapter`):** Inspects `pfctl` and `ApplicationFirewall`; live enforcement requires root + `NETSENTINEL_MACOS_PF_ENABLE=1` with a `netsentinel` pf anchor; fails closed otherwise.
- **Simulator (`SimulatorFirewallAdapter`):** Deterministic in-memory adapter for development and CI; always marks `simulated=True`.

## 13. Testing & Verification

```bash
NETSENTINEL_FIREWALL_BACKEND=simulator pytest -v
```

## 14. Security Model & Privilege Requirements

- Read-only CLI commands (`version`, `status`, `doctor`, `threats list`, `audit verify`) do **not** require root/Administrator.
- Live firewall enforcement requires `CAP_NET_ADMIN` / `root` on Linux, Administrator on Windows, or `root` + `NETSENTINEL_MACOS_PF_ENABLE=1` on macOS.
- No secrets, API keys, or signing keys are embedded in source code or release artifacts.

See [docs/SECURITY.md](docs/SECURITY.md).

## 15. Troubleshooting

See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) or run `netsentinel doctor` to inspect OS, Python, database, audit chain, and firewall adapter health.

## 16. Known Limitations & Supported Versions

- Requires Python 3.10+.
- Linux `.deb` targets `amd64` Debian/Ubuntu/Kali distributions.
- Windows `.exe` / `.iss` and macOS native binaries must be built on native Windows and macOS runners respectively (see `.github/workflows/build-release.yml`).
- Code signing and macOS notarization are only active when signing credentials are supplied in CI.

## 17. Development & Contribution Guide

```bash
pip install -e ".[dev]"
ruff check netsentinel cli tests
mypy netsentinel/firewall netsentinel/config netsentinel/cli
pytest -v
```

## 18. Release Downloads & Checksums

Release builds and SHA-256 checksums are produced by `.github/workflows/build-release.yml` on tagged releases (`v*`). Local Linux `.deb` builds output `dist/netsentinel-linux-amd64.deb` and `dist/netsentinel-linux-amd64.deb.sha256`.
