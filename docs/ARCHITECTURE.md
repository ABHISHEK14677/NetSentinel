# NetSentinel Architecture

NetSentinel uses a **single shared Python core** (`netsentinel/`) across Windows, Linux/Kali, and the terminal CLI (`cli/`), while isolating OS-specific firewall enforcement behind a typed adapter interface (`netsentinel/firewall/`).

## Core Layers

1. **Detection & Threat Intelligence (`netsentinel/threat_engine/`)**
   - Multi-factor event detection (`detector.py`), incident correlation (`correlator.py`), calibrated risk scoring (`risk_scorer.py`), threat intelligence TTL caching (`threat_intel.py`), Isolation Forest anomaly detection (`ml_engine.py`), and BUM packet capture (`packet_capture.py`).
2. **Policy & Response Orchestration (`netsentinel/response/`)**
   - Four protection modes (`response_policy.py`), operator approvals (`approval_manager.py`), action deduplication (`action_registry.py`), automatic expiry & rollback (`rollback_manager.py`), state reconciliation (`reconciliation.py`), and post-enforcement verification (`response_verifier.py`).
3. **Firewall Adapter Layer (`netsentinel/firewall/`)**
   - `base.py`: `FirewallAdapter` ABC, `FirewallRuleRequest`, `FirewallOperationResult`, `FirewallCapabilities`, `FirewallStateSnapshot`, `ManagedRuleInfo`.
   - `factory.py`: OS & environment-aware adapter selection.
   - `linux.py`: `LinuxNftablesAdapter` managing dedicated `inet netsentinel` table.
   - `windows.py`: `WindowsDefenderAdapter` managing `NetSentinel_IN_*` / `NetSentinel_OUT_*` rules via PowerShell `NetSecurity`.
   - `simulator.py`: `SimulatorFirewallAdapter` for unit tests and unprivileged dev.
4. **Audit & Persistence (`netsentinel/database/`, `netsentinel/response/audit_logger.py`)**
   - SQLAlchemy models (SQLite WAL by default, PostgreSQL supported) and HMAC-SHA256 hash-chained audit ledger.
5. **API, Dashboard & CLI (`netsentinel/api/`, `web/`, `cli/`)**
   - FastAPI REST API + Prometheus `/metrics`, Jinja2 dashboard (`web/`), and `click`/`rich` CLI (`cli/main.py`).
