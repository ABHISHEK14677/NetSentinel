# NetSentinel (v14.0.0) — Complete Project Documentation & Hackathon Winning Pack

> **Event:** College Department-Level Hackathon  
> **Team Size:** 5 Members  
> **Demo Target:** `http://localhost:8000` (Offline-safe laptop deployment)  
> **Default Demo Login:** `admin` / `wasteoftime`

---

## 1. Executive Summary & Hooks

**One-Line Summary:**  
NetSentinel is a policy-controlled Network Intrusion Detection and Prevention System (NIDS/NIPS) that detects multi-vector threats, enforces reversible `nftables` firewall blocks with human-in-the-loop safeguards, and records every action in a tamper-evident SHA-256 hash-chained audit ledger.

**15-Second Opening Hook (for Judges):**  
> *"Traditional network monitors like Wireshark or Zabbix only alert you while an attack is already happening—and basic auto-blocking scripts are dangerous because one false positive can lock an organization out of its own router. NetSentinel solves both: it scores threats, enforces reversible time-bounded firewall rules across four safety modes, and proves every single action in a tamper-evident SHA-256 ledger."*

---

## 2. Competitive Comparison

| Capability / Criteria          | Wireshark / tcpdump | Nagios / Zabbix      | Raw Snort / Scripts      | **NetSentinel (Ours)**                    |
|--------------------------------|---------------------|----------------------|--------------------------|-------------------------------------------|
| **Primary Role**               | Packet capture      | Uptime & host health | Signature alerting       | **Unified Detection + Safe Prevention**   |
| **Threat Scoring & ML**        | Manual inspection   | Threshold alerts     | Rule signatures only     | **0–100 Risk Score + Isolation Forest**   |
| **Automated Blocking**         | No                  | No                   | Rigid / all-or-nothing   | **`nftables` + Dry-Run Preview**          |
| **Human Approval (Mode B)**    | No                  | No                   | No                       | **Yes (Rule + Impact Preview Queue)**     |
| **Auto-Expiry & Rollback**     | N/A                 | N/A                  | Manual cleanup           | **5s TTL Auto-Expiry + 1-Click Rollback** |
| **Gateway / DNS Safeguards**   | N/A                 | N/A                  | Easy to misconfigure     | **Built-in Allowlist Shield**             |
| **Audit Log Integrity**        | Plain PCAP/logs     | Plain logs           | Plain alert logs         | **SHA-256 Hash-Chained + Verify Chain**   |
| **Edge + Enterprise Ready**    | Local CLI/GUI       | Server agents        | Sensor-only              | **ESP8266/Pi + Batch API + Prometheus**   |

**Honest Positioning:**  
NetSentinel is a functional **Edge/SMB & SOC-Assisted NIPS MVP** with production-hardening foundations (strict auth, rate limiting, PostgreSQL, Docker/Caddy TLS, Prometheus `/metrics`). It is *not* a multi-gigabit hardware appliance on its own—for high-throughput links, external Suricata/Zeek sensors stream alerts into `POST /api/threats/ingest/batch`.

---

## 3. System Architecture & Data Flow

```text
  [ Threat Sources ]                 [ Detection & Scoring ]               [ Governance & Response ]
  - Custom / Lab Scenarios           - threat_engine/detector.py           - Mode A: Monitor Only
  - Batch Ingest (Suricata/Zeek) --> - threat_engine/correlator.py     --> - Mode B: Assisted Approval
  - Live Capture / ML (Optional)     - threat_engine/risk_scorer.py        - Mode C: Auto Temporary (TTL)
                                     - threat_engine/threat_intel.py       - Mode D: Strict Prevention
                                                                                    |
                                                                                    v
  [ Vision UI Console ]              [ Storage & Audit ]                   [ Enforcement & Verify ]
  - dashboard/templates/index.html   - SQLite (WAL) / PostgreSQL           - response/linux_firewall.py
  - dashboard/static/js/app.js   <-- - response/audit_logger.py        <-- - response/device_quarantine.py
  - dashboard/static/css/style.css   - SHA-256 Hash-Chained Ledger         - response/rollback_manager.py
```

### Key Technology Stack
- **Backend API:** Python, FastAPI, Uvicorn, Pydantic (`main.py`, `api/routes.py`, `api/auth.py`, `api/health.py`)
- **Database:** SQLAlchemy ORM — SQLite with `PRAGMA journal_mode=WAL` (edge/local) or PostgreSQL with connection pooling via `NETSENTINEL_DATABASE_URL` (`database/db_service.py`, `database/models.py`)
- **Detection & ML:** Rule correlation, 4-tier risk scorer (`low`, `medium`, `high`, `critical`), TTL-validated threat intelligence (`threat_engine/threat_intel.py`), and `IsolationForestEngine` (`threat_engine/ml_engine.py`)
- **Enforcement & Safety:** `nftables` wrapper (`response/linux_firewall.py`), rate limiter, DNS sinkhole, device quarantine, post-execution verifier (`response/response_verifier.py`), 5-second background TTL expiration worker, Dry-Run preview, and Emergency Stop
- **Frontend:** Vision UI-inspired glassmorphic console (`Plus Jakarta Sans`, `IBM Plex Mono`, pure SVG charts & radial gauges, Web Audio API severity alert beeps, zero external JS chart dependencies)

---

## 4. Key API Endpoints Reference

| Endpoint | Method | Purpose |
|---|---|---|
| `/login`, `/` | `GET` | Operator sign-in page & Vision UI security console |
| `/api/login`, `/api/logout`, `/api/session/verify` | `POST`/`GET` | Constant-time auth (`hmac.compare_digest`), IP rate limiting (`429`), `SERVER_BOOT_ID` session binding |
| `/api/status` | `GET` | System mode, dry-run/emergency state, counts, ESP32 health |
| `/api/protection-mode` | `POST` | Switch between Mode A, B, C, and D |
| `/api/dry-run/toggle` | `POST` | Toggle Dry-Run preview vs Live enforcement |
| `/api/emergency-stop`, `/api/emergency-stop/clear` | `POST` | Immediately revoke active blocks/quarantines and pause automation |
| `/api/threats/ingest` | `POST` | Single threat evaluation + policy execution |
| `/api/threats/ingest/batch` | `POST` | High-throughput batch ingestion (up to 500 events/request) |
| `/api/approvals`, `/api/approvals/{uuid}/decide` | `GET`/`POST` | Mode B human-in-the-loop approval queue & authorization |
| `/api/blocked-targets`, `/api/blocked-targets/{t}/unblock` | `GET`/`POST` | Active/historical blocks, sorting, and manual unblock |
| `/api/devices`, `/api/quarantined-devices` | `GET`/`POST` | LAN device inventory, trust updates, quarantine release |
| `/api/threat-intel/feed`, `/api/threat-intel/lookup` | `GET` | Seeded threat feed & live IP/domain reputation lookup |
| `/api/audit/entries`, `/api/audit/verify` | `GET` | Append-only SHA-256 hash-chained log & integrity verifier |
| `/api/reports/incident-summary` | `GET` | Downloadable JSON SOC compliance & incident report |
| `/api/lab/scenarios`, `/api/lab/simulate-all`, `/api/lab/run-test-suite` | `GET`/`POST` | 8 attack scenarios (`#1`–`#8`, incl. ARP Spoof & Ransomware SMB) & automated pytest suite runner |
| `/api/health`, `/api/health/evidence`, `/metrics` | `GET` | Host CPU/RAM/Disk/IP/MAC telemetry, PCAP evidence, Prometheus metrics |
| `/api/esp32/telemetry`, `/api/esp32/status` | `POST`/`GET` | HMAC-SHA256 ESP32 / ESP8266 (`esp8266_firmware.ino`) heartbeats & tamper alerts |

---

## 5. 5-Teammate Role Split & 5-Minute Presentation Script

> **Setup Rule:** Member 1 or Member 4 operates the laptop smoothly while each speaker presents their ~45–60 second section.

### Slide Deck Outline (6 Slides, ~90 Seconds Before Live Demo)
1. **Slide 1 — Title:** *NetSentinel: Policy-Controlled NIDS/NIPS with Reversible Enforcement & SHA-256 Auditability*
2. **Slide 2 — The Problem:** Passive monitors only alert; naive auto-blockers risk locking out critical gateways.
3. **Slide 3 — Our Solution:** 4 Governance Modes (A–D) + Allowlist Safeguards + Auto-Expiring Rollback + Hash-Chained Ledger.
4. **Slide 4 — Architecture:** Detection Engine → Policy & Risk Scorer → Enforcement & Verifier → Audit Ledger → Vision UI.
5. **Slide 5 — LIVE DEMO:** Switch to `http://localhost:8000` (3 minutes).
6. **Slide 6 — Validation & Future Scale:** 32 automated tests, Docker/PostgreSQL/Caddy TLS, Prometheus `/metrics`, ESP32/Raspberry Pi/Suricata batch ingestion.

### Word-for-Word Team Script

- **Member 1 (Team Lead — Problem, Hook & Modes) [0:00–0:50]:**  
  *"Good morning judges. Traditional network monitors tell you that you're being attacked, but leave you to react manually. On the other hand, blind auto-blocking scripts can accidentally block your own router. We built NetSentinel—a policy-controlled intrusion detection and prevention system. At the top bar, an operator can switch across four modes: Mode A Monitor Only, Mode B Assisted Approval, Mode C Auto Temporary with automatic expiry, and Mode D Strict Prevention. I'll hand over to [Member 2] to trigger live attacks."*

- **Member 2 (Backend & Detection — Threat Scoring & Batch Ingest) [0:50–1:45]:**  
  *"In Overview, NetSentinel tracks active blocks, quarantined endpoints, verified enforcements, and live risk trends. In **Lab & Tests**, when I click **Simulate Batch (5)** or **Run All 8**, NetSentinel ingests multi-vector attacks—Port Scan, SSH Brute-Force, Malware C2, ARP Spoofing, Ransomware Lateral SMB, AI Anomaly, and DoS—combining IDS severity, anomaly scoring, and threat intelligence, while sounding severity-based audio alerts. Watch the KPIs, Threat Trend chart, and Category Breakdown update in real time. Next, [Member 3] will show how we prevent accidental lockouts."*

- **Member 3 (Response & Safety — Mode B, Allowlist & Emergency Stop) [1:45–2:45]:**  
  *"Safety is our core differentiator. First, in **Lab & Tests**, Scenario #6 attacks `192.168.1.1`—our gateway—and NetSentinel automatically refuses to block it because of our **Allowlist** safeguard. Second, when we switch to **Mode B (Assisted)** and receive an attack, it pauses in the **Approvals** queue showing the exact proposed firewall rule and potential impact before we authorize it. Third, we run in **Dry-Run** for safe previews, and our **Emergency Stop** button revokes all active blocks in one click while keeping detection online. Now [Member 4] will show Threat Intel and Audit proof."*

- **Member 4 (Frontend & Audit — Threat Intel, SHA-256 Ledger & System Health) [2:45–3:45]:**  
  *"In **Threat Intel**, we can look up any IP or domain—like `198.51.100.55` or `c2-evil-botnet.bad`—and distinguish fresh intelligence from stale feeds. In **Audit Ledger**, every login, mode switch, approval, and block is SHA-256 hash-chained to the previous entry. Clicking **Verify Chain** validates continuity across all entries, and clicking **Export Report** downloads a complete JSON SOC incident report. In **System Health**, we also monitor live host CPU, RAM, disk, Host IP/MAC, and Prometheus `/metrics`. [Member 5] will close with testing and deployment."*

- **Member 5 (QA & Deployment — Automated Tests & Scalability) [3:45–4:30]:**  
  *"To prove reliability, we wrote 32 automated `pytest` tests covering protection policies, rollback verification, Android ADB security, Isolation Forest ML, strict authentication, and batch ingestion—all 32 pass. For production beyond a single laptop, we added `Dockerfile` and `docker-compose.yml` with PostgreSQL, Caddy automatic HTTPS, login rate limiting, thread-safe SHA-256 audit locking, and ESP32 / ESP8266 hardware tamper firmware (`platforms/esp32/esp8266_firmware.ino`). Thank you—we're ready for your questions."*

---

## 6. Live Demo Runbook & Failure Recovery

### Pre-Stage 5-Minute Checklist
1. Verify server is running: `http://localhost:8000` (check `/api/health`).
2. Sign in at `/login` (`admin` / `wasteoftime`) **before** walking up to the projector.
3. Confirm **Dry-Run** is ON (amber pill) so host Wi-Fi is never disrupted.
4. Keep **Overview** open, and have **Lab & Tests** / **Audit Ledger** ready to click.

### If Something Goes Wrong on Stage
- **Server restarts or 401 redirect:** Sign in quickly at `/login` (credentials are pre-filled: `admin` / `wasteoftime`).
- **No internet / projector lag:** Everything (API, SQLite DB, CSS, SVG charts, local Threat Intel) works **100% offline**—only Google Fonts fall back cleanly to system fonts.
- **Need to clear clutter fast:** Click **Emergency Stop** → confirm → **Restore** to reset active blocks cleanly.

---

## 7. Judge Q&A Bank (With Honest, Grounded Answers)

1. **Q: How is this different from Wireshark or Snort?** *(Member 1)*  
   *A:* Wireshark captures packets for manual analysis and Snort alerts on signatures. NetSentinel closes the loop with 4 governance modes, human-in-the-loop rule previews, auto-expiring blocks, gateway allowlisting, post-execution verification, and a SHA-256 audit chain.

2. **Q: What happens if it flags your own router or DNS server as an attacker?** *(Member 3)*  
   *A:* Essential infrastructure (`127.0.0.1`, `192.168.1.1`, `8.8.8.8`, `1.1.1.1`) and operator-added assets in the **Allowlist** are shielded from blocking and quarantine. Scenario #6 in our Lab Matrix specifically demonstrates this safeguard.

3. **Q: How do temporary blocks expire without locking out legitimate users forever?** *(Member 3)*  
   *A:* Every temporary block stores an `expires_at` timestamp. A background worker (`background_expiration_worker`) checks every 5 seconds and automatically triggers `rollback_manager.process_expired_actions()` to remove the rule and log the rollback.

4. **Q: Does it use real AI/ML or just `if/else` rules?** *(Member 2)*  
   *A:* Both. `threat_engine/ml_engine.py` implements an `IsolationForestEngine` (tested in `tests/test_bcast_ids_ml.py`), combined with IDS severity and threat intelligence in `risk_scorer.py`. *(Honest caveat: if `scikit-learn` isn't installed in the current Python environment, the runtime ML engine safely falls back to no-op mode while rule correlation and synthetic/batch scoring continue working.)*

5. **Q: How do you prove the logs weren't edited after an attack?** *(Member 4)*  
   *A:* Every audit entry hashes its payload together with the `previous_hash` using SHA-256 (`response/audit_logger.py`). Clicking **Verify Chain** recomputes the chain from the genesis entry and flags any mismatch. *(Honest note: in production, stronger guarantees pair hash chaining with external append-only storage/checkpoints.)*

6. **Q: Can Python/Scapy handle 10 Gbps enterprise traffic?** *(Member 5)*  
   *A:* No—Python/Scapy is built for edge/SMB/lab links. For high-throughput networks, we disable local Scapy capture and stream alerts from Suricata, Zeek, or eBPF forwarders into `POST /api/threats/ingest/batch` backed by PostgreSQL.

7. **Q: How did you secure the dashboard and API itself?** *(Member 4 / 5)*  
   *A:* Constant-time credential checking (`hmac.compare_digest`), IP-based login rate limiting (`429`), instance-bound session tokens, security response headers (`X-Frame-Options: DENY`, `nosniff`, HSTS), and `NETSENTINEL_STRICT_AUTH=true` for production deployments.

8. **Q: How did you test it?** *(Member 5)*  
   *A:* We run 32 automated `pytest` tests across `test_protection_engine.py` (17 tests), `test_adb_device.py` (5 tests), `test_bcast_ids_ml.py` (6 tests), and `test_production_hardening.py` (4 tests).

9. **Q: What is the ESP32 Auxiliary module for?** *(Member 1 / 5)*  
   *A:* It provides out-of-band hardware heartbeat and physical tamper detection (`POST /api/esp32/telemetry`) for edge deployments like a Raspberry Pi gateway box.

10. **Q: What would you build next in 30 days?** *(Member 5)*  
    *A:* Multi-tenant RBAC, live Suricata EVE-JSON file tailer, external immutable S3/SIEM audit checkpointing, and automated CI/CD container builds.

---

## 8. Final Pre-Submission Verification
- **Automated Tests:** `python3 -m pytest tests/test_protection_engine.py tests/test_adb_device.py tests/test_bcast_ids_ml.py tests/test_production_hardening.py -q` → **32 passed**
- **JS Syntax:** `node --check dashboard/static/js/app.js` → **OK**
- **Production Artifacts:** `Dockerfile`, `docker-compose.yml`, `.env.example`, `DEPLOYMENT.md`
