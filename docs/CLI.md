# NetSentinel CLI Reference

All CLI commands use the shared `netsentinel` core, policy engine, database, and firewall adapter. Most commands support `--json` for machine-readable output.

## Commands

| Command | Description |
|---|---|
| `netsentinel --help` | Show CLI help |
| `netsentinel version [--json]` | Show version, Python, OS, and firewall backend |
| `netsentinel status [--json]` | Show protection mode, firewall state, and counts |
| `netsentinel serve [--host 0.0.0.0] [--port 8000]` | Start FastAPI server and web dashboard |
| `netsentinel mode show [--json]` | Show active protection mode and flags |
| `netsentinel mode set <MODE> [--yes]` | Change protection mode (`MONITOR_ONLY`, `ASSISTED_PROTECTION`, `AUTOMATIC_TEMPORARY`, `STRICT_PREVENTION`) |
| `netsentinel threats list [--limit 20] [--json]` | List recent threat response actions |
| `netsentinel threats ingest --source-ip <IP> [--category PORT_SCAN] [--severity 65]` | Ingest a threat event through the detector and policy engine |
| `netsentinel blocks list [--json]` | List active database blocks and firewall rules |
| `netsentinel blocks inspect <TARGET> [--direction INBOUND\|OUTBOUND]` | Inspect DB block and verify live firewall state |
| `netsentinel blocks rollback <TARGET> [--yes]` | Roll back active block(s) for target |
| `netsentinel approvals list [--json]` | List pending Mode B operator approvals |
| `netsentinel audit verify [--json]` | Verify SHA-256/HMAC audit chain integrity (exit code `2` if invalid) |
| `netsentinel health [--json]` | Check system resource health and firewall adapter health |
| `netsentinel doctor [--json]` | Run full diagnostics (OS, Python, DB, audit chain, firewall capabilities) |
