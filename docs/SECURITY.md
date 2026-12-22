# NetSentinel Security Model

## Safe Defaults

NetSentinel starts in **safe default mode**:
- `protection_mode = MONITOR_ONLY`
- `dry_run_mode = True`
- `firewall_modification_enabled = False`

## Authentication & Hardening

- Set `NETSENTINEL_STRICT_AUTH=true` in `.env` before exposing the API or dashboard beyond localhost.
- Change `NETSENTINEL_ADMIN_USER`, `NETSENTINEL_ADMIN_PASSWORD`, `JWT_SECRET`, `NETSENTINEL_AUDIT_SECRET`, and `ESP32_API_KEY` from development defaults.
- Login endpoints enforce rate limiting (`NETSENTINEL_LOGIN_MAX_ATTEMPTS`, `NETSENTINEL_LOGIN_WINDOW_SECONDS`).

## Firewall Safety Guarantees

- **Scoped Ownership**: NetSentinel only creates/modifies rules it owns (`inet netsentinel` on Linux; `NetSentinel Managed Rules` on Windows).
- **Allowlists**: Loopback (`127.0.0.0/8`, `::1/128`) and management ports (`22`, `53`, `67`, `68`, `8000`) are protected.
- **Verification**: Post-enforcement verification queries actual firewall state; failed operations are never reported as active blocks.
- **Audit Ledger**: Every policy change, block, approval, and rollback is recorded in an HMAC-SHA256 hash-chained audit log (`netsentinel audit verify`).
