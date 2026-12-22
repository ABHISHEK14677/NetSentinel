# NetSentinel Production & Enterprise Deployment Guide

This guide covers hardening NetSentinel beyond a trusted LAN / local demo and scaling telemetry ingestion for higher-throughput environments.

## 1. Security Hardening Checklist

1. **Enforce Strict Authentication**
   ```bash
   export NETSENTINEL_STRICT_AUTH=true
   ```
   When enabled, all protected API endpoints require a valid `Authorization: Bearer <token>` header issued by `/api/login` and static demo tokens are disabled.

2. **Replace Default Credentials & Signing Secrets**
   ```bash
   export NETSENTINEL_ADMIN_USER="secops-admin"
   export NETSENTINEL_ADMIN_PASSWORD="<strong-unique-password>"
   export NETSENTINEL_AUDIT_SECRET="<64-hex-hmac-secret>"
   export JWT_SECRET="<random-signing-secret>"
   ```
   Authentication uses constant-time comparison (`hmac.compare_digest`) and includes a sliding-window IP rate limiter (`NETSENTINEL_LOGIN_MAX_ATTEMPTS`, `NETSENTINEL_LOGIN_WINDOW_SECONDS`).

3. **Enable HTTPS (TLS)**
   - **Recommended:** Terminate TLS in front of NetSentinel with Caddy or Nginx (see `docker-compose.yml`).
   - **Native Uvicorn TLS:** Set `NETSENTINEL_SSL_CERT` and `NETSENTINEL_SSL_KEY` and run `python main.py`.
   - Security headers (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Strict-Transport-Security`) are automatically applied.

## 2. Database Scaling (SQLite WAL vs PostgreSQL)

- **Edge / SOHO (default):** SQLite runs with `PRAGMA journal_mode=WAL`, `synchronous=NORMAL`, and a 5s busy timeout.
- **Enterprise / Multi-Worker:** Set `NETSENTINEL_DATABASE_URL`:
  ```bash
  export NETSENTINEL_DATABASE_URL="postgresql+psycopg2://netsentinel:password@localhost:5432/netsentinel"
  ```
  Connection pooling (`pool_pre_ping=True`, `NETSENTINEL_DB_POOL_SIZE`, `NETSENTINEL_DB_MAX_OVERFLOW`) is automatically enabled for non-SQLite engines.

## 3. High-Throughput Ingestion (Suricata / Zeek / eBPF)

Python/Scapy packet capture is designed for edge/SMB links. For multi-gigabit data center links, keep `NETSENTINEL_CAPTURE_ENABLED=false` and stream alerts from **Suricata**, **Zeek**, or **eBPF** forwarders into NetSentinel's batch ingest endpoint:

```http
POST /api/threats/ingest/batch
Authorization: Bearer <session-token>
Content-Type: application/json

{
  "collector_id": "suricata-core-01",
  "events": [
    {
      "category": "BRUTE_FORCE",
      "src_ip": "198.51.100.44",
      "dst_ip": "10.10.2.15",
      "dst_port": 22,
      "ids_severity": 88.0,
      "ai_anomaly_score": 76.0,
      "confidence": 0.92
    }
  ]
}
```

## 4. Observability

- **Prometheus Metrics:** Scrape `GET /metrics` for `netsentinel_active_blocks`, `netsentinel_quarantined_devices`, `netsentinel_pending_approvals`, `netsentinel_verified_enforcements`, `netsentinel_failed_enforcements`, `netsentinel_audit_entries`, and `netsentinel_uptime_seconds`.
- **Structured JSON Logs:** Set `NETSENTINEL_LOG_FORMAT=json` for SIEM / Loki / ELK ingestion.
