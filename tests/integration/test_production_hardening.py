"""
Tests for NetSentinel production hardening & enterprise scalability features:
- Strict authentication enforcement (401 without Bearer token, no static fallback)
- Configurable credentials with constant-time check
- Login rate limiting (429 after repeated failures)
- Security response headers
- Batch threat ingestion for high-throughput external collectors
- Prometheus /metrics exposition endpoint
"""

from fastapi.testclient import TestClient

from netsentinel.config.config import settings
from netsentinel.api.auth import login_rate_limiter
from netsentinel.main import app


def test_strict_auth_blocks_unauthenticated_and_static_tokens(monkeypatch):
    monkeypatch.setattr(settings, "strict_auth", True)
    login_rate_limiter.reset()
    client = TestClient(app)

    # Missing Authorization header -> 401
    res_status = client.get("/api/status")
    assert res_status.status_code == 401

    res_mode = client.post("/api/protection-mode", json={"mode": "MONITOR_ONLY", "operator": "TEST"})
    assert res_mode.status_code == 401

    # Legacy static fallback token must be rejected in strict mode
    res_static = client.get("/api/status", headers={"Authorization": "Bearer admin"})
    assert res_static.status_code == 401

    # Real login token works
    res_login = client.post("/api/login", json={
        "username": settings.dashboard_username,
        "password": settings.dashboard_password
    })
    assert res_login.status_code == 200
    token = res_login.json()["token"]

    res_auth = client.get("/api/status", headers={"Authorization": f"Bearer {token}"})
    assert res_auth.status_code == 200


def test_custom_credentials_and_login_rate_limiting(monkeypatch):
    monkeypatch.setattr(settings, "dashboard_username", "secops")
    monkeypatch.setattr(settings, "dashboard_password", "StrongPass!2026")
    monkeypatch.setattr(settings, "login_max_attempts", 3)
    monkeypatch.setattr(settings, "login_window_seconds", 60)
    login_rate_limiter.reset()

    client = TestClient(app)

    # Old default password rejected
    r_old = client.post("/api/login", json={"username": "admin", "password": "wasteoftime"})
    assert r_old.status_code == 401

    # 2 more failed attempts -> hits threshold of 3
    for _ in range(2):
        r_fail = client.post("/api/login", json={"username": "secops", "password": "wrong"})
        assert r_fail.status_code == 401

    # 4th attempt is rate-limited (429)
    r_limited = client.post("/api/login", json={"username": "secops", "password": "StrongPass!2026"})
    assert r_limited.status_code == 429

    # Reset limiter and verify valid login succeeds
    login_rate_limiter.reset()
    r_ok = client.post("/api/login", json={"username": "secops", "password": "StrongPass!2026"})
    assert r_ok.status_code == 200
    assert r_ok.json()["username"] == "secops"


def test_security_headers_and_prometheus_metrics():
    client = TestClient(app)

    res = client.get("/metrics")
    assert res.status_code == 200
    assert "netsentinel_active_blocks" in res.text
    assert "netsentinel_audit_entries" in res.text
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"


def test_batch_threat_ingest_endpoint():
    client = TestClient(app)
    res = client.post("/api/threats/ingest/batch", json={
        "collector_id": "suricata-core-01",
        "events": [
            {
                "category": "PORT_SCAN",
                "src_ip": "198.51.100.201",
                "dst_ip": "192.168.1.10",
                "ids_severity": 70.0,
                "ai_anomaly_score": 55.0,
                "confidence": 0.85
            },
            {
                "category": "BRUTE_FORCE",
                "src_ip": "198.51.100.202",
                "dst_ip": "192.168.1.10",
                "dst_port": 22,
                "ids_severity": 85.0,
                "ai_anomaly_score": 75.0,
                "confidence": 0.90
            }
        ]
    })
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    assert data["collector_id"] == "suricata-core-01"
    assert data["ingested_count"] == 2
    assert len(data["results"]) == 2


def test_strict_auth_on_read_and_telemetry_routes(monkeypatch):
    monkeypatch.setattr(settings, "strict_auth", True)
    client = TestClient(app)

    for path in ["/api/blocked-targets", "/api/audit/entries", "/api/reconciliation/status"]:
        assert client.get(path).status_code == 401

    assert client.post("/api/esp32/telemetry", json={"tamper": False}).status_code == 401
    assert client.post("/api/reconciliation/run").status_code == 401


def test_risk_scorer_explanation_breakdown():
    from netsentinel.threat_engine.risk_scorer import risk_scorer

    res = risk_scorer.compute_risk(
        category="PORT_SCAN",
        ids_severity=80.0,
        event_frequency=5,
        correlated_indicators_count=2,
        target_indicator="198.51.100.201",
        ai_anomaly_score=70.0,
        confidence=0.9,
        evidence_freshness_seconds=0.0,
    )
    assert "explanation" in res
    exp = res["explanation"]
    assert "components" in exp
    assert "thresholds" in exp
    assert set(exp["components"].keys()) == {"ids_severity", "frequency_factor", "threat_intel", "ai_anomaly"}
    assert exp["thresholds"]["ai_only_cap"] == 65.0
    assert exp["only_ai_driven_capped"] is False


def test_firewall_reconciler_detects_drift(monkeypatch):
    import datetime
    import uuid
    from netsentinel.database.db_service import SessionLocal
    from netsentinel.database.models import BlockedTargetModel
    from netsentinel.response.reconciliation import firewall_reconciler
    from netsentinel.response.linux_firewall import linux_firewall

    monkeypatch.setattr(settings, "dry_run_mode", False)

    test_ip = "203.0.113.250"
    db = SessionLocal()
    try:
        linux_firewall.remove_rule(test_ip, direction="INBOUND")
        bt = db.query(BlockedTargetModel).filter_by(target=test_ip).first()
        if not bt:
            bt = BlockedTargetModel(
                target=test_ip,
                reason="RECON_TEST",
                risk_score=85.0,
                blocked_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
                expires_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=5),
                is_active=True,
                action_uuid=str(uuid.uuid4()),
            )
            db.add(bt)
        else:
            bt.is_active = True
            bt.expires_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=5)
        db.commit()

        report = firewall_reconciler.reconcile(auto_heal=False)
        assert report["status"] == "DRIFT_DETECTED"
        assert any(d["target"] == test_ip and d["reason"] == "MISSING_IN_FIREWALL" for d in report["discrepancies"])

        client = TestClient(app)
        status_res = client.get("/api/reconciliation/status")
        assert status_res.status_code == 200
        assert status_res.json()["status"] == "DRIFT_DETECTED"
    finally:
        bt = db.query(BlockedTargetModel).filter_by(target=test_ip).first()
        if bt:
            db.delete(bt)
            db.commit()
        db.close()


def test_concurrent_duplicate_threat_ingestion():
    from concurrent.futures import ThreadPoolExecutor

    client = TestClient(app)
    payload = {
        "category": "PORT_SCAN",
        "src_ip": "198.51.100.222",
        "dst_ip": "192.168.1.10",
        "dst_port": 443,
        "ids_severity": 82.0,
        "ai_anomaly_score": 68.0,
        "confidence": 0.9,
    }

    def _send(_):
        return client.post("/api/threats/ingest", json=payload).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(_send, range(4)))
    assert all(code == 200 for code in statuses)


def test_rollback_failure_reported_not_marked_rolled_back(monkeypatch):
    import datetime
    import uuid
    from netsentinel.database.db_service import SessionLocal
    from netsentinel.database.models import ResponseActionModel, RollbackRecordModel
    from netsentinel.response.rollback_manager import rollback_manager
    from netsentinel.response.linux_firewall import linux_firewall

    action_uuid = str(uuid.uuid4())
    db = SessionLocal()
    try:
        act = ResponseActionModel(
            action_uuid=action_uuid,
            target="198.51.100.233",
            action_type="BLOCK_SOURCE_IP",
            risk_score=80.0,
            confidence=0.9,
            threat_category="TEST_ROLLBACK_FAIL",
            triggering_event="{}",
            evidence_json="{}",
            protection_mode="AUTOMATIC_TEMPORARY",
            authorization_status="AUTO_APPROVED",
            dry_run=False,
            execution_status="SUCCESS",
            execution_details="{}",
            verification_status="VERIFIED",
            created_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
            is_active=True,
            is_rolled_back=False,
        )
        db.add(act)
        db.commit()

        monkeypatch.setattr(
            linux_firewall,
            "remove_rule",
            lambda target, direction="INBOUND": {"success": False, "error": "Simulated nftables permission error"},
        )

        res = rollback_manager.rollback_action(action_uuid=action_uuid, reason="TEST_FAIL", operator="TESTER")
        assert res["success"] is False
        assert "permission error" in res["error"]

        db.expire_all()
        updated = db.query(ResponseActionModel).filter_by(action_uuid=action_uuid).first()
        assert updated.is_active is True
        assert updated.is_rolled_back is False
    finally:
        db.query(RollbackRecordModel).filter_by(action_uuid=action_uuid).delete()
        db.query(ResponseActionModel).filter_by(action_uuid=action_uuid).delete()
        db.commit()
        db.close()


def test_audit_chain_detects_deleted_entry():
    from netsentinel.database.db_service import SessionLocal
    from netsentinel.database.models import AuditLogEntryModel
    from netsentinel.response.audit_logger import audit_logger

    audit_logger.log_event(event_type="TAMPER_TEST_1", details="entry 1", result="OK", operator="TESTER")
    audit_logger.log_event(event_type="TAMPER_TEST_2", details="entry 2", result="OK", operator="TESTER")

    db = SessionLocal()
    restored_needed = False
    saved_row = None
    try:
        entries = db.query(AuditLogEntryModel).order_by(AuditLogEntryModel.id.asc()).all()
        assert len(entries) >= 2
        victim = entries[-2]
        saved_row = dict(
            id=victim.id,
            timestamp=victim.timestamp,
            operator=victim.operator,
            event_type=victim.event_type,
            result=victim.result,
            details=victim.details,
            previous_hash=victim.previous_hash,
            current_hash=victim.current_hash,
        )

        db.delete(victim)
        db.commit()
        restored_needed = True

        integrity = audit_logger.verify_chain_integrity()
        assert integrity["valid"] is False
    finally:
        if restored_needed and saved_row is not None:
            db.add(AuditLogEntryModel(**saved_row))
            db.commit()
        db.close()
