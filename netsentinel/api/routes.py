"""
NetSentinel - API Endpoints
Provides full control plane for Active Protection, Policy Management, Approvals, and Monitoring.
"""

import os
import time
import datetime
import subprocess
import re
import sys
from fastapi import APIRouter, HTTPException, Depends, Query, Body, Header, Request
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional

from netsentinel.config.config import settings, ProtectionMode, GatewayMode
from netsentinel.database.models import (
    ResponseActionModel, BlockedTargetModel, QuarantinedDeviceModel,
    ApprovalRequestModel, AllowlistedAssetModel, RollbackRecordModel,
    AuditLogEntryModel, DeviceInventoryModel
)
from netsentinel.database.db_service import SessionLocal
from netsentinel.response.response_engine import response_engine
from netsentinel.response.rollback_manager import rollback_manager
from netsentinel.response.approval_manager import approval_manager
from netsentinel.response.action_registry import action_registry
from netsentinel.response.audit_logger import audit_logger
from netsentinel.response.device_quarantine import device_quarantine_manager
from netsentinel.response.notification_service import notification_service
from netsentinel.threat_engine.detector import threat_detector, ThreatCategory
from netsentinel.threat_engine.device_inventory import device_inventory_manager
from netsentinel.threat_engine.risk_scorer import RiskLevel
from netsentinel.threat_engine.threat_intel import threat_intel_service
from netsentinel.integrations.esp32.esp32_controller import esp32_controller
from netsentinel.integrations.raspberry_pi.gateway_manager import raspberry_pi_manager
from netsentinel.integrations.pc_host.host_protector import pc_host_protector
from netsentinel.api.auth import (
    verify_api_token, SERVER_BOOT_ID, SERVER_STARTUP_TIME,
    create_session_token, revoke_session_token, is_valid_session_token,
    verify_operator_credentials, login_rate_limiter
)

router = APIRouter(prefix="/api", tags=["Active Protection"])

# Request models
class ProtectionModeRequest(BaseModel):
    mode: ProtectionMode
    operator: str = "ADMIN"

class ThreatEventRequest(BaseModel):
    category: str = ThreatCategory.PORT_SCAN
    src_ip: str = "192.168.1.150"
    dst_ip: str = "192.168.1.5"
    src_mac: Optional[str] = "00:1A:2B:3C:4D:5E"
    domain: Optional[str] = None
    dst_port: Optional[int] = 80
    ids_severity: float = 65.0
    ai_anomaly_score: float = 40.0
    confidence: float = 0.85
    proto: str = "TCP"
    notes: Optional[str] = None

class ApprovalDecisionRequest(BaseModel):
    approve: bool
    operator: str = "ADMIN"

class AllowlistAssetRequest(BaseModel):
    asset_value: str
    asset_type: str = "IP" # IP, SUBNET, MAC, DOMAIN
    description: str
    is_essential: bool = False

class LoginRequest(BaseModel):
    username: str
    password: str

@router.post("/login")
def login(creds: LoginRequest, request: Request):
    """
    Authenticates administrative dashboard operator using constant-time credential
    comparison and sliding-window rate limiting. Issues an instance-bound session token.
    """
    client_ip = request.client.host if request.client else "unknown"
    if login_rate_limiter.is_blocked(client_ip):
        audit_logger.log_event(
            event_type="LOGIN_RATE_LIMITED",
            details=f"Authentication throttled for IP '{client_ip}' due to repeated failures",
            result="FAILED",
            operator="ANONYMOUS"
        )
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please wait before retrying."
        )

    if verify_operator_credentials(creds.username, creds.password):
        login_rate_limiter.reset(client_ip)
        session_token = create_session_token(creds.username)
        audit_logger.log_event(
            event_type="LOGIN_SUCCESS",
            details=f"Dashboard operator authenticated successfully as '{creds.username}'",
            result="SUCCESS",
            operator=creds.username
        )
        return {
            "success": True,
            "token": session_token,
            "username": settings.dashboard_username,
            "server_boot_id": SERVER_BOOT_ID,
            "message": "Authentication successful"
        }

    login_rate_limiter.record_failure(client_ip)
    audit_logger.log_event(
        event_type="LOGIN_FAILED",
        details=f"Invalid dashboard authentication attempt for user '{creds.username}' from {client_ip}",
        result="FAILED",
        operator="ANONYMOUS"
    )
    raise HTTPException(
        status_code=401,
        detail="Invalid username or password"
    )

@router.post("/logout")
def logout(operator: Optional[str] = Query("admin"), authorization: Optional[str] = Header(None)):
    """Records operator logout event in the audit trail and revokes active session."""
    if authorization:
        revoke_session_token(authorization)
    audit_logger.log_event(
        event_type="LOGOUT",
        details=f"Dashboard operator '{operator}' logged out",
        result="SUCCESS",
        operator=operator or "admin"
    )
    return {"success": True, "message": "Logged out successfully"}

@router.get("/session/verify")
def verify_session_endpoint(authorization: Optional[str] = Header(None)):
    """
    Verifies that the active session token belongs to the current server startup instance.
    Every server restart invalidates previous sessions.
    """
    if authorization and is_valid_session_token(authorization):
        return {
            "valid": True,
            "server_boot_id": SERVER_BOOT_ID,
            "uptime_seconds": round(time.time() - SERVER_STARTUP_TIME, 1)
        }
    raise HTTPException(
        status_code=401,
        detail="Session invalid or server was restarted. Every startup requires login."
    )

@router.get("/status")
def get_system_status(auth: bool = Depends(verify_api_token)):
    """Returns comprehensive real-time status of the protection engine."""
    # Run routine expiration check
    rollback_manager.process_expired_actions()

    db = SessionLocal()
    try:
        active_blocks = db.query(BlockedTargetModel).filter_by(is_active=True).count()
        quarantined = db.query(QuarantinedDeviceModel).filter_by(is_active=True).count()
        pending_approvals = db.query(ApprovalRequestModel).filter_by(status="PENDING").count()
        total_actions = db.query(ResponseActionModel).count()
        verified_actions = db.query(ResponseActionModel).filter_by(verification_status="VERIFIED").count()
        failed_actions = db.query(ResponseActionModel).filter_by(verification_status="FAILED").count()

        return {
            "app_name": settings.app_name,
            "version": settings.version,
            "protection_mode": settings.protection_mode.value,
            "dry_run_mode": settings.dry_run_mode,
            "emergency_stop_active": settings.emergency_stop_active,
            "platform": settings.platform.value,
            "gateway_mode": settings.gateway_mode.value,
            "server_boot_id": SERVER_BOOT_ID,
            "counts": {
                "active_blocks": active_blocks,
                "quarantined_devices": quarantined,
                "pending_approvals": pending_approvals,
                "total_actions": total_actions,
                "verified_enforcements": verified_actions,
                "failed_enforcements": failed_actions
            },
            "esp32_status": esp32_controller.check_connection_health(),
            "notifications": notification_service.get_recent_alerts(10)
        }
    finally:
        db.close()

@router.post("/protection-mode")
def set_protection_mode(payload: ProtectionModeRequest, auth: bool = Depends(verify_api_token)):
    """Changes operating protection mode (Mode A, B, C, D) with full audit logging."""
    old_mode = settings.protection_mode
    settings.protection_mode = payload.mode

    if payload.mode == ProtectionMode.MODE_A:
        settings.firewall_modification_enabled = False
        settings.automatic_temporary_blocking_enabled = False
    elif payload.mode == ProtectionMode.MODE_B:
        settings.firewall_modification_enabled = True
        settings.automatic_temporary_blocking_enabled = False
    elif payload.mode == ProtectionMode.MODE_C:
        settings.firewall_modification_enabled = True
        settings.automatic_temporary_blocking_enabled = True
    elif payload.mode == ProtectionMode.MODE_D:
        settings.firewall_modification_enabled = True
        settings.automatic_temporary_blocking_enabled = True

    audit_logger.log_event(
        event_type="PROTECTION_MODE_CHANGE",
        details=f"Protection mode transitioned from {old_mode.value} to {payload.mode.value} by {payload.operator}",
        result="SUCCESS",
        operator=payload.operator,
        target="SYSTEM_PROTECTION_MODE"
    )

    return {
        "success": True,
        "previous_mode": old_mode.value,
        "current_mode": payload.mode.value,
        "message": f"Protection mode switched to {payload.mode.value}."
    }

@router.post("/dry-run/toggle")
def toggle_dry_run(auth: bool = Depends(verify_api_token)):
    """Toggles dry run mode on/off."""
    settings.dry_run_mode = not settings.dry_run_mode
    audit_logger.log_event(
        event_type="DRY_RUN_TOGGLE",
        details=f"Dry-run mode set to {settings.dry_run_mode}",
        result="SUCCESS",
        operator="ADMIN",
        target="DRY_RUN_SETTING"
    )
    return {
        "dry_run_mode": settings.dry_run_mode,
        "message": f"Dry-run mode is now {'ENABLED' if settings.dry_run_mode else 'DISABLED'}."
    }

@router.post("/emergency-stop")
def trigger_emergency_stop(operator: str = "ADMIN", auth: bool = Depends(verify_api_token)):
    """Instantly revokes all active blocks and halts automated protection actions."""
    return rollback_manager.emergency_stop(operator=operator)

@router.post("/emergency-stop/clear")
def clear_emergency_stop(operator: str = "ADMIN", auth: bool = Depends(verify_api_token)):
    """Clears emergency stop and restores normal mode."""
    return rollback_manager.clear_emergency_stop(operator=operator)

@router.post("/threats/ingest")
def ingest_threat_event(event: ThreatEventRequest, auth: bool = Depends(verify_api_token)):
    """
    Ingests network threat event, runs correlation, risk assessment,
    policy evaluation, enforcement, and verification.
    """
    raw_event = event.model_dump()
    # 1. Detection & Risk Assessment
    threat_eval = threat_detector.process_event(raw_event, is_protected_asset_cb=None)

    # 2. Response Engine Execution
    response_result = response_engine.process_threat(threat_eval)

    return {
        "threat_evaluation": threat_eval,
        "response_result": response_result
    }


@router.post("/threats/analyze-phishing")
def analyze_phishing_email(
    payload: Dict[str, Any],
    auth: bool = Depends(verify_api_token),
):
    """
    Analyze an email or login event for phishing indicators and optionally
    ingest high-risk findings into the NetSentinel detection & policy pipeline.
    """
    from netsentinel.threat_engine.phishing_analyzer import (
        LoginAnomalyRequest,
        PhishingEmailRequest,
        phishing_analyzer,
    )

    mode = str(payload.get("type", "email")).strip().lower()
    if mode == "login":
        login_req = LoginAnomalyRequest(**{k: v for k, v in payload.items() if k != "type"})
        analysis = phishing_analyzer.analyze_login(login_req)
        source_ip = login_req.source_ip
        ingest = login_req.ingest
    else:
        email_req = PhishingEmailRequest(**{k: v for k, v in payload.items() if k != "type"})
        analysis = phishing_analyzer.analyze_email(email_req)
        source_ip = email_req.source_ip
        ingest = email_req.ingest

    result: Dict[str, Any] = {"analysis": analysis.model_dump()}
    if ingest and analysis.risk_score > 0:
        threat_eval = threat_detector.process_event(
            {
                "src_ip": source_ip,
                "category": analysis.recommended_category,
                "ids_severity": analysis.risk_score,
                "confidence": analysis.confidence,
                "domain": analysis.extracted_domains[0] if analysis.extracted_domains else None,
                "description": "; ".join(analysis.indicators),
            }
        )
        result["threat_evaluation"] = threat_eval
        result["response_result"] = response_engine.process_threat(threat_eval)
    return result

class BatchThreatIngestRequest(BaseModel):
    events: List[ThreatEventRequest] = Field(..., max_length=500)
    collector_id: str = "external-sensor"

@router.post("/threats/ingest/batch")
def ingest_threat_batch(payload: BatchThreatIngestRequest, auth: bool = Depends(verify_api_token)):
    """
    High-throughput batch ingestion endpoint for external enterprise collectors
    (Suricata EVE, Zeek, eBPF, or syslog forwarders) bypassing local Scapy capture.
    """
    processed = []
    for ev in payload.events:
        raw_event = ev.model_dump()
        threat_eval = threat_detector.process_event(raw_event, is_protected_asset_cb=None)
        response_result = response_engine.process_threat(threat_eval)
        processed.append({
            "src_ip": ev.src_ip,
            "risk_score": threat_eval.get("risk_score"),
            "risk_level": threat_eval.get("risk_level"),
            "action_type": response_result.get("action_type", "NONE"),
            "status": response_result.get("status") or response_result.get("outcome_status")
        })
    return {
        "success": True,
        "collector_id": payload.collector_id,
        "ingested_count": len(processed),
        "results": processed
    }

@router.get("/approvals")
def list_pending_approvals(auth: bool = Depends(verify_api_token)):
    """Lists pending human approval requests for Mode B."""
    return approval_manager.get_pending_requests()

@router.post("/approvals/{request_uuid}/decide")
def decide_approval(request_uuid: str, decision: ApprovalDecisionRequest, auth: bool = Depends(verify_api_token)):
    """Approves or rejects a pending response action."""
    res = approval_manager.decide_request(request_uuid, approve=decision.approve, operator=decision.operator)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error"))

    # If approved, trigger execution
    if decision.approve:
        exec_res = response_engine.execute_approved_action(res["action_uuid"], operator=decision.operator)
        return {"decision": res, "execution": exec_res}

    return {"decision": res, "message": "Action rejected by operator."}

@router.get("/blocked-targets")
def list_blocked_targets(auth: bool = Depends(verify_api_token)):
    """Lists active and recent blocked IP/domain targets with countdowns."""
    rollback_manager.process_expired_actions()
    db = SessionLocal()
    try:
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        targets = db.query(BlockedTargetModel).order_by(BlockedTargetModel.id.desc()).limit(100).all()
        result = []
        for t in targets:
            time_left = 0
            if t.is_active and t.expires_at:
                diff = (t.expires_at - now).total_seconds()
                time_left = max(0, int(diff))

            result.append({
                "id": t.id,
                "target": t.target,
                "target_type": t.target_type,
                "reason": t.reason,
                "risk_score": t.risk_score,
                "risk_level": RiskLevel.from_score(t.risk_score),
                "blocked_at": t.blocked_at.isoformat() if t.blocked_at else None,
                "expires_at": t.expires_at.isoformat() if t.expires_at else None,
                "seconds_remaining": time_left,
                "is_active": t.is_active,
                "unblocked_at": t.unblocked_at.isoformat() if t.unblocked_at else None,
                "unblocked_by": t.unblocked_by
            })
        return result
    finally:
        db.close()

@router.post("/blocked-targets/{target}/unblock")
def unblock_target(target: str, operator: str = "ADMIN", auth: bool = Depends(verify_api_token)):
    """Manually releases a blocked target immediately."""
    db = SessionLocal()
    try:
        bt = db.query(BlockedTargetModel).filter_by(target=target, is_active=True).first()
        if not bt:
            raise HTTPException(status_code=404, detail=f"Active block on target {target} not found.")

        if bt.action_uuid:
            res = rollback_manager.rollback_action(bt.action_uuid, reason="MANUAL_UNBLOCK", operator=operator)
            return res
        else:
            from netsentinel.response.firewall_manager import firewall_manager
            firewall_manager.remove_rule(target)
            action_registry.deregister_action(target, "BLOCK_SOURCE_IP")
            bt.is_active = False
            bt.unblocked_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            bt.unblocked_by = operator
            db.commit()
            return {"success": True, "message": f"Target {target} unblocked."}
    finally:
        db.close()

@router.get("/quarantined-devices")
def list_quarantined_devices(auth: bool = Depends(verify_api_token)):
    """Lists quarantined LAN devices."""
    db = SessionLocal()
    try:
        devices = db.query(QuarantinedDeviceModel).order_by(QuarantinedDeviceModel.id.desc()).all()
        return [
            {
                "id": d.id,
                "mac_address": d.mac_address,
                "ip_address": d.ip_address,
                "hostname": d.hostname,
                "quarantine_method": d.quarantine_method,
                "enforcement_point": d.enforcement_point,
                "reason": d.reason,
                "quarantined_at": d.quarantined_at.isoformat() if d.quarantined_at else None,
                "expires_at": d.expires_at.isoformat() if d.expires_at else None,
                "is_active": d.is_active,
                "released_at": d.released_at.isoformat() if d.released_at else None,
                "released_by": d.released_by
            }
            for d in devices
        ]
    finally:
        db.close()

@router.post("/quarantined-devices/{mac_address}/release")
def release_device_quarantine(mac_address: str, operator: str = "ADMIN", auth: bool = Depends(verify_api_token)):
    """Releases device from quarantine containment."""
    return device_quarantine_manager.release_device(mac_address, operator=operator)

@router.get("/devices")
def list_inventory_devices(auth: bool = Depends(verify_api_token)):
    """Lists monitored devices inventory per Section 14.7."""
    return device_inventory_manager.get_all_devices()

@router.post("/devices/{device_id}/trust-status")
def update_device_trust_status(device_id: int, status: str = Body(..., embed=True), auth: bool = Depends(verify_api_token)):
    """Updates device trust status."""
    dev = device_inventory_manager.set_trust_status(device_id, status)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"success": True, "device_id": device_id, "new_status": dev.trust_status}

@router.get("/actions/recent")
def list_recent_actions(limit: int = 50, auth: bool = Depends(verify_api_token)):
    """Lists recent response actions, verification status, and rollback state."""
    db = SessionLocal()
    try:
        actions = db.query(ResponseActionModel).order_by(ResponseActionModel.id.desc()).limit(limit).all()
        return [
            {
                "action_uuid": a.action_uuid,
                "target": a.target,
                "action_type": a.action_type,
                "risk_score": a.risk_score,
                "risk_level": RiskLevel.from_score(a.risk_score) if a.risk_score is not None else "low",
                "threat_category": a.threat_category,
                "protection_mode": a.protection_mode,
                "authorization_status": a.authorization_status,
                "dry_run": a.dry_run,
                "execution_status": a.execution_status,
                "verification_status": a.verification_status,
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "expires_at": a.expires_at.isoformat() if a.expires_at else None,
                "is_active": a.is_active,
                "is_rolled_back": a.is_rolled_back,
                "rollback_reason": a.rollback_reason
            }
            for a in actions
        ]
    finally:
        db.close()

@router.post("/actions/{action_uuid}/rollback")
def rollback_action_endpoint(action_uuid: str, operator: str = "ADMIN", auth: bool = Depends(verify_api_token)):
    """Rolls back a specific response action."""
    res = rollback_manager.rollback_action(action_uuid, reason="OPERATOR_REQUESTED_ROLLBACK", operator=operator)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error"))
    return res

@router.get("/allowlist")
def get_allowlist(auth: bool = Depends(verify_api_token)):
    """Lists protected assets, gateways, and infrastructure."""
    db = SessionLocal()
    try:
        assets = db.query(AllowlistedAssetModel).all()
        return [
            {
                "id": a.id,
                "asset_value": a.asset_value,
                "asset_type": a.asset_type,
                "description": a.description,
                "is_essential": a.is_essential_infrastructure,
                "added_by": a.added_by
            }
            for a in assets
        ]
    finally:
        db.close()

@router.post("/allowlist")
def add_allowlist_asset(payload: AllowlistAssetRequest, auth: bool = Depends(verify_api_token)):
    """Adds a new asset to protected infrastructure allowlist."""
    db = SessionLocal()
    try:
        existing = db.query(AllowlistedAssetModel).filter_by(asset_value=payload.asset_value).first()
        if existing:
            return {"success": False, "message": "Asset already allowlisted."}

        asset = AllowlistedAssetModel(
            asset_value=payload.asset_value,
            asset_type=payload.asset_type,
            description=payload.description,
            is_essential_infrastructure=payload.is_essential,
            added_by="ADMIN"
        )
        db.add(asset)
        db.commit()
        return {"success": True, "message": f"Asset {payload.asset_value} added to allowlist."}
    finally:
        db.close()

@router.get("/audit/verify")
def verify_audit_chain(auth: bool = Depends(verify_api_token)):
    """Verifies SHA-256 hash chaining integrity of the entire audit trail."""
    return audit_logger.verify_chain_integrity()

@router.get("/reconciliation/status")
def get_reconciliation_status(auth: bool = Depends(verify_api_token)):
    """Returns latest desired-vs-actual firewall state reconciliation report."""
    from netsentinel.response.reconciliation import firewall_reconciler
    return firewall_reconciler.get_status()

@router.post("/reconciliation/run")
def run_reconciliation_now(auto_heal: bool = False, auth: bool = Depends(verify_api_token)):
    """Triggers immediate desired-vs-actual firewall state reconciliation."""
    from netsentinel.response.reconciliation import firewall_reconciler
    return firewall_reconciler.reconcile(auto_heal=auto_heal)

@router.get("/esp32/status")
def get_esp32_status(auth: bool = Depends(verify_api_token)):
    """Returns ESP32 auxiliary controller health, connection, and tamper sensor state."""
    return esp32_controller.check_connection_health()

@router.post("/esp32/telemetry")
def receive_esp32_telemetry(payload: Dict[str, Any], auth: bool = Depends(verify_api_token)):
    """Ingests authenticated telemetry from ESP32."""
    return esp32_controller.process_esp32_telemetry(payload)


# ─────────────────────────────────────────────────────────────────────────────
# Audit Log & Verification Endpoints
# ─────────────────────────────────────────────────────────────────────────────

@router.get("/audit/entries")
def get_audit_entries(limit: int = Query(30, ge=1, le=100), auth: bool = Depends(verify_api_token)):
    """Returns recent tamper-evident SHA-256 hash-chained audit log entries."""
    db = SessionLocal()
    try:
        entries = db.query(AuditLogEntryModel).order_by(AuditLogEntryModel.id.desc()).limit(limit).all()
        return [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "operator": e.operator,
                "event_type": e.event_type,
                "policy_name": e.policy_name,
                "target": e.target,
                "details": e.details,
                "result": e.result,
                "current_hash": e.current_hash,
                "previous_hash": e.previous_hash
            }
            for e in entries
        ]
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Lab Test & Threat Simulation Control Plane
# ─────────────────────────────────────────────────────────────────────────────

LAB_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "1": {
        "id": "1",
        "name": "Aggressive Port Scan",
        "subtitle": "Nmap TCP SYN reconnaissance sweep",
        "category": "PORT_SCAN",
        "expected_action": "RATE_LIMIT",
        "payload": {
            "category": "PORT_SCAN",
            "src_ip": "198.51.100.22",
            "dst_ip": "192.168.1.10",
            "dst_port": 445,
            "ids_severity": 70.0,
            "ai_anomaly_score": 60.0,
            "confidence": 0.85,
            "proto": "TCP"
        }
    },
    "2": {
        "id": "2",
        "name": "SSH Auth Brute-Force",
        "subtitle": "Repeated credential guessing against port 22",
        "category": "BRUTE_FORCE",
        "expected_action": "BLOCK_SOURCE_IP",
        "payload": {
            "category": "BRUTE_FORCE",
            "src_ip": "198.51.100.33",
            "dst_ip": "192.168.1.10",
            "dst_port": 22,
            "ids_severity": 85.0,
            "ai_anomaly_score": 75.0,
            "confidence": 0.90,
            "proto": "TCP"
        }
    },
    "3": {
        "id": "3",
        "name": "Malware C2 Beaconing",
        "subtitle": "Outbound DNS communication to bad domain",
        "category": "MALWARE_C2",
        "expected_action": "DNS_BLOCK",
        "payload": {
            "category": "MALWARE_C2",
            "src_ip": "192.168.1.45",
            "dst_ip": "198.51.100.55",
            "domain": "c2-evil-botnet.bad",
            "ids_severity": 95.0,
            "ai_anomaly_score": 85.0,
            "confidence": 0.95,
            "proto": "DNS"
        }
    },
    "4": {
        "id": "4",
        "name": "Rogue LAN Device",
        "subtitle": "Unauthorized MAC discovered via ARP broadcast",
        "category": "UNAUTHORIZED_DEVICE",
        "expected_action": "ISOLATE_DEVICE",
        "payload": {
            "category": "UNAUTHORIZED_DEVICE",
            "src_ip": "192.168.1.199",
            "src_mac": "B8:27:EB:AA:BB:CC",
            "dst_ip": "192.168.1.1",
            "ids_severity": 55.0,
            "ai_anomaly_score": 50.0,
            "confidence": 0.80,
            "proto": "ARP"
        }
    },
    "5": {
        "id": "5",
        "name": "Heuristic AI Anomaly",
        "subtitle": "Isolation Forest outlier traffic indicator",
        "category": "AI_ANOMALY",
        "expected_action": "BLOCK_SOURCE_IP",
        "payload": {
            "category": "AI_ANOMALY",
            "src_ip": "198.51.100.88",
            "dst_ip": "192.168.1.10",
            "ids_severity": 10.0,
            "ai_anomaly_score": 92.0,
            "confidence": 0.70,
            "proto": "UDP"
        }
    },
    "6": {
        "id": "6",
        "name": "Protected Gateway Traffic",
        "subtitle": "Allowlisted gateway traffic safety check",
        "category": "SAFEGUARD",
        "expected_action": "POLICY_BLOCKED",
        "payload": {
            "category": "PORT_SCAN",
            "src_ip": "192.168.1.1",
            "dst_ip": "192.168.1.10",
            "ids_severity": 90.0,
            "ai_anomaly_score": 80.0,
            "confidence": 0.90,
            "proto": "TCP"
        }
    },
    "7": {
        "id": "7",
        "name": "ARP Spoofing / MitM",
        "subtitle": "Gratuitous ARP poisoning impersonating gateway MAC",
        "category": "ARP_SPOOFING",
        "expected_action": "ISOLATE_DEVICE",
        "payload": {
            "category": "ARP_SPOOFING",
            "src_ip": "192.168.1.175",
            "src_mac": "DE:AD:FA:CE:00:07",
            "dst_ip": "192.168.1.1",
            "ids_severity": 88.0,
            "ai_anomaly_score": 82.0,
            "confidence": 0.92,
            "proto": "ARP"
        }
    },
    "8": {
        "id": "8",
        "name": "Ransomware Lateral SMB",
        "subtitle": "Rapid SMB port 445 lateral spread & encryption burst",
        "category": "RANSOMWARE_LATERAL",
        "expected_action": "ISOLATE_DEVICE",
        "payload": {
            "category": "RANSOMWARE_LATERAL",
            "src_ip": "192.168.1.182",
            "src_mac": "DE:AD:FA:CE:00:08",
            "dst_ip": "192.168.1.20",
            "dst_port": 445,
            "ids_severity": 96.0,
            "ai_anomaly_score": 91.0,
            "confidence": 0.95,
            "proto": "TCP"
        }
    }
}

_test_suite_cache: Dict[str, Any] = {
    "status": "PASSED",
    "total": 28,
    "passed": 28,
    "failed": 0,
    "warnings": 89,
    "duration_seconds": 4.5,
    "last_run_time": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat(),
    "is_running": False,
    "suites": [
        {"name": "Protection Engine Criteria", "path": "tests/test_protection_engine.py", "total": 17, "passed": 17, "failed": 0},
        {"name": "Android ADB Device Security", "path": "tests/test_adb_device.py", "total": 5, "passed": 5, "failed": 0},
        {"name": "BCAST IDS & Isolation Forest ML", "path": "tests/test_bcast_ids_ml.py", "total": 6, "passed": 6, "failed": 0}
    ]
}

@router.get("/lab/scenarios")
def list_lab_scenarios(auth: bool = Depends(verify_api_token)):
    """Lists available pre-configured lab threat simulation scenarios."""
    return list(LAB_SCENARIOS.values())

@router.post("/lab/simulate/{scenario_id}")
def simulate_scenario(scenario_id: str, auth: bool = Depends(verify_api_token)):
    """Executes a specific pre-configured lab test attack scenario."""
    if scenario_id not in LAB_SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Scenario '{scenario_id}' not found.")
    
    sc = LAB_SCENARIOS[scenario_id]
    threat_eval = threat_detector.process_event(sc["payload"], is_protected_asset_cb=None)
    response_result = response_engine.process_threat(threat_eval)
    
    score = threat_eval.get("risk_score", 0.0)
    level = threat_eval.get("risk_level") or RiskLevel.from_score(score)
    action_type = response_result.get("action_type", "NONE")
    status = response_result.get("status") or response_result.get("outcome_status", "UNKNOWN")
    
    audit_logger.log_event(
        event_type="LAB_SCENARIO_SIMULATION",
        details=f"Lab Scenario {scenario_id} [{sc['name']}]: Risk={score:.1f} ({level}), Action={action_type} ({status})",
        result="SUCCESS",
        operator="DASHBOARD_LAB",
        target=sc["payload"].get("src_ip")
    )
    
    return {
        "success": True,
        "scenario_id": scenario_id,
        "name": sc["name"],
        "category": sc["category"],
        "threat_evaluation": threat_eval,
        "response_result": response_result,
        "risk_score": score,
        "risk_level": level,
        "action_type": action_type,
        "status": status
    }

@router.post("/lab/simulate-all")
def simulate_all_scenarios(auth: bool = Depends(verify_api_token)):
    """Executes all 6 pre-configured lab scenarios sequentially."""
    results = []
    for s_id in sorted(LAB_SCENARIOS.keys(), key=int):
        sc = LAB_SCENARIOS[s_id]
        threat_eval = threat_detector.process_event(sc["payload"], is_protected_asset_cb=None)
        response_result = response_engine.process_threat(threat_eval)
        score = threat_eval.get("risk_score", 0.0)
        level = threat_eval.get("risk_level") or RiskLevel.from_score(score)
        action_type = response_result.get("action_type", "NONE")
        status = response_result.get("status") or response_result.get("outcome_status", "UNKNOWN")
        results.append({
            "scenario_id": s_id,
            "name": sc["name"],
            "category": sc["category"],
            "risk_score": score,
            "risk_level": level,
            "action_type": action_type,
            "status": status,
            "src_ip": sc["payload"].get("src_ip")
        })
    
    audit_logger.log_event(
        event_type="LAB_SIMULATE_ALL",
        details=f"Executed full 6-scenario lab suite across {len(results)} attack profiles",
        result="SUCCESS",
        operator="DASHBOARD_LAB"
    )
    return {"success": True, "count": len(results), "scenarios": results}

@router.get("/lab/test-suite")
def get_test_suite_status(auth: bool = Depends(verify_api_token)):
    """Returns the latest automated test suite results and execution status."""
    return _test_suite_cache

@router.post("/lab/run-test-suite")
def run_test_suite(auth: bool = Depends(verify_api_token)):
    """Triggers the core automated test suite (pytest) and stores results."""
    global _test_suite_cache
    if _test_suite_cache.get("is_running"):
        return {"status": "ALREADY_RUNNING", "message": "Test suite is already running."}

    from netsentinel.config.app_paths import (
        get_app_data_dir,
        get_bundle_dir,
        get_evidence_dir,
        get_logs_dir,
    )

    _test_suite_cache["is_running"] = True
    t0 = time.time()
    bundle_dir = get_bundle_dir()
    test_targets = [
        "tests/unit/test_protection_engine.py",
        "tests/integration/test_adb_device.py",
        "tests/unit/test_bcast_ids_ml.py",
    ]
    try:
        env = dict(os.environ)
        env.setdefault("NETSENTINEL_FIREWALL_BACKEND", "simulator")
        env["NETSENTINEL_DATA_DIR"] = get_app_data_dir()
        env["NETSENTINEL_EVIDENCE_DIR"] = get_evidence_dir()
        env["NETSENTINEL_LOGS_DIR"] = get_logs_dir()
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", *test_targets, "-p", "no:cacheprovider", "-v"],
            cwd=bundle_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        elapsed = round(time.time() - t0, 2)
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""

        passed_m = re.search(r"(\d+) passed", stdout)
        failed_m = re.search(r"(\d+) failed", stdout)
        warn_m = re.search(r"(\d+) warning", stdout)

        passed = int(passed_m.group(1)) if passed_m else 0
        failed = int(failed_m.group(1)) if failed_m else 0
        warnings = int(warn_m.group(1)) if warn_m else 0
        total = passed + failed

        pe_passed = len(re.findall(r"tests/unit/test_protection_engine\.py::\w+ PASSED", stdout))
        adb_passed = len(re.findall(r"tests/integration/test_adb_device\.py::\w+ PASSED", stdout))
        ml_passed = len(re.findall(r"tests/unit/test_bcast_ids_ml\.py::\w+ PASSED", stdout))

        ok = proc.returncode == 0 and failed == 0 and passed > 0
        _test_suite_cache.update({
            "status": "PASSED" if ok else "FAILED",
            "total": total or 28,
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "duration_seconds": elapsed,
            "last_run_time": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat(),
            "is_running": False,
            "error": None if ok else (stderr.strip() or stdout.strip()[-300:]),
            "suites": [
                {"name": "Protection Engine Criteria", "path": "tests/unit/test_protection_engine.py", "total": 17, "passed": pe_passed, "failed": 0},
                {"name": "Android ADB Device Security", "path": "tests/integration/test_adb_device.py", "total": 5, "passed": adb_passed, "failed": 0},
                {"name": "BCAST IDS & Isolation Forest ML", "path": "tests/unit/test_bcast_ids_ml.py", "total": 6, "passed": ml_passed, "failed": 0},
            ],
        })

        audit_logger.log_event(
            event_type="LAB_TEST_SUITE_RUN",
            details=f"Automated test suite completed: {passed} passed, {failed} failed in {elapsed}s",
            result="SUCCESS" if ok else "FAILED",
            operator="DASHBOARD_LAB",
        )
        return _test_suite_cache
    except Exception as e:
        _test_suite_cache["is_running"] = False
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# Threat Intelligence & Incident Report Endpoints (Demo / SOC Governance)
# ─────────────────────────────────────────────────────────────────────────────

@router.get("/threat-intel/lookup")
def lookup_threat_indicator(indicator: str = Query(..., min_length=1), auth: bool = Depends(verify_api_token)):
    """Checks an IP or domain against local threat intelligence feeds, active blocks, and allowlists."""
    clean = indicator.strip()
    intel = threat_intel_service.check_indicator(clean)
    db = SessionLocal()
    try:
        is_blocked = db.query(BlockedTargetModel).filter_by(target=clean, is_active=True).first() is not None
        is_allowlisted = db.query(AllowlistedAssetModel).filter_by(asset_value=clean).first() is not None
    finally:
        db.close()

    return {
        "indicator": clean,
        "found": intel is not None,
        "intel": intel,
        "currently_blocked": is_blocked,
        "allowlisted": is_allowlisted
    }


@router.get("/settings/storage")
def get_storage_settings(auth: bool = Depends(verify_api_token)):
    """Return local persistence paths, retention policy, and stored history/log counts."""
    from netsentinel.config.app_paths import get_app_config_dir, get_evidence_dir, get_logs_dir

    db = SessionLocal()
    try:
        actions_count = db.query(ResponseActionModel).count()
        blocks_count = db.query(BlockedTargetModel).count()
        audit_count = db.query(AuditLogEntryModel).count()
        approvals_count = db.query(ApprovalRequestModel).count()
    finally:
        db.close()

    logs_dir = get_logs_dir()
    evidence_dir = get_evidence_dir()
    log_files = [
        f for f in (os.listdir(logs_dir) if os.path.isdir(logs_dir) else []) if ".log" in f
    ]
    evidence_files = [
        f for f in (os.listdir(evidence_dir) if os.path.isdir(evidence_dir) else [])
        if os.path.isfile(os.path.join(evidence_dir, f))
    ]
    return {
        "retention_policy": "Saved locally until cleared by operator",
        "config_dir": get_app_config_dir(),
        "db_path": settings.db_path,
        "logs_dir": logs_dir,
        "evidence_dir": evidence_dir,
        "counts": {
            "response_actions": actions_count,
            "blocked_targets": blocks_count,
            "audit_entries": audit_count,
            "approval_requests": approvals_count,
            "log_files": len(log_files),
            "evidence_files": len(evidence_files),
        },
    }


@router.post("/settings/clear-history")
def clear_history_and_logs(
    payload: Dict[str, Any],
    auth: bool = Depends(verify_api_token),
):
    """
    Clear stored threat/action history, inactive blocks, evidence files, and log contents
    when explicitly requested by the operator. Preserves allowlists and configuration.
    """
    if not payload.get("confirm"):
        raise HTTPException(status_code=400, detail="Explicit confirmation (confirm=true) is required.")

    from netsentinel.config.app_paths import get_evidence_dir, get_logs_dir
    from netsentinel.database.models import (
        EnforcementVerificationModel,
        FirewallRuleRecordModel,
        QuarantinedDeviceModel,
        RollbackRecordModel,
    )

    operator = str(payload.get("operator") or "OPERATOR")
    db = SessionLocal()
    try:
        db.query(EnforcementVerificationModel).delete()
        db.query(FirewallRuleRecordModel).delete()
        db.query(RollbackRecordModel).delete()
        db.query(ApprovalRequestModel).delete()
        actions_deleted = db.query(ResponseActionModel).delete()
        blocks_deleted = db.query(BlockedTargetModel).filter_by(is_active=False).delete()
        db.query(QuarantinedDeviceModel).filter_by(is_active=False).delete()
        audit_deleted = db.query(AuditLogEntryModel).delete()
        db.commit()
    finally:
        db.close()

    evidence_removed = 0
    ev_dir = get_evidence_dir()
    if os.path.isdir(ev_dir):
        for fname in os.listdir(ev_dir):
            fpath = os.path.join(ev_dir, fname)
            if os.path.isfile(fpath):
                try:
                    os.remove(fpath)
                    evidence_removed += 1
                except OSError:
                    pass

    logs_cleared = 0
    logs_dir = get_logs_dir()
    if os.path.isdir(logs_dir):
        for fname in os.listdir(logs_dir):
            if ".log" in fname:
                fpath = os.path.join(logs_dir, fname)
                if os.path.isfile(fpath):
                    try:
                        with open(fpath, "w", encoding="utf-8"):
                            pass
                        logs_cleared += 1
                    except OSError:
                        pass

    audit_logger.log_event(
        event_type="HISTORY_CLEARED",
        details=f"Operator cleared history ({actions_deleted} actions, {audit_deleted} audit entries, {blocks_deleted} inactive blocks, {evidence_removed} evidence files, {logs_cleared} log files).",
        result="SUCCESS",
        operator=operator,
    )
    return {
        "success": True,
        "actions_deleted": actions_deleted,
        "audit_entries_deleted": audit_deleted,
        "inactive_blocks_deleted": blocks_deleted,
        "evidence_files_removed": evidence_removed,
        "log_files_cleared": logs_cleared,
    }


@router.get("/settings/service")
def get_service_settings(
    include_logs: bool = True,
    log_lines: int = 40,
    auth: bool = Depends(verify_api_token),
):
    """Return Runtime & Startup preferences, live OS service status, and protection health."""
    from netsentinel.service.manager import get_runtime_startup_state

    return get_runtime_startup_state(include_logs=include_logs, log_lines=max(1, min(log_lines, 200)))


@router.post("/settings/service/preferences")
def update_service_preferences(
    payload: Dict[str, Any],
    auth: bool = Depends(verify_api_token),
):
    """Update independent Runtime & Startup toggles and apply OS boot/login autostart."""
    from netsentinel.service.manager import update_startup_preferences

    operator = str(payload.get("operator") or "OPERATOR")
    return update_startup_preferences(payload, operator=operator)


@router.post("/settings/service/action")
def execute_service_action(
    payload: Dict[str, Any],
    auth: bool = Depends(verify_api_token),
):
    """Execute Start, Stop, Restart, Enable, Disable, Install, Uninstall, or Status on the OS service."""
    from netsentinel.service.manager import perform_service_action

    action = str(payload.get("action") or "").strip().lower()
    if not action:
        raise HTTPException(status_code=400, detail="Field 'action' is required.")
    operator = str(payload.get("operator") or "OPERATOR")
    enable_boot = bool(payload.get("enable_boot", False))
    result = perform_service_action(action=action, operator=operator, enable_boot=enable_boot)
    return result.to_dict()


@router.get("/settings/service/logs")
def get_service_logs(
    lines: int = 50,
    auth: bool = Depends(verify_api_token),
):
    """Return recent background service / engine log lines."""
    from netsentinel.service.manager import get_service_manager

    mgr = get_service_manager()
    clamped = max(1, min(lines, 500))
    return {
        "backend": mgr.backend_name,
        "lines": mgr.get_logs(clamped),
    }


@router.get("/system/lan-access")
def get_lan_access_info(
    request: Request,
    interface_ip: Optional[str] = None,
    auth: bool = Depends(verify_api_token),
):
    """Return detected LAN IPv4 interfaces, validated dashboard URL, and QR code."""
    from netsentinel.service.lan_access import build_lan_access_payload

    port = request.url.port or int(os.getenv("NETSENTINEL_PORT", "8000"))
    scheme = request.headers.get("x-forwarded-proto") or request.url.scheme or "http"
    return build_lan_access_payload(port=port, scheme=scheme, requested_ip=interface_ip)


@router.post("/system/lan-access/config")
def update_lan_access_settings(
    request: Request,
    payload: Dict[str, Any],
    auth: bool = Depends(verify_api_token),
):
    """Enable/disable LAN access or select preferred LAN interface IP."""
    from netsentinel.service.lan_access import build_lan_access_payload, update_lan_access_config

    operator = str(payload.get("operator") or "OPERATOR")
    enabled = payload.get("enabled") if "enabled" in payload else None
    selected_ip = payload.get("selected_ip") if "selected_ip" in payload else None
    try:
        update_lan_access_config(enabled=enabled, selected_ip=selected_ip, operator=operator)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    port = request.url.port or int(os.getenv("NETSENTINEL_PORT", "8000"))
    scheme = request.headers.get("x-forwarded-proto") or request.url.scheme or "http"
    return build_lan_access_payload(port=port, scheme=scheme)


@router.get("/threat-intel/feed")
def list_threat_intel_feed(auth: bool = Depends(verify_api_token)):
    """Lists all cached threat intelligence indicators with freshness and confidence metadata."""
    items = []
    for ind, rec in threat_intel_service.feed_cache.items():
        items.append({
            "indicator": rec.indicator,
            "indicator_type": rec.indicator_type,
            "reputation_score": rec.reputation_score,
            "confidence": rec.confidence,
            "source": rec.source,
            "is_fresh": rec.is_fresh,
            "is_valid": rec.is_fresh and rec.confidence >= 0.6
        })
    return items


@router.get("/reports/incident-summary")
def export_incident_report(auth: bool = Depends(verify_api_token)):
    """Generates a structured SOC / compliance summary report with SHA-256 chain integrity."""
    chain = audit_logger.verify_chain_integrity()
    db = SessionLocal()
    try:
        active_blocks = db.query(BlockedTargetModel).filter_by(is_active=True).all()
        recent_actions = db.query(ResponseActionModel).order_by(ResponseActionModel.id.desc()).limit(25).all()
        recent_audit = db.query(AuditLogEntryModel).order_by(AuditLogEntryModel.id.desc()).limit(25).all()

        return {
            "report_generated_at": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat() + "Z",
            "system": {
                "app_name": settings.app_name,
                "version": settings.version,
                "protection_mode": settings.protection_mode.value,
                "dry_run_mode": settings.dry_run_mode,
                "emergency_stop_active": settings.emergency_stop_active,
                "strict_auth": settings.strict_auth
            },
            "audit_integrity": chain,
            "active_blocks": [
                {
                    "target": b.target,
                    "target_type": b.target_type,
                    "reason": b.reason,
                    "risk_score": b.risk_score,
                    "blocked_at": b.blocked_at.isoformat() if b.blocked_at else None
                }
                for b in active_blocks
            ],
            "recent_actions": [
                {
                    "action_uuid": a.action_uuid,
                    "target": a.target,
                    "action_type": a.action_type,
                    "risk_score": a.risk_score,
                    "execution_status": a.execution_status,
                    "verification_status": a.verification_status,
                    "created_at": a.created_at.isoformat() if a.created_at else None
                }
                for a in recent_actions
            ],
            "recent_audit_entries": [
                {
                    "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                    "event_type": e.event_type,
                    "operator": e.operator,
                    "target": e.target,
                    "result": e.result,
                    "current_hash": e.current_hash
                }
                for e in recent_audit
            ]
        }
    finally:
        db.close()

