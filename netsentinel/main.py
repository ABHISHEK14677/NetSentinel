"""
NetSentinel - Main Application Entrypoint
Unified Active Threat Protection & Automated Response Engine

Startup order:
  1. Database initialisation
  2. Firewall chain setup (nftables)
  3. ML engine model load (Isolation Forest)
  4. BUM packet capture sensor start (if enabled)
  5. Background expiration worker (temporary block cleanup)
"""

import os
import json
import time
import asyncio
import logging
import threading
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, PlainTextResponse

from netsentinel.config.config import settings
from netsentinel.config.app_paths import ensure_runtime_dirs, get_resource_path
from netsentinel.database.db_service import init_db, SessionLocal
from netsentinel.database.models import (
    BlockedTargetModel, QuarantinedDeviceModel, ApprovalRequestModel,
    ResponseActionModel, AuditLogEntryModel
)
from netsentinel.response.firewall_manager import firewall_manager
from netsentinel.response.rollback_manager import rollback_manager
from netsentinel.api.routes import router as api_router
from netsentinel.api.auth import SERVER_STARTUP_TIME

# ── Logging ──────────────────────────────────────────────────────────────────
class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
if settings.log_format == "json":
    for _handler in logging.getLogger().handlers:
        _handler.setFormatter(_JsonLogFormatter())
logger = logging.getLogger("NetSentinel")

# ── Background workers ────────────────────────────────────────────────────────

async def background_expiration_worker():
    """Periodically scans/expires temporary blocks and reconciles firewall state."""
    from netsentinel.response.reconciliation import firewall_reconciler
    logger.info("Started background expiration & reconciliation worker (cycle: 5 seconds)...")
    cycle = 0
    while True:
        try:
            expired_count = rollback_manager.process_expired_actions()
            if expired_count > 0:
                logger.info(f"Background worker safely expired {expired_count} temporary restrictions.")
            cycle += 1
            if cycle % 6 == 0:  # Every ~30 seconds
                firewall_reconciler.reconcile(auto_heal=False)
        except Exception as e:
            logger.error(f"Error in background expiration worker: {e}")
        await asyncio.sleep(5)


def _start_packet_capture() -> object:
    """
    Initialise and start the BUM packet capture sensor + ML engine.
    Returns the BUMPacketCapture instance (or None if capture disabled / deps missing).
    """
    if not settings.packet_capture_enabled:
        logger.info("BUM packet capture disabled (NETSENTINEL_CAPTURE_ENABLED=false). "
                    "Set env var to 'true' to enable live ML detection.")
        return None

    try:
        from netsentinel.threat_engine.feature_extractor import FeatureExtractor
        from netsentinel.threat_engine.ml_engine import ml_engine
        from netsentinel.threat_engine.packet_capture import BUMPacketCapture, SCAPY_AVAILABLE
        from netsentinel.response.email_notifier import email_notifier
        from netsentinel.response.evidence_collector import evidence_collector

        if not SCAPY_AVAILABLE:
            logger.warning("scapy not installed — BUM packet capture unavailable. "
                           "Install with: pip install scapy")
            return None

        feature_extractor = FeatureExtractor(
            arp_snapshot_path=settings.arp_snapshot_path
        )

        def anomaly_callback(mac: str, feature_vector: dict, prediction: dict):
            """Called by packet_capture when Isolation Forest flags an anomaly."""
            score = prediction.get("anomaly_score", 0)
            logger.warning(
                f"[ML ANOMALY] MAC={mac}  score={score:.1f}  "
                f"confidence={prediction.get('confidence', 0):.2f}"
            )
            # Save PCAP evidence
            pcap_path = evidence_collector.save_anomaly_pcap(mac, score, feature_vector)
            # Send email alert
            email_notifier.send_anomaly_alert(mac, score, feature_vector, pcap_path)

        def spoofing_callback(alerts: list):
            """Called by packet_capture when MAC/IP spoofing is detected."""
            for alert in alerts:
                logger.warning(f"[SPOOF ALERT] {alert}")
                email_notifier.send_spoofing_alert(alert)

        capture = BUMPacketCapture(
            interface=settings.monitored_interface,
            feature_extractor=feature_extractor,
            ml_engine=ml_engine,
            anomaly_callback=anomaly_callback,
            spoofing_callback=spoofing_callback,
        )
        capture.start()
        logger.info(
            f"[✓] BUM packet capture started on interface '{settings.monitored_interface}' "
            f"(window={settings.bum_window_seconds}s)"
        )
        return capture

    except Exception as e:
        logger.error(f"Failed to start packet capture sensor: {e}", exc_info=True)
        return None


# ── App lifespan ──────────────────────────────────────────────────────────────

_capture_instance = None   # module-level reference for status endpoint

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _capture_instance

    # 1. Runtime dirs & Database
    ensure_runtime_dirs()
    logger.info(f"Initializing {settings.app_name} v{settings.version} "
                f"in {settings.protection_mode.value} mode...")
    init_db()

    # 2. Firewall chains
    fw_init = firewall_manager.initialize_chains(dry_run=settings.dry_run_mode)
    logger.info(f"Firewall subsystem: {fw_init.get('message')}")

    # 3. ML engine (try loading saved model)
    try:
        from netsentinel.threat_engine.ml_engine import ml_engine
        if ml_engine.load_model():
            logger.info("[✓] Isolation Forest model loaded from disk.")
        else:
            logger.info("[i] No saved ML model found — will train after "
                        f"{ml_engine.MIN_TRAINING_SAMPLES} capture windows.")
    except Exception as e:
        logger.warning(f"ML engine init skipped: {e}")

    # 4. BUM packet capture sensor (runs in its own threads)
    _capture_instance = _start_packet_capture()
    app.state.capture = _capture_instance

    # 5. Background expiration worker
    worker_task = asyncio.create_task(background_expiration_worker())

    # 6. Startup security posture check
    if not settings.strict_auth:
        logger.warning(
            "[SECURITY] NETSENTINEL_STRICT_AUTH is disabled (local demo mode). "
            "Set NETSENTINEL_STRICT_AUTH=true before exposing beyond a trusted LAN."
        )
    if settings.dashboard_password == "wasteoftime":
        logger.warning(
            "[SECURITY] Default operator password is active. "
            "Set NETSENTINEL_ADMIN_PASSWORD before deploying to production."
        )

    yield  # ── server is live ──

    # Shutdown
    if _capture_instance:
        try:
            _capture_instance.stop()
            logger.info("BUM packet capture stopped.")
        except Exception as e:
            logger.error(f"Error stopping packet capture: {e}")
    worker_task.cancel()
    logger.info("NetSentinel shutdown completed.")


# ── FastAPI app ───────────────────────────────────────────────────────────────

app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description=(
        "Intelligent, policy-controlled Network Intrusion Detection and Prevention System "
        "(NIDS/NIPS) with Isolation Forest ML anomaly detection, live BUM packet capture, "
        "nftables kernel enforcement, and tamper-evident cryptographic audit logging."
    ),
    lifespan=lifespan,
)

# ── Security Headers & CORS Middleware ─────────────────────────────────────────
if settings.cors_origins:
    _allow_credentials = "*" not in settings.cors_origins
    if not _allow_credentials:
        logger.warning(
            "[SECURITY] Wildcard '*' detected in NETSENTINEL_CORS_ORIGINS; "
            "disabling allow_credentials to prevent unsafe cross-origin credential exposure."
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=_allow_credentials,
        allow_methods=["*"],
        allow_headers=["*"],
    )


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    from fastapi.responses import JSONResponse
    from netsentinel.service.lan_access import is_lan_access_enabled

    client_host = request.client.host if request.client else "127.0.0.1"
    is_loopback = client_host in ("127.0.0.1", "::1", "localhost", "testclient")
    if not is_loopback and not is_lan_access_enabled():
        return JSONResponse(
            status_code=403,
            content={"detail": "LAN access is disabled by operator. Only localhost connections are permitted."},
        )

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.get("/metrics", response_class=PlainTextResponse, tags=["Observability"])
async def prometheus_metrics():
    """Exports NetSentinel operational gauges in Prometheus text exposition format."""
    db = SessionLocal()
    try:
        active_blocks = db.query(BlockedTargetModel).filter_by(is_active=True).count()
        quarantined = db.query(QuarantinedDeviceModel).filter_by(is_active=True).count()
        pending_approvals = db.query(ApprovalRequestModel).filter_by(status="PENDING").count()
        verified_actions = db.query(ResponseActionModel).filter_by(verification_status="VERIFIED").count()
        failed_actions = db.query(ResponseActionModel).filter_by(verification_status="FAILED").count()
        audit_entries = db.query(AuditLogEntryModel).count()
    finally:
        db.close()

    uptime = round(time.time() - SERVER_STARTUP_TIME, 2)
    lines = [
        "# HELP netsentinel_active_blocks Number of active firewall blocks",
        "# TYPE netsentinel_active_blocks gauge",
        f"netsentinel_active_blocks {active_blocks}",
        "# HELP netsentinel_quarantined_devices Number of quarantined LAN devices",
        "# TYPE netsentinel_quarantined_devices gauge",
        f"netsentinel_quarantined_devices {quarantined}",
        "# HELP netsentinel_pending_approvals Pending Mode B operator approvals",
        "# TYPE netsentinel_pending_approvals gauge",
        f"netsentinel_pending_approvals {pending_approvals}",
        "# HELP netsentinel_verified_enforcements Total verified response enforcements",
        "# TYPE netsentinel_verified_enforcements counter",
        f"netsentinel_verified_enforcements {verified_actions}",
        "# HELP netsentinel_failed_enforcements Total failed response enforcements",
        "# TYPE netsentinel_failed_enforcements counter",
        f"netsentinel_failed_enforcements {failed_actions}",
        "# HELP netsentinel_audit_entries Total tamper-evident audit ledger entries",
        "# TYPE netsentinel_audit_entries counter",
        f"netsentinel_audit_entries {audit_entries}",
        "# HELP netsentinel_uptime_seconds Process uptime in seconds",
        "# TYPE netsentinel_uptime_seconds gauge",
        f"netsentinel_uptime_seconds {uptime}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(api_router)

# Health / ML / Capture / Email endpoints
try:
    from netsentinel.api.health import all_routers as health_routers
    for r in health_routers:
        app.include_router(r)
    logger.debug("Health/ML/Capture/Email routers registered.")
except ImportError as e:
    logger.warning(f"Health router not available: {e}")

# ── Static files & dashboard ──────────────────────────────────────────────────
app.mount(
    "/static",
    StaticFiles(directory=get_resource_path("web", "static")),
    name="static",
)
templates = Jinja2Templates(directory=get_resource_path("web", "templates"))


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard(request: Request):
    """Renders the primary Active Protection dashboard panel."""
    return templates.TemplateResponse(request, "index.html", {"app_name": settings.app_name})


@app.get("/login", response_class=HTMLResponse)
async def serve_login(request: Request):
    """Renders the NetSentinel Sign In page."""
    return templates.TemplateResponse(request, "login.html", {"app_name": settings.app_name})


if __name__ == "__main__":
    import sys
    import uvicorn
    from netsentinel.service.lan_access import (
        check_port_available,
        format_startup_banner,
        resolve_server_config,
    )

    try:
        cfg = resolve_server_config()
        check_port_available(cfg["host"], cfg["port"])
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    scheme = "https" if (settings.ssl_certfile and settings.ssl_keyfile) else "http"
    print(format_startup_banner(cfg["host"], cfg["port"], scheme=scheme))

    uvicorn_kwargs = {"host": cfg["host"], "port": cfg["port"], "reload": False}
    if settings.ssl_certfile and settings.ssl_keyfile:
        uvicorn_kwargs["ssl_certfile"] = settings.ssl_certfile
        uvicorn_kwargs["ssl_keyfile"] = settings.ssl_keyfile
    try:
        uvicorn.run("netsentinel.main:app", **uvicorn_kwargs)
    except KeyboardInterrupt:
        print("\nNetSentinel Server stopped.")
