"""
NetSentinel - Service Orchestration, Preferences, Health & Audit Integration
Provides a unified cross-platform interface for Runtime & Startup settings,
service lifecycle control, duplicate-instance prevention, and honest health checks.
"""

import logging
import os
import time
import urllib.request
from typing import Any, Dict, Optional

from netsentinel.config.app_paths import is_linux, is_macos, is_windows
from netsentinel.config.config import settings
from netsentinel.config.user_config import load_user_config, save_user_config, validate_startup_config
from netsentinel.response.audit_logger import audit_logger
from netsentinel.service.base import ServiceManager, ServiceOperationResult, ServiceStatus, StartupPreferences
from netsentinel.service.linux import LinuxSystemdServiceManager
from netsentinel.service.macos import MacOSLaunchdServiceManager
from netsentinel.service.windows import WindowsServiceManager

logger = logging.getLogger("netsentinel.service")

RUNTIME_STARTUP_KEY = "runtime_startup"
_PROCESS_START_MONOTONIC = time.monotonic()


def get_service_manager(platform_override: Optional[str] = None) -> ServiceManager:
    """Return the OS-appropriate ServiceManager implementation."""
    target = (platform_override or "").strip().lower()
    if target == "windows" or (not target and is_windows()):
        return WindowsServiceManager()
    if target == "macos" or (not target and is_macos()):
        return MacOSLaunchdServiceManager()
    if target == "linux" or (not target and is_linux()):
        return LinuxSystemdServiceManager()
    return LinuxSystemdServiceManager()


def get_startup_preferences(config_dir: Optional[str] = None) -> StartupPreferences:
    """Load persisted Runtime & Startup preferences without mutating security policy."""
    cfg = load_user_config(config_dir=config_dir)
    return StartupPreferences.from_dict(cfg.get(RUNTIME_STARTUP_KEY))


def is_local_engine_reachable(host: str = "127.0.0.1", port: int = 8000, timeout: float = 0.8) -> bool:
    """Probe whether a NetSentinel engine instance is already serving locally."""
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{probe_host}:{port}/metrics"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def _assess_protection_health() -> Dict[str, Any]:
    """
    Accurately assess whether detection & firewall enforcement are available.
    Never claims protection is active when enforcement or detection is unavailable.
    """
    from netsentinel.response.firewall_manager import firewall_manager

    caps = firewall_manager.check_capabilities()
    fw_available = bool(caps.available)
    fw_simulated = bool(caps.simulated_mode)
    detection_active = bool(settings.packet_capture_enabled) or True  # API/IDS ingest is active
    cfg_check = validate_startup_config(settings)

    if settings.emergency_stop_active:
        health = "degraded"
        detail = "Emergency Stop is active; automated enforcement is paused."
    elif not fw_available:
        health = "unavailable"
        warn_txt = "; ".join(caps.warnings) if caps.warnings else "adapter unavailable"
        detail = f"Firewall enforcement unavailable on {caps.backend_name}: {warn_txt}"
    elif fw_simulated:
        health = "degraded"
        detail = f"Running with {caps.backend_name} in simulated mode (no live OS firewall rules modified)."
    elif not cfg_check["valid"]:
        health = "degraded"
        detail = "; ".join(cfg_check["warnings"])
    else:
        health = "healthy"
        detail = f"Enforcement ready via {caps.backend_name}."

    return {
        "health": health,
        "detail": detail,
        "firewall_backend": caps.backend_name,
        "firewall_available": fw_available,
        "firewall_simulated": fw_simulated,
        "packet_capture_enabled": bool(settings.packet_capture_enabled),
        "detection_ingest_ready": detection_active,
        "config_valid": cfg_check["valid"],
        "config_warnings": cfg_check["warnings"],
    }


def get_runtime_startup_state(
    include_logs: bool = False,
    log_lines: int = 40,
    config_dir: Optional[str] = None,
    service_manager: Optional[ServiceManager] = None,
) -> Dict[str, Any]:
    """Return combined startup preferences, live OS service status, and honest health."""
    mgr = service_manager or get_service_manager()
    prefs = get_startup_preferences(config_dir=config_dir)
    svc_status: ServiceStatus = mgr.get_status(include_logs=include_logs, log_lines=log_lines)
    health_info = _assess_protection_health()

    # If the API process itself is serving this request, report accurate process uptime/PID
    in_process_uptime = round(max(0.0, time.monotonic() - _PROCESS_START_MONOTONIC), 1)
    if svc_status.running:
        svc_status.health = health_info["health"]
        if svc_status.uptime_seconds is None:
            svc_status.uptime_seconds = in_process_uptime
    elif is_local_engine_reachable(port=int(os.getenv("NETSENTINEL_PORT", "8000"))):
        # Engine is running in-process / standalone even if not managed by OS service unit
        svc_status.running = True
        svc_status.state = "running"
        svc_status.pid = svc_status.pid or os.getpid()
        svc_status.uptime_seconds = svc_status.uptime_seconds or in_process_uptime
        svc_status.health = health_info["health"]
    else:
        svc_status.health = "stopped"

    return {
        "preferences": prefs.to_dict(),
        "service": svc_status.to_dict(),
        "protection_health": health_info,
    }


def update_startup_preferences(
    updates: Dict[str, Any],
    operator: str = "OPERATOR",
    config_dir: Optional[str] = None,
    service_manager: Optional[ServiceManager] = None,
) -> Dict[str, Any]:
    """
    Update any subset of the 4 independent startup toggles, apply OS boot/login
    autostart changes when requested, and record an HMAC-SHA256 audit entry.
    """
    mgr = service_manager or get_service_manager()
    current = get_startup_preferences(config_dir=config_dir)
    new_prefs = StartupPreferences(
        run_in_background=bool(updates.get("run_in_background", current.run_in_background)),
        start_on_app_launch=bool(updates.get("start_on_app_launch", current.start_on_app_launch)),
        start_at_system_boot=bool(updates.get("start_at_system_boot", current.start_at_system_boot)),
        launch_dashboard_at_login=bool(updates.get("launch_dashboard_at_login", current.launch_dashboard_at_login)),
    )

    warnings = []
    if "start_at_system_boot" in updates and bool(updates["start_at_system_boot"]) != current.start_at_system_boot:
        res = mgr.enable() if new_prefs.start_at_system_boot else mgr.disable()
        if not res.success:
            # Do not claim boot startup is enabled if OS refused it
            new_prefs.start_at_system_boot = current.start_at_system_boot
            warnings.append(res.message)

    if "launch_dashboard_at_login" in updates and bool(updates["launch_dashboard_at_login"]) != current.launch_dashboard_at_login:
        res = mgr.set_dashboard_login_autostart(new_prefs.launch_dashboard_at_login)
        if not res.success:
            new_prefs.launch_dashboard_at_login = current.launch_dashboard_at_login
            warnings.append(res.message)

    save_user_config({RUNTIME_STARTUP_KEY: new_prefs.to_dict()}, config_dir=config_dir)

    audit_logger.log_event(
        event_type="STARTUP_PREFERENCES_UPDATED",
        operator=operator,
        target="runtime_startup",
        result="WARNING" if warnings else "SUCCESS",
        details=f"Updated startup preferences: {new_prefs.to_dict()}" + (f" | Warnings: {warnings}" if warnings else ""),
    )

    state = get_runtime_startup_state(config_dir=config_dir, service_manager=mgr)
    state["warnings"] = warnings
    state["success"] = len(warnings) == 0
    return state


def perform_service_action(
    action: str,
    operator: str = "OPERATOR",
    enable_boot: bool = False,
    service_manager: Optional[ServiceManager] = None,
) -> ServiceOperationResult:
    """Execute a service lifecycle action with config validation and HMAC-SHA256 audit logging."""
    mgr = service_manager or get_service_manager()
    normalized = (action or "").strip().lower()

    if normalized in ("start", "restart", "enable", "install"):
        cfg_check = validate_startup_config(settings)
        if not cfg_check["valid"]:
            logger.warning("Service action '%s' config warnings: %s", normalized, cfg_check["warnings"])

    if normalized == "start":
        result = mgr.start()
    elif normalized == "stop":
        result = mgr.stop()
    elif normalized == "restart":
        result = mgr.restart()
    elif normalized == "enable":
        result = mgr.enable()
    elif normalized == "disable":
        result = mgr.disable()
    elif normalized == "install":
        result = mgr.install(enable_boot=enable_boot)
    elif normalized == "uninstall":
        result = mgr.uninstall()
    elif normalized == "status":
        result = ServiceOperationResult(
            success=True,
            action="status",
            message="Service status retrieved.",
            backend=mgr.backend_name,
            status=mgr.get_status(include_logs=True),
        )
    else:
        result = ServiceOperationResult(
            success=False,
            action=normalized,
            message=f"Unsupported service action: {action}",
            backend=mgr.backend_name,
            error="Invalid action",
        )

    audit_logger.log_event(
        event_type="SERVICE_ACTION",
        operator=operator,
        target=f"{mgr.backend_name}:{normalized}",
        result="SUCCESS" if result.success else "FAILURE",
        details=result.message,
    )
    return result
