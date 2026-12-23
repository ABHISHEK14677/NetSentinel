"""
NetSentinel - Windows Service Control Manager (SCM) & Login Autostart Manager
Manages the NetSentinel Windows service via sc.exe / PowerShell NetSecurity-style
service cmdlets with failure recovery, plus HKCU Run registry key for per-user
graphical dashboard login startup.
"""

import ctypes
import os
import shutil
import subprocess
import sys
from typing import List, Tuple

from netsentinel.config.app_paths import get_logs_dir, is_frozen
from netsentinel.service.base import (
    ServiceManager,
    ServiceOperationResult,
    ServicePermissions,
    ServiceStatus,
)


SERVICE_NAME = "NetSentinel"
DISPLAY_NAME = "NetSentinel NIDS/NIPS Security Engine"
HKCU_RUN_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
HKCU_UI_VALUE = "NetSentinelDashboard"


def _is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _resolve_executable() -> str:
    if is_frozen():
        return f'"{sys.executable}" serve --host 127.0.0.1 --port 8000'
    found = shutil.which("netsentinel")
    if found:
        return f'"{found}" serve --host 127.0.0.1 --port 8000'
    return f'"{sys.executable}" -m netsentinel.cli.main serve --host 127.0.0.1 --port 8000'


def _resolve_ui_command() -> str:
    if is_frozen():
        return f'"{sys.executable}" ui'
    found = shutil.which("netsentinel")
    if found:
        return f'"{found}" ui'
    return f'"{sys.executable}" -m netsentinel.cli.main ui'


class WindowsServiceManager(ServiceManager):
    """Manages NetSentinel background service via Windows SCM and HKCU Run."""

    platform_name = "windows"
    backend_name = "windows_scm"

    def _run(self, cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
        except FileNotFoundError:
            return 127, "", f"Command not found: {cmd[0]}"
        except subprocess.TimeoutExpired:
            return 124, "", f"Command timed out: {' '.join(cmd)}"
        except Exception as exc:
            return 1, "", str(exc)

    def _permissions(self) -> ServicePermissions:
        is_admin = _is_windows_admin()
        return ServicePermissions(
            is_privileged=is_admin,
            can_manage_system_service=is_admin,
            can_manage_user_autostart=True,
            detail=(
                "Administrator privileges active (SCM service control enabled)."
                if is_admin
                else "Standard user session: per-user dashboard login autostart is available; SCM service control requires Administrator."
            ),
        )

    def _is_dashboard_login_enabled(self) -> bool:
        rc, out, _ = self._run(["reg", "query", HKCU_RUN_KEY, "/v", HKCU_UI_VALUE])
        return rc == 0 and HKCU_UI_VALUE in out

    def get_status(self, include_logs: bool = False, log_lines: int = 40) -> ServiceStatus:
        perms = self._permissions()
        status = ServiceStatus(
            platform=self.platform_name,
            backend=self.backend_name,
            scope="system",
            service_name=SERVICE_NAME,
            installed=False,
            enabled=False,
            running=False,
            state="not_installed",
            health="stopped",
            executable=_resolve_executable(),
            unit_path=f"SCM:{SERVICE_NAME}",
            dashboard_login_enabled=self._is_dashboard_login_enabled(),
            permissions=perms,
        )

        rc, out, err = self._run(["sc.exe", "queryex", SERVICE_NAME])
        if rc == 0 and out:
            status.installed = True
            upper = out.upper()
            if "RUNNING" in upper:
                status.running = True
                status.state = "running"
                status.health = "healthy"
            elif "STOPPED" in upper:
                status.state = "stopped"
                status.health = "stopped"
            elif "PAUSED" in upper or "PENDING" in upper:
                status.state = "unknown"
                status.health = "degraded"
            for line in out.splitlines():
                if "PID" in line.upper() and ":" in line:
                    try:
                        pid = int(line.split(":", 1)[1].strip())
                        if pid > 0:
                            status.pid = pid
                    except ValueError:
                        pass
            rc_qc, out_qc, _ = self._run(["sc.exe", "qc", SERVICE_NAME])
            if rc_qc == 0 and "AUTO_START" in out_qc.upper():
                status.enabled = True
        elif err and "1060" not in err and "1060" not in out:
            status.last_error = err

        if include_logs:
            status.recent_logs = self.get_logs(log_lines)
        return status

    def install(self, enable_boot: bool = False) -> ServiceOperationResult:
        if not _is_windows_admin():
            return ServiceOperationResult(
                success=False,
                action="install",
                message="Installing Windows SCM service requires Administrator privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Administrator required",
            )
        start_type = "auto" if enable_boot else "demand"
        bin_path = _resolve_executable()
        rc, out, err = self._run([
            "sc.exe", "create", SERVICE_NAME,
            f"binPath= {bin_path}",
            f"DisplayName= {DISPLAY_NAME}",
            f"start= {start_type}",
        ])
        if rc != 0 and "1073" not in (out + err):  # 1073 = already exists
            return ServiceOperationResult(
                success=False,
                action="install",
                message=err or out or "Failed to create Windows service.",
                backend=self.backend_name,
                error=err or out,
            )
        # Configure controlled crash recovery: restart after 5s, 5s, 10s
        self._run([
            "sc.exe", "failure", SERVICE_NAME,
            "reset=", "86400",
            "actions=", "restart/5000/restart/5000/restart/10000",
        ])
        return ServiceOperationResult(
            success=True,
            action="install",
            message=f"Installed Windows service '{SERVICE_NAME}' ({start_type}).",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def uninstall(self) -> ServiceOperationResult:
        if not _is_windows_admin():
            return ServiceOperationResult(
                success=False,
                action="uninstall",
                message="Removing Windows SCM service requires Administrator privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Administrator required",
            )
        self.stop()
        rc, out, err = self._run(["sc.exe", "delete", SERVICE_NAME])
        ok = rc == 0
        return ServiceOperationResult(
            success=ok,
            action="uninstall",
            message="Removed Windows service." if ok else (err or out or "Failed to delete service."),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def start(self) -> ServiceOperationResult:
        if not _is_windows_admin():
            return ServiceOperationResult(
                success=False,
                action="start",
                message="Starting Windows SCM service requires Administrator privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Administrator required",
                status=self.get_status(),
            )
        rc, out, err = self._run(["sc.exe", "start", SERVICE_NAME])
        ok = rc == 0
        return ServiceOperationResult(
            success=ok,
            action="start",
            message="Windows service started." if ok else (err or out or "Failed to start service."),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def stop(self) -> ServiceOperationResult:
        if not _is_windows_admin():
            return ServiceOperationResult(
                success=False,
                action="stop",
                message="Stopping Windows SCM service requires Administrator privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Administrator required",
                status=self.get_status(),
            )
        rc, out, err = self._run(["sc.exe", "stop", SERVICE_NAME])
        ok = rc == 0
        return ServiceOperationResult(
            success=ok,
            action="stop",
            message="Windows service stopped." if ok else (err or out or "Failed to stop service."),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def restart(self) -> ServiceOperationResult:
        stop_res = self.stop()
        if not stop_res.success and stop_res.requires_elevation:
            return stop_res
        return self.start()

    def enable(self) -> ServiceOperationResult:
        if not _is_windows_admin():
            return ServiceOperationResult(
                success=False,
                action="enable",
                message="Enabling Windows SCM boot startup requires Administrator privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Administrator required",
                status=self.get_status(),
            )
        status = self.get_status()
        if not status.installed:
            return self.install(enable_boot=True)
        rc, out, err = self._run(["sc.exe", "config", SERVICE_NAME, "start=", "auto"])
        ok = rc == 0
        return ServiceOperationResult(
            success=ok,
            action="enable",
            message="Enabled Windows service at system boot." if ok else (err or out),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def disable(self) -> ServiceOperationResult:
        if not _is_windows_admin():
            return ServiceOperationResult(
                success=False,
                action="disable",
                message="Disabling Windows SCM boot startup requires Administrator privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Administrator required",
                status=self.get_status(),
            )
        rc, out, err = self._run(["sc.exe", "config", SERVICE_NAME, "start=", "demand"])
        ok = rc == 0
        return ServiceOperationResult(
            success=ok,
            action="disable",
            message="Disabled Windows service boot startup (set to manual)." if ok else (err or out),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def set_dashboard_login_autostart(self, enabled: bool) -> ServiceOperationResult:
        if enabled:
            cmd = _resolve_ui_command()
            rc, out, err = self._run([
                "reg", "add", HKCU_RUN_KEY,
                "/v", HKCU_UI_VALUE,
                "/t", "REG_SZ",
                "/d", cmd,
                "/f",
            ])
            ok = rc == 0
            return ServiceOperationResult(
                success=ok,
                action="dashboard_login_enable",
                message="Enabled dashboard login autostart in HKCU Run." if ok else (err or out),
                backend=self.backend_name,
                error=None if ok else (err or out),
                status=self.get_status(),
            )
        rc, out, err = self._run(["reg", "delete", HKCU_RUN_KEY, "/v", HKCU_UI_VALUE, "/f"])
        ok = rc == 0 or "unable to find" in (err + out).lower()
        return ServiceOperationResult(
            success=ok,
            action="dashboard_login_disable",
            message="Disabled dashboard login autostart." if ok else (err or out),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def get_logs(self, lines: int = 50) -> List[str]:
        logs_dir = get_logs_dir()
        if not os.path.isdir(logs_dir):
            return []
        collected: List[str] = []
        for fname in sorted(os.listdir(logs_dir)):
            if fname.endswith(".log"):
                fpath = os.path.join(logs_dir, fname)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                        collected.extend(fh.read().splitlines()[-lines:])
                except OSError:
                    continue
        return collected[-lines:]
