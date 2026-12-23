"""
NetSentinel - macOS launchd Service & Login LaunchAgent Manager
Manages com.netsentinel.engine (LaunchDaemon when root, LaunchAgent when user)
and com.netsentinel.ui (per-user LaunchAgent for graphical dashboard login startup).
"""

import os
import plistlib
import shutil
import subprocess
import sys
from typing import List, Optional, Tuple

from netsentinel.config.app_paths import get_logs_dir
from netsentinel.service.base import (
    ServiceManager,
    ServiceOperationResult,
    ServicePermissions,
    ServiceStatus,
)


ENGINE_LABEL = "com.netsentinel.engine"
UI_LABEL = "com.netsentinel.ui"


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def _resolve_program_args(subcommand: List[str]) -> List[str]:
    found = shutil.which("netsentinel")
    if found:
        return [found] + subcommand
    return [sys.executable, "-m", "netsentinel.cli.main"] + subcommand


class MacOSLaunchdServiceManager(ServiceManager):
    """Manages NetSentinel background service via macOS launchd."""

    platform_name = "macos"
    backend_name = "launchd"

    def __init__(self, scope: Optional[str] = None):
        if scope in ("system", "user"):
            self._scope = scope
        else:
            daemon_plist = f"/Library/LaunchDaemons/{ENGINE_LABEL}.plist"
            self._scope = "system" if (_is_root() or os.path.exists(daemon_plist)) else "user"

    @property
    def engine_plist_path(self) -> str:
        if self._scope == "system":
            return f"/Library/LaunchDaemons/{ENGINE_LABEL}.plist"
        return os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", f"{ENGINE_LABEL}.plist")

    @property
    def ui_plist_path(self) -> str:
        return os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", f"{UI_LABEL}.plist")

    @property
    def _domain_target(self) -> str:
        if self._scope == "system":
            return "system"
        getuid = getattr(os, "getuid", lambda: 501)
        return f"gui/{getuid()}"

    def _run(self, cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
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
        privileged = _is_root()
        if self._scope == "system" and not privileged:
            return ServicePermissions(
                is_privileged=False,
                can_manage_system_service=False,
                can_manage_user_autostart=True,
                detail="System LaunchDaemon management requires root/sudo privileges.",
            )
        return ServicePermissions(
            is_privileged=privileged,
            can_manage_system_service=True,
            can_manage_user_autostart=True,
            detail=f"Ready ({self._scope} launchd scope).",
        )

    def _write_engine_plist(self, run_at_load: bool) -> None:
        logs_dir = get_logs_dir()
        os.makedirs(logs_dir, exist_ok=True)
        os.makedirs(os.path.dirname(self.engine_plist_path), exist_ok=True)
        host = "0.0.0.0" if self._scope == "system" else "127.0.0.1"
        plist_data = {
            "Label": ENGINE_LABEL,
            "ProgramArguments": _resolve_program_args(["serve", "--host", host, "--port", "8000"]),
            "RunAtLoad": bool(run_at_load),
            "KeepAlive": {"SuccessfulExit": False},
            "ThrottleInterval": 5,
            "StandardOutPath": os.path.join(logs_dir, "netsentinel_service.log"),
            "StandardErrorPath": os.path.join(logs_dir, "netsentinel_service.err.log"),
        }
        with open(self.engine_plist_path, "wb") as fh:
            plistlib.dump(plist_data, fh)

    def get_status(self, include_logs: bool = False, log_lines: int = 40) -> ServiceStatus:
        perms = self._permissions()
        plist_exists = os.path.exists(self.engine_plist_path)
        run_at_load = False
        if plist_exists:
            try:
                with open(self.engine_plist_path, "rb") as fh:
                    data = plistlib.load(fh)
                run_at_load = bool(data.get("RunAtLoad", False))
            except Exception:
                pass

        status = ServiceStatus(
            platform=self.platform_name,
            backend=self.backend_name,
            scope=self._scope,
            service_name=ENGINE_LABEL,
            installed=plist_exists,
            enabled=run_at_load,
            running=False,
            state="not_installed" if not plist_exists else "stopped",
            health="stopped",
            executable=" ".join(_resolve_program_args(["serve"])),
            unit_path=self.engine_plist_path,
            dashboard_login_enabled=os.path.exists(self.ui_plist_path),
            permissions=perms,
        )

        if shutil.which("launchctl"):
            rc, out, _ = self._run(["launchctl", "print", f"{self._domain_target}/{ENGINE_LABEL}"])
            if rc == 0 and out:
                status.installed = True
                if "state = running" in out:
                    status.running = True
                    status.state = "running"
                    status.health = "healthy"
                for line in out.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("pid = "):
                        try:
                            pid = int(stripped.split("=", 1)[1].strip())
                            if pid > 0:
                                status.pid = pid
                        except ValueError:
                            pass

        if include_logs:
            status.recent_logs = self.get_logs(log_lines)
        return status

    def install(self, enable_boot: bool = False) -> ServiceOperationResult:
        perms = self._permissions()
        if self._scope == "system" and not perms.is_privileged:
            return ServiceOperationResult(
                success=False,
                action="install",
                message="Installing LaunchDaemon requires root/sudo privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Permission denied",
            )
        self._write_engine_plist(run_at_load=enable_boot)
        return ServiceOperationResult(
            success=True,
            action="install",
            message=f"Installed launchd plist at {self.engine_plist_path}.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def uninstall(self) -> ServiceOperationResult:
        self.stop()
        if os.path.exists(self.engine_plist_path):
            try:
                os.remove(self.engine_plist_path)
            except OSError as exc:
                return ServiceOperationResult(
                    success=False,
                    action="uninstall",
                    message=f"Failed to remove plist: {exc}",
                    backend=self.backend_name,
                    error=str(exc),
                )
        return ServiceOperationResult(
            success=True,
            action="uninstall",
            message="Uninstalled launchd service.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def start(self) -> ServiceOperationResult:
        if not os.path.exists(self.engine_plist_path):
            inst = self.install(enable_boot=False)
            if not inst.success:
                return inst
        rc, out, err = self._run(["launchctl", "bootstrap", self._domain_target, self.engine_plist_path])
        if rc != 0:
            rc2, out2, err2 = self._run(["launchctl", "kickstart", "-k", f"{self._domain_target}/{ENGINE_LABEL}"])
            ok = rc2 == 0
            msg = "launchd service started." if ok else (err2 or out2 or err or out)
        else:
            ok = True
            msg = "launchd service bootstrapped and started."
        return ServiceOperationResult(
            success=ok,
            action="start",
            message=msg,
            backend=self.backend_name,
            error=None if ok else msg,
            status=self.get_status(),
        )

    def stop(self) -> ServiceOperationResult:
        rc, out, err = self._run(["launchctl", "bootout", f"{self._domain_target}/{ENGINE_LABEL}"])
        ok = rc == 0 or "could not find" in (err + out).lower()
        return ServiceOperationResult(
            success=ok,
            action="stop",
            message="launchd service stopped." if ok else (err or out),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def restart(self) -> ServiceOperationResult:
        self.stop()
        return self.start()

    def enable(self) -> ServiceOperationResult:
        self._write_engine_plist(run_at_load=True)
        return ServiceOperationResult(
            success=True,
            action="enable",
            message=f"Enabled launchd RunAtLoad in {self.engine_plist_path}.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def disable(self) -> ServiceOperationResult:
        if os.path.exists(self.engine_plist_path):
            self._write_engine_plist(run_at_load=False)
        return ServiceOperationResult(
            success=True,
            action="disable",
            message="Disabled launchd RunAtLoad.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def set_dashboard_login_autostart(self, enabled: bool) -> ServiceOperationResult:
        path = self.ui_plist_path
        if enabled:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            plist_data = {
                "Label": UI_LABEL,
                "ProgramArguments": _resolve_program_args(["ui"]),
                "RunAtLoad": True,
                "KeepAlive": False,
            }
            with open(path, "wb") as fh:
                plistlib.dump(plist_data, fh)
            return ServiceOperationResult(
                success=True,
                action="dashboard_login_enable",
                message=f"Enabled dashboard login LaunchAgent at {path}.",
                backend=self.backend_name,
                status=self.get_status(),
            )
        if os.path.exists(path):
            os.remove(path)
        return ServiceOperationResult(
            success=True,
            action="dashboard_login_disable",
            message="Disabled dashboard login LaunchAgent.",
            backend=self.backend_name,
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
