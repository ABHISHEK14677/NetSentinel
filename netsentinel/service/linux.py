"""
NetSentinel - Linux systemd Service & XDG Autostart Manager
Supports system-level systemd (/etc/systemd/system/netsentinel.service) when
privileged, and user-level systemd (~/.config/systemd/user/netsentinel.service)
plus XDG autostart (~/.config/autostart/netsentinel-ui.desktop) for unprivileged users.
"""

import os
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


SYSTEM_UNIT_PATHS = (
    "/etc/systemd/system/netsentinel.service",
    "/lib/systemd/system/netsentinel.service",
)
SERVICE_NAME = "netsentinel.service"


def _resolve_executable() -> str:
    """Resolve the best executable command for the NetSentinel CLI."""
    found = shutil.which("netsentinel")
    if found:
        return found
    venv_bin = os.path.join(os.path.dirname(sys.executable), "netsentinel")
    if os.path.exists(venv_bin):
        return venv_bin
    return f"{sys.executable} -m netsentinel.cli.main"


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def _read_tail_log_files(lines: int = 50) -> List[str]:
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


class LinuxSystemdServiceManager(ServiceManager):
    """Manages NetSentinel background service via systemd and XDG autostart."""

    platform_name = "linux"
    backend_name = "systemd"

    def __init__(self, scope: Optional[str] = None):
        if scope in ("system", "user"):
            self._scope = scope
        else:
            # Prefer system scope if root or a system unit is already installed
            has_sys_unit = any(os.path.exists(p) for p in SYSTEM_UNIT_PATHS)
            self._scope = "system" if (_is_root() or has_sys_unit) else "user"

    @property
    def scope(self) -> str:
        return self._scope

    @property
    def unit_path(self) -> str:
        if self._scope == "system":
            for p in SYSTEM_UNIT_PATHS:
                if os.path.exists(p):
                    return p
            return SYSTEM_UNIT_PATHS[0]
        cfg_home = os.getenv("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
        return os.path.join(cfg_home, "systemd", "user", SERVICE_NAME)

    @property
    def desktop_autostart_path(self) -> str:
        cfg_home = os.getenv("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
        return os.path.join(cfg_home, "autostart", "netsentinel-ui.desktop")

    def _systemctl_cmd(self, *args: str) -> List[str]:
        base = ["systemctl"] if self._scope == "system" else ["systemctl", "--user"]
        return base + list(args)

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
        has_systemctl = shutil.which("systemctl") is not None
        if not has_systemctl:
            return ServicePermissions(
                is_privileged=privileged,
                can_manage_system_service=False,
                can_manage_user_autostart=True,
                detail="systemctl is not available in this environment.",
            )
        if self._scope == "system" and not privileged:
            return ServicePermissions(
                is_privileged=False,
                can_manage_system_service=False,
                can_manage_user_autostart=True,
                detail="System-wide systemd control requires root/sudo privileges.",
            )
        return ServicePermissions(
            is_privileged=privileged,
            can_manage_system_service=True,
            can_manage_user_autostart=True,
            detail=f"Ready ({self._scope} systemd scope).",
        )

    def _render_unit(self) -> str:
        exe = _resolve_executable()
        if self._scope == "system":
            return (
                "[Unit]\n"
                "Description=NetSentinel NIDS/NIPS Engine & Web Console\n"
                "After=network-online.target nftables.service\n"
                "Wants=network-online.target\n"
                "StartLimitIntervalSec=60\n"
                "StartLimitBurst=5\n\n"
                "[Service]\n"
                "Type=simple\n"
                "User=netsentinel\n"
                "Group=netsentinel\n"
                "Environment=NETSENTINEL_SYSTEM_INSTALL=1\n"
                "EnvironmentFile=-/etc/netsentinel/netsentinel.env\n"
                f"ExecStart={exe} serve --host 0.0.0.0 --port 8000\n"
                "Restart=on-failure\n"
                "RestartSec=5\n"
                "TimeoutStopSec=15\n"
                "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n"
                "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n"
                "NoNewPrivileges=true\n"
                "ProtectSystem=full\n"
                "ReadWritePaths=/var/lib/netsentinel /var/log/netsentinel /etc/netsentinel\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            )
        return (
            "[Unit]\n"
            "Description=NetSentinel NIDS/NIPS Background Engine (User)\n"
            "After=network-online.target\n"
            "StartLimitIntervalSec=60\n"
            "StartLimitBurst=5\n\n"
            "[Service]\n"
            "Type=simple\n"
            "Environment=NETSENTINEL_USE_XDG=1\n"
            f"ExecStart={exe} serve --host 127.0.0.1 --port 8000\n"
            "Restart=on-failure\n"
            "RestartSec=5\n"
            "TimeoutStopSec=15\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )

    def get_status(self, include_logs: bool = False, log_lines: int = 40) -> ServiceStatus:
        perms = self._permissions()
        unit_exists = os.path.exists(self.unit_path)
        exe = _resolve_executable()
        login_enabled = os.path.exists(self.desktop_autostart_path)

        status = ServiceStatus(
            platform=self.platform_name,
            backend=self.backend_name,
            scope=self._scope,
            service_name=SERVICE_NAME,
            installed=unit_exists,
            enabled=False,
            running=False,
            state="not_installed" if not unit_exists else "stopped",
            health="stopped",
            executable=exe,
            unit_path=self.unit_path,
            dashboard_login_enabled=login_enabled,
            permissions=perms,
        )

        if shutil.which("systemctl"):
            rc_en, out_en, _ = self._run(self._systemctl_cmd("is-enabled", SERVICE_NAME))
            if out_en in ("enabled", "static", "indirect"):
                status.enabled = True
                status.installed = True

            rc_act, out_act, err_act = self._run(
                self._systemctl_cmd("show", SERVICE_NAME, "--property=ActiveState,SubState,MainPID,ExecMainStartTimestampMonotonic")
            )
            if rc_act == 0 and out_act:
                props = {}
                for line in out_act.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        props[k.strip()] = v.strip()
                active = props.get("ActiveState", "")
                if active == "active":
                    status.running = True
                    status.installed = True
                    status.state = "running"
                    status.health = "healthy"
                elif active == "failed":
                    status.state = "failed"
                    status.health = "unavailable"
                    status.last_error = f"systemd substate: {props.get('SubState', 'failed')}"
                elif unit_exists:
                    status.state = "stopped"
                    status.health = "stopped"
                try:
                    pid = int(props.get("MainPID", "0") or "0")
                    if pid > 0:
                        status.pid = pid
                except ValueError:
                    pass
            elif err_act and unit_exists:
                status.last_error = err_act

        if include_logs:
            status.recent_logs = self.get_logs(log_lines)
        return status

    def install(self, enable_boot: bool = False) -> ServiceOperationResult:
        perms = self._permissions()
        if self._scope == "system" and not perms.is_privileged:
            return ServiceOperationResult(
                success=False,
                action="install",
                message="Installing system systemd service requires root/sudo privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Permission denied",
            )
        os.makedirs(os.path.dirname(self.unit_path), exist_ok=True)
        with open(self.unit_path, "w", encoding="utf-8") as fh:
            fh.write(self._render_unit())
        rc, _, err = self._run(self._systemctl_cmd("daemon-reload"))
        if rc != 0:
            return ServiceOperationResult(
                success=False,
                action="install",
                message=f"Unit written to {self.unit_path}, but daemon-reload failed: {err}",
                backend=self.backend_name,
                error=err,
                status=self.get_status(),
            )
        if enable_boot:
            en_res = self.enable()
            if not en_res.success:
                return en_res
        return ServiceOperationResult(
            success=True,
            action="install",
            message=f"Installed systemd unit at {self.unit_path}.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def uninstall(self) -> ServiceOperationResult:
        perms = self._permissions()
        if self._scope == "system" and not perms.is_privileged:
            return ServiceOperationResult(
                success=False,
                action="uninstall",
                message="Removing system systemd service requires root/sudo privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Permission denied",
            )
        self.stop()
        self.disable()
        if os.path.exists(self.unit_path):
            try:
                os.remove(self.unit_path)
            except OSError as exc:
                return ServiceOperationResult(
                    success=False,
                    action="uninstall",
                    message=f"Failed to remove unit file: {exc}",
                    backend=self.backend_name,
                    error=str(exc),
                )
        self._run(self._systemctl_cmd("daemon-reload"))
        return ServiceOperationResult(
            success=True,
            action="uninstall",
            message="Uninstalled NetSentinel systemd unit.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def _lifecycle(self, action: str) -> ServiceOperationResult:
        perms = self._permissions()
        if self._scope == "system" and not perms.is_privileged:
            return ServiceOperationResult(
                success=False,
                action=action,
                message=f"Running 'systemctl {action} {SERVICE_NAME}' requires root/sudo privileges.",
                backend=self.backend_name,
                requires_elevation=True,
                error="Permission denied",
                status=self.get_status(),
            )
        if action in ("start", "enable") and not os.path.exists(self.unit_path):
            inst = self.install(enable_boot=(action == "enable"))
            if not inst.success:
                return inst
            if action == "enable":
                return inst
        rc, out, err = self._run(self._systemctl_cmd(action, SERVICE_NAME), timeout=15)
        ok = rc == 0
        return ServiceOperationResult(
            success=ok,
            action=action,
            message=f"systemd {action} succeeded." if ok else (err or out or f"systemd {action} failed."),
            backend=self.backend_name,
            error=None if ok else (err or out),
            status=self.get_status(),
        )

    def start(self) -> ServiceOperationResult:
        return self._lifecycle("start")

    def stop(self) -> ServiceOperationResult:
        return self._lifecycle("stop")

    def restart(self) -> ServiceOperationResult:
        return self._lifecycle("restart")

    def enable(self) -> ServiceOperationResult:
        return self._lifecycle("enable")

    def disable(self) -> ServiceOperationResult:
        return self._lifecycle("disable")

    def set_dashboard_login_autostart(self, enabled: bool) -> ServiceOperationResult:
        path = self.desktop_autostart_path
        if enabled:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            exe = _resolve_executable()
            content = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=NetSentinel Security Console\n"
                "Comment=Open NetSentinel Security Dashboard on login\n"
                f"Exec={exe} ui\n"
                "Terminal=false\n"
                "Categories=System;Security;Network;\n"
                "X-GNOME-Autostart-enabled=true\n"
            )
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            return ServiceOperationResult(
                success=True,
                action="dashboard_login_enable",
                message=f"Enabled dashboard login autostart at {path}.",
                backend=self.backend_name,
                status=self.get_status(),
            )
        if os.path.exists(path):
            os.remove(path)
        return ServiceOperationResult(
            success=True,
            action="dashboard_login_disable",
            message="Disabled dashboard login autostart.",
            backend=self.backend_name,
            status=self.get_status(),
        )

    def get_logs(self, lines: int = 50) -> List[str]:
        if shutil.which("journalctl"):
            cmd = ["journalctl"]
            if self._scope == "user":
                cmd.append("--user")
            cmd.extend(["-u", SERVICE_NAME, "-n", str(max(1, lines)), "--no-pager"])
            rc, out, _ = self._run(cmd, timeout=5)
            if rc == 0 and out:
                return out.splitlines()[-lines:]
        return _read_tail_log_files(lines)
