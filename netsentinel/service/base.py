"""
NetSentinel - Service Manager Base Types & Interface
Defines cross-platform models for background service control and startup preferences.
"""

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class StartupPreferences:
    """Independently configurable runtime and auto-startup preferences."""

    run_in_background: bool = False
    start_on_app_launch: bool = True
    start_at_system_boot: bool = False
    launch_dashboard_at_login: bool = False

    def to_dict(self) -> Dict[str, bool]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "StartupPreferences":
        raw = data if isinstance(data, dict) else {}
        return cls(
            run_in_background=bool(raw.get("run_in_background", False)),
            start_on_app_launch=bool(raw.get("start_on_app_launch", True)),
            start_at_system_boot=bool(raw.get("start_at_system_boot", False)),
            launch_dashboard_at_login=bool(raw.get("launch_dashboard_at_login", False)),
        )


@dataclass
class ServicePermissions:
    """Platform permission capabilities for service and autostart management."""

    is_privileged: bool = False
    can_manage_system_service: bool = False
    can_manage_user_autostart: bool = True
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ServiceStatus:
    """Current runtime status of the NetSentinel background service."""

    platform: str
    backend: str
    scope: str = "user"  # "system" | "user"
    service_name: str = "netsentinel"
    installed: bool = False
    enabled: bool = False
    running: bool = False
    state: str = "not_installed"  # "running" | "stopped" | "failed" | "not_installed" | "unknown"
    pid: Optional[int] = None
    uptime_seconds: Optional[float] = None
    health: str = "stopped"  # "healthy" | "degraded" | "unavailable" | "stopped"
    executable: str = ""
    unit_path: str = ""
    dashboard_login_enabled: bool = False
    permissions: ServicePermissions = field(default_factory=ServicePermissions)
    last_error: Optional[str] = None
    recent_logs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["permissions"] = self.permissions.to_dict()
        return data


@dataclass
class ServiceOperationResult:
    """Result of a service lifecycle or autostart configuration operation."""

    success: bool
    action: str
    message: str
    backend: str
    requires_elevation: bool = False
    error: Optional[str] = None
    status: Optional[ServiceStatus] = None

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "success": self.success,
            "action": self.action,
            "message": self.message,
            "backend": self.backend,
            "requires_elevation": self.requires_elevation,
            "error": self.error,
        }
        if self.status is not None:
            data["status"] = self.status.to_dict()
        return data


class ServiceManager(ABC):
    """Abstract base class for OS-specific service & auto-startup managers."""

    platform_name: str = "unknown"
    backend_name: str = "unknown"

    @abstractmethod
    def get_status(self, include_logs: bool = False, log_lines: int = 40) -> ServiceStatus:
        """Inspect live OS service state, boot-enablement, permissions, and health."""

    @abstractmethod
    def install(self, enable_boot: bool = False) -> ServiceOperationResult:
        """Install the OS service definition with crash recovery and least privilege."""

    @abstractmethod
    def uninstall(self) -> ServiceOperationResult:
        """Stop, disable, and remove the OS service definition."""

    @abstractmethod
    def start(self) -> ServiceOperationResult:
        """Start the background service without creating duplicate instances."""

    @abstractmethod
    def stop(self) -> ServiceOperationResult:
        """Gracefully stop the background service."""

    @abstractmethod
    def restart(self) -> ServiceOperationResult:
        """Gracefully restart the background service."""

    @abstractmethod
    def enable(self) -> ServiceOperationResult:
        """Enable automatic startup at system boot."""

    @abstractmethod
    def disable(self) -> ServiceOperationResult:
        """Disable automatic startup at system boot."""

    @abstractmethod
    def set_dashboard_login_autostart(self, enabled: bool) -> ServiceOperationResult:
        """Enable or disable launching the graphical dashboard on user login."""

    @abstractmethod
    def get_logs(self, lines: int = 50) -> List[str]:
        """Return recent service/engine log lines."""
