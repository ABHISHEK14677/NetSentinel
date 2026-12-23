"""
NetSentinel - Cross-Platform Background Service & Auto-Startup Package
"""

from netsentinel.service.base import (
    ServiceManager,
    ServiceOperationResult,
    ServicePermissions,
    ServiceStatus,
    StartupPreferences,
)
from netsentinel.service.manager import (
    get_runtime_startup_state,
    get_service_manager,
    get_startup_preferences,
    perform_service_action,
    update_startup_preferences,
)

__all__ = [
    "ServiceManager",
    "ServiceOperationResult",
    "ServicePermissions",
    "ServiceStatus",
    "StartupPreferences",
    "get_service_manager",
    "get_startup_preferences",
    "update_startup_preferences",
    "get_runtime_startup_state",
    "perform_service_action",
]
