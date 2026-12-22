"""
NetSentinel - Cross-Platform Firewall Manager Facade
Routes all enforcement through `netsentinel.firewall.factory`.
"""

from netsentinel.firewall.factory import (
    firewall_adapter as firewall_manager,
    get_firewall_adapter,
    get_firewall_backend_name,
)

__all__ = [
    "firewall_manager",
    "get_firewall_adapter",
    "get_firewall_backend_name",
]
