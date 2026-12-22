"""
NetSentinel - Windows Firewall Compatibility Alias
Routes `windows_firewall` to the unified `firewall_adapter` / `firewall_manager`.
"""

from netsentinel.firewall.windows import (
    WindowsDefenderAdapter as WindowsFirewallManager,
    _sanitize_rule_suffix as _sanitize_rule_target,
)
from netsentinel.response.firewall_manager import firewall_manager as windows_firewall

__all__ = ["WindowsFirewallManager", "_sanitize_rule_target", "windows_firewall"]
