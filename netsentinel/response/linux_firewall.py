"""
NetSentinel - Linux Firewall Compatibility Alias
Routes `linux_firewall` to the unified `firewall_adapter` / `firewall_manager`.
"""

from netsentinel.firewall.linux import LinuxNftablesAdapter as LinuxFirewallManager
from netsentinel.response.firewall_manager import firewall_manager as linux_firewall

__all__ = ["LinuxFirewallManager", "linux_firewall"]
