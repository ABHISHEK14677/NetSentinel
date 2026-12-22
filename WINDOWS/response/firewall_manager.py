"""
NetSentinel - Cross-Platform Firewall Manager Facade
Selects Windows Defender Firewall (netsh) on Windows and nftables on Linux.
"""

from config.app_paths import is_windows
from response.linux_firewall import linux_firewall
from response.windows_firewall import windows_firewall

firewall_manager = windows_firewall if is_windows() else linux_firewall


def get_firewall_backend_name() -> str:
    """Return human-readable name of the active OS firewall backend."""
    return "Windows Defender Firewall (netsh)" if is_windows() else "Linux Kernel (nftables)"
