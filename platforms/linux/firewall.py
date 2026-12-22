"""
Linux nftables platform adapter wrapper.
Re-exports `LinuxNftablesAdapter` from `netsentinel.firewall.linux`.
"""

from netsentinel.firewall.linux import LinuxNftablesAdapter

__all__ = ["LinuxNftablesAdapter"]
