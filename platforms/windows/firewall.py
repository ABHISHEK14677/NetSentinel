"""
Windows Defender Firewall platform adapter wrapper.
Re-exports `WindowsDefenderAdapter` from `netsentinel.firewall.windows`.
"""

from netsentinel.firewall.windows import WindowsDefenderAdapter

__all__ = ["WindowsDefenderAdapter"]
