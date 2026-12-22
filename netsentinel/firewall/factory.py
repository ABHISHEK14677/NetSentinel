"""
NetSentinel - Firewall Adapter Factory

Selects the appropriate FirewallAdapter for the host operating system
(Windows Defender Firewall on Windows, nftables on Linux) or Simulator.
"""

from __future__ import annotations

import os
from typing import Optional

from netsentinel.config.app_paths import is_macos, is_windows
from netsentinel.firewall.base import FirewallAdapter
from netsentinel.firewall.linux import LinuxNftablesAdapter
from netsentinel.firewall.macos import MacOSFirewallAdapter
from netsentinel.firewall.simulator import SimulatorFirewallAdapter
from netsentinel.firewall.windows import WindowsDefenderAdapter


def get_firewall_adapter(
    platform_override: Optional[str] = None,
    simulate_if_unprivileged: Optional[bool] = None,
) -> FirewallAdapter:
    """
    Instantiate and return the appropriate FirewallAdapter.

    Args:
        platform_override: Optional explicit backend ('linux', 'windows', 'simulator').
        simulate_if_unprivileged: If False, adapters fail closed when unprivileged.
    """
    if simulate_if_unprivileged is None:
        fail_closed = os.getenv("NETSENTINEL_FIREWALL_FAIL_CLOSED", "false").lower() in ("1", "true", "yes")
        simulate_if_unprivileged = not fail_closed

    backend = (platform_override or os.getenv("NETSENTINEL_FIREWALL_BACKEND", "")).strip().lower()
    if backend in ("sim", "simulator"):
        return SimulatorFirewallAdapter()
    if backend in ("win", "windows", "windows-defender"):
        return WindowsDefenderAdapter(simulate_if_unprivileged=simulate_if_unprivileged)
    if backend in ("mac", "macos", "darwin", "pf", "macos-pf"):
        return MacOSFirewallAdapter()
    if backend in ("linux", "nft", "nftables", "linux-nftables"):
        return LinuxNftablesAdapter(simulate_if_unprivileged=simulate_if_unprivileged)

    if is_windows():
        return WindowsDefenderAdapter(simulate_if_unprivileged=simulate_if_unprivileged)
    if is_macos():
        return MacOSFirewallAdapter()
    return LinuxNftablesAdapter(simulate_if_unprivileged=simulate_if_unprivileged)


firewall_adapter: FirewallAdapter = get_firewall_adapter()


def get_firewall_backend_name() -> str:
    """Return human-readable name of the active OS firewall backend."""
    if is_windows():
        return "Windows Defender Firewall (NetSecurity)"
    if is_macos():
        return "macOS Packet Filter / Application Firewall (pfctl)"
    return "Linux Kernel (nftables)"
