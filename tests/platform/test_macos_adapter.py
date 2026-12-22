"""Unit & platform tests for MacOSFirewallAdapter and cross-platform path resolution."""

from __future__ import annotations

import pytest

from netsentinel.firewall.base import FirewallDirection, FirewallRuleRequest
from netsentinel.firewall.factory import get_firewall_adapter
from netsentinel.firewall.macos import MacOSFirewallAdapter


@pytest.mark.unit
def test_factory_selects_macos_adapter() -> None:
    adapter = get_firewall_adapter(platform_override="macos")
    assert isinstance(adapter, MacOSFirewallAdapter)
    assert adapter.backend_name == "macos-pf"


@pytest.mark.unit
def test_macos_adapter_does_not_claim_nftables_or_silently_simulate() -> None:
    adapter = MacOSFirewallAdapter()
    caps = adapter.check_capabilities()
    assert caps.backend_name == "macos-pf"
    assert caps.simulated_mode is False
    assert "nftables" not in caps.details.lower()

    # Dry-run succeeds as a preview without modifying anything
    dry_req = FirewallRuleRequest(target="198.51.100.99", direction=FirewallDirection.INBOUND, dry_run=True)
    dry_res = adapter.add_block(dry_req)
    assert dry_res.success is True
    assert dry_res.dry_run is True
    assert dry_res.simulated is False

    # Live add_block on non-macOS or unprivileged host must fail closed (never silently simulate)
    live_req = FirewallRuleRequest(target="198.51.100.99", direction=FirewallDirection.INBOUND, dry_run=False)
    live_res = adapter.add_block(live_req)
    assert live_res.simulated is False
    if not caps.available:
        assert live_res.success is False
        assert live_res.error
