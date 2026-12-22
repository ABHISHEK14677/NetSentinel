"""
Unit tests for the cross-platform NetSentinel firewall adapter layer.
Tests typed requests/results, validation, simulator, Linux nftables adapter,
Windows Defender adapter, fail-closed semantics, and factory selection.
"""

from unittest.mock import patch

import pytest

from netsentinel.firewall.base import (
    FirewallDirection,
    FirewallRuleRequest,
    validate_ip_or_cidr,
)
from netsentinel.firewall.factory import get_firewall_adapter
from netsentinel.firewall.linux import LinuxNftablesAdapter
from netsentinel.firewall.simulator import SimulatorFirewallAdapter
from netsentinel.firewall.windows import WindowsDefenderAdapter


def test_ip_and_cidr_validation():
    assert validate_ip_or_cidr("192.0.2.10") == "192.0.2.10"
    assert validate_ip_or_cidr("192.0.2.0/24") == "192.0.2.0/24"
    assert validate_ip_or_cidr("2001:db8::1") == "2001:db8::1"
    with pytest.raises(ValueError):
        validate_ip_or_cidr("1.2.3.4; rm -rf /")
    with pytest.raises(ValueError):
        validate_ip_or_cidr("")


def test_simulator_adapter_lifecycle():
    sim = SimulatorFirewallAdapter()
    init_res = sim.initialize_chains(dry_run=False)
    assert init_res["success"] is True
    assert init_res["simulated"] is True

    req = FirewallRuleRequest(
        target="203.0.113.5",
        direction=FirewallDirection.INBOUND,
        duration_seconds=120,
        reason="Port scan",
    )
    add_res = sim.add_block(req)
    assert add_res.success is True
    assert add_res.simulated is True
    assert add_res.verified is True

    verify_res = sim.verify_rule("203.0.113.5", direction="INBOUND")
    assert verify_res.verified is True

    rules = sim.list_managed_rules()
    assert len(rules) == 1
    assert rules[0].target == "203.0.113.5"

    rem_res = sim.remove_block("203.0.113.5", direction="INBOUND")
    assert rem_res.success is True
    assert sim.verify_rule("203.0.113.5", direction="INBOUND").verified is False


def test_linux_adapter_dry_run_and_fail_closed():
    fw = LinuxNftablesAdapter(simulate_if_unprivileged=False)
    req = FirewallRuleRequest(target="198.51.100.42", duration_seconds=60, dry_run=True)
    dry_res = fw.add_block(req)
    assert dry_res.success is True
    assert dry_res.dry_run is True
    assert "nft add element" in (dry_res.command or "")

    # Fail-closed when nft returns permission denied
    with patch.object(fw, "_execute_nft", return_value=(False, "", "Operation not permitted")):
        real_req = FirewallRuleRequest(target="198.51.100.42", duration_seconds=60, dry_run=False)
        res = fw.add_block(real_req)
        assert res.success is False
        assert res.verified is False
        assert "Operation not permitted" in (res.error or "")


def test_linux_adapter_live_mock_and_verification():
    fw = LinuxNftablesAdapter(simulate_if_unprivileged=False)

    def fake_nft(args):
        if args[:2] == ["add", "element"]:
            return (True, "", "")
        if args[:2] == ["list", "set"]:
            return (True, "elements = { 198.51.100.43 timeout 1m }", "")
        if args[:2] == ["delete", "element"]:
            return (True, "", "")
        return (True, "", "")

    with patch.object(fw, "_execute_nft", side_effect=fake_nft):
        req = FirewallRuleRequest(target="198.51.100.43", duration_seconds=60)
        res = fw.add_block(req)
        assert res.success is True
        assert res.verified is True
        assert res.simulated is False

        rem = fw.remove_block("198.51.100.43")
        assert rem.success is True


def test_windows_adapter_fail_closed_and_dry_run():
    fw = WindowsDefenderAdapter(simulate_if_unprivileged=False)
    req = FirewallRuleRequest(
        target="198.51.100.77",
        direction=FirewallDirection.OUTBOUND,
        duration_seconds=90,
        dry_run=True,
    )
    dry_res = fw.add_block(req)
    assert dry_res.success is True
    assert dry_res.dry_run is True
    assert "New-NetFirewallRule" in (dry_res.command or "")

    with patch.object(fw, "_is_windows_os", return_value=False):
        real_req = FirewallRuleRequest(target="198.51.100.77", duration_seconds=90)
        res = fw.add_block(real_req)
        assert res.success is False
        assert res.verified is False


def test_factory_selection():
    assert isinstance(get_firewall_adapter(platform_override="simulator"), SimulatorFirewallAdapter)
    assert isinstance(get_firewall_adapter(platform_override="linux"), LinuxNftablesAdapter)
    assert isinstance(get_firewall_adapter(platform_override="windows"), WindowsDefenderAdapter)
