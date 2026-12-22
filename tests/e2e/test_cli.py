"""
End-to-end CLI tests for NetSentinel using Click's CliRunner.
Verifies JSON output, exit codes, mode management, threat ingestion,
block inspection, audit chain verification, and doctor diagnostics.
"""

import json
from click.testing import CliRunner

from cli.main import cli


def test_cli_version_and_status():
    runner = CliRunner()
    res_ver = runner.invoke(cli, ["version", "--json"])
    assert res_ver.exit_code == 0
    ver_data = json.loads(res_ver.output)
    assert ver_data["app"] == "NetSentinel"

    res_status = runner.invoke(cli, ["status", "--json"])
    assert res_status.exit_code == 0
    status_data = json.loads(res_status.output)
    assert "protection_mode" in status_data
    assert "firewall_backend" in status_data


def test_cli_mode_show_and_set():
    runner = CliRunner()
    res_show = runner.invoke(cli, ["mode", "show", "--json"])
    assert res_show.exit_code == 0

    res_set = runner.invoke(cli, ["mode", "set", "ASSISTED_PROTECTION", "--yes", "--json"])
    assert res_set.exit_code == 0
    data = json.loads(res_set.output)
    assert data["current_mode"] == "ASSISTED_PROTECTION"

    # Restore safe default
    runner.invoke(cli, ["mode", "set", "MONITOR_ONLY", "--yes", "--json"])


def test_cli_audit_verify_and_doctor():
    runner = CliRunner()
    res_audit = runner.invoke(cli, ["audit", "verify", "--json"])
    assert res_audit.exit_code == 0
    assert json.loads(res_audit.output)["valid"] is True

    res_doc = runner.invoke(cli, ["doctor", "--json"])
    assert res_doc.exit_code == 0
    doc = json.loads(res_doc.output)
    assert doc["database_ok"] is True
    assert doc["audit_chain_valid"] is True


def test_cli_blocks_and_approvals_list():
    runner = CliRunner()
    res_blocks = runner.invoke(cli, ["blocks", "list", "--json"])
    assert res_blocks.exit_code == 0
    assert "database_blocks" in json.loads(res_blocks.output)

    res_app = runner.invoke(cli, ["approvals", "list", "--json"])
    assert res_app.exit_code == 0
    assert "approvals" in json.loads(res_app.output)
