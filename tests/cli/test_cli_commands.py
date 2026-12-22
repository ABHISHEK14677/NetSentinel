"""CLI command coverage tests for `netsentinel.cli.main`."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner

from netsentinel.cli.main import cli


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.mark.e2e
def test_cli_help_and_version(runner: CliRunner) -> None:
    res_help = runner.invoke(cli, ["--help"])
    assert res_help.exit_code == 0
    assert "NetSentinel" in res_help.output

    res_ver = runner.invoke(cli, ["version", "--json"])
    assert res_ver.exit_code == 0
    data = json.loads(res_ver.output)
    assert data["app"] == "NetSentinel"
    assert "version" in data
    assert "os" in data


@pytest.mark.e2e
def test_cli_status_health_doctor(runner: CliRunner) -> None:
    for cmd in (["status", "--json"], ["health", "--json"], ["doctor", "--json"]):
        res = runner.invoke(cli, cmd)
        assert res.exit_code == 0, f"{cmd} failed: {res.output}"
        data = json.loads(res.output)
        assert isinstance(data, dict)


@pytest.mark.e2e
def test_cli_mode_threats_blocks_approvals_audit(runner: CliRunner) -> None:
    res_mode = runner.invoke(cli, ["mode", "show", "--json"])
    assert res_mode.exit_code == 0
    assert "protection_mode" in json.loads(res_mode.output)

    res_set = runner.invoke(cli, ["mode", "set", "MONITOR_ONLY", "--yes", "--json"])
    assert res_set.exit_code == 0
    assert json.loads(res_set.output)["current_mode"] == "MONITOR_ONLY"

    res_ingest = runner.invoke(
        cli,
        ["threats", "ingest", "--source-ip", "203.0.113.45", "--category", "PORT_SCAN", "--json"],
    )
    assert res_ingest.exit_code == 0
    assert json.loads(res_ingest.output)["source_ip"] == "203.0.113.45"

    for cmd in (
        ["threats", "list", "--json"],
        ["blocks", "list", "--json"],
        ["blocks", "inspect", "203.0.113.45", "--json"],
        ["blocks", "rollback", "203.0.113.45", "--yes", "--json"],
        ["approvals", "list", "--json"],
        ["audit", "verify", "--json"],
        ["settings", "storage", "--json"],
    ):
        res = runner.invoke(cli, cmd)
        assert res.exit_code == 0, f"{cmd} failed: {res.output}"
        json.loads(res.output)
