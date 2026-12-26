"""Regression tests for LAN-accessible server configuration, precedence, validation, and CLI serve behavior."""

from __future__ import annotations

import socket
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from netsentinel.cli.main import cli
from netsentinel.config.config import settings
from netsentinel.main import app
from netsentinel.service.lan_access import (
    check_port_available,
    format_startup_banner,
    get_primary_lan_ip,
    list_lan_interfaces,
    resolve_server_config,
)


def _clear_server_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("HOST", "PORT", "NETSENTINEL_HOST", "NETSENTINEL_PORT", "NETSENTINEL_OPEN_BROWSER"):
        monkeypatch.delenv(var, raising=False)


def test_default_server_config(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_server_env(monkeypatch)
    cfg = resolve_server_config()
    assert cfg["host"] == "0.0.0.0"
    assert cfg["port"] == 8000
    assert cfg["host_source"] == "default"
    assert cfg["port_source"] == "default"


def test_env_vars_override_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_server_env(monkeypatch)
    monkeypatch.setenv("HOST", "127.0.0.1")
    monkeypatch.setenv("PORT", "9123")
    cfg = resolve_server_config()
    assert cfg["host"] == "127.0.0.1"
    assert cfg["port"] == 9123
    assert cfg["host_source"] == "HOST"
    assert cfg["port_source"] == "PORT"


def test_netsentinel_env_vars_used_as_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_server_env(monkeypatch)
    monkeypatch.setenv("NETSENTINEL_HOST", "192.168.1.10")
    monkeypatch.setenv("NETSENTINEL_PORT", "8088")
    cfg = resolve_server_config()
    assert cfg["host"] == "192.168.1.10"
    assert cfg["port"] == 8088
    assert cfg["host_source"] == "NETSENTINEL_HOST"
    assert cfg["port_source"] == "NETSENTINEL_PORT"


def test_cli_args_override_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_server_env(monkeypatch)
    monkeypatch.setenv("HOST", "10.0.0.1")
    monkeypatch.setenv("PORT", "9000")
    cfg = resolve_server_config(cli_host="0.0.0.0", cli_port=8443)
    assert cfg["host"] == "0.0.0.0"
    assert cfg["port"] == 8443
    assert cfg["host_source"] == "cli"
    assert cfg["port_source"] == "cli"


@pytest.mark.parametrize("bad_port", ["abc", "0", "-1", "65536", "99999"])
def test_invalid_port_env_raises_actionable_error(
    monkeypatch: pytest.MonkeyPatch, bad_port: str
) -> None:
    _clear_server_env(monkeypatch)
    monkeypatch.setenv("PORT", bad_port)
    with pytest.raises(ValueError, match="1 and 65535"):
        resolve_server_config()


def test_startup_banner_with_and_without_lan_ip() -> None:
    banner = format_startup_banner("0.0.0.0", 8000, scheme="http", lan_ip="10.20.30.40")
    assert "NetSentinel Server" in banner
    assert "Listening host: 0.0.0.0" in banner
    assert "Listening port: 8000" in banner
    assert "Local URL:   http://127.0.0.1:8000" in banner
    assert "Network URL: http://10.20.30.40:8000" in banner
    assert "Press Ctrl+C to stop the server." in banner

    with patch("netsentinel.service.lan_access.get_primary_lan_ip", return_value=None):
        no_lan = format_startup_banner("0.0.0.0", 8000, scheme="http", lan_ip=None)
    assert "Local URL:   http://127.0.0.1:8000" in no_lan
    assert "Warning:" in no_lan
    assert "Network URL:" not in no_lan


def test_lan_ip_detection_supports_private_ranges_and_filters_virtual() -> None:
    fake_addrs = {
        "lo": [SimpleNamespace(family=socket.AF_INET, address="127.0.0.1", netmask="255.0.0.0")],
        "docker0": [SimpleNamespace(family=socket.AF_INET, address="172.17.0.1", netmask="255.255.0.0")],
        "veth123": [SimpleNamespace(family=socket.AF_INET, address="172.18.0.2", netmask="255.255.0.0")],
        "eth0": [SimpleNamespace(family=socket.AF_INET, address="172.20.10.5", netmask="255.255.255.0")],
        "wlan0": [SimpleNamespace(family=socket.AF_INET, address="10.0.1.25", netmask="255.255.255.0")],
    }
    fake_stats = {name: SimpleNamespace(isup=True) for name in fake_addrs}
    with (
        patch("psutil.net_if_addrs", return_value=fake_addrs),
        patch("psutil.net_if_stats", return_value=fake_stats),
        patch("netsentinel.service.lan_access._detect_default_route_ip", return_value="10.0.1.25"),
    ):
        ifaces = list_lan_interfaces()
        primary = get_primary_lan_ip()

    ips = [i["ip"] for i in ifaces]
    assert ips == ["10.0.1.25", "172.20.10.5"]
    assert primary == "10.0.1.25"


def test_port_conflict_raises_without_silent_fallback() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        busy_port = blocker.getsockname()[1]
        with pytest.raises(RuntimeError, match=f"127.0.0.1:{busy_port}"):
            check_port_available("127.0.0.1", busy_port)


def test_cli_serve_help_and_port_conflict(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_server_env(monkeypatch)
    runner = CliRunner()
    help_res = runner.invoke(cli, ["serve", "--help"])
    assert help_res.exit_code == 0
    assert "--host" in help_res.output
    assert "--port" in help_res.output
    assert "--open-browser" in help_res.output

    bad_res = runner.invoke(cli, ["serve", "--port", "70000"])
    assert bad_res.exit_code != 0
    assert "1 and 65535" in bad_res.output

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        busy_port = blocker.getsockname()[1]
        conflict_res = runner.invoke(cli, ["serve", "--host", "127.0.0.1", "--port", str(busy_port)])
        assert conflict_res.exit_code != 0
        assert str(busy_port) in conflict_res.output


def test_server_responds_on_localhost_and_lan_host_header() -> None:
    orig_strict = settings.strict_auth
    settings.strict_auth = True
    try:
        local_client = TestClient(app, client=("127.0.0.1", 50000))
        r_local = local_client.get("/metrics", headers={"Host": "127.0.0.1:8000"})
        assert r_local.status_code == 200

        lan_client = TestClient(app, client=("192.168.1.50", 50000))
        r_lan = lan_client.get("/", headers={"Host": "192.168.1.25:8000"})
        assert r_lan.status_code == 200

        # Protected API still enforces auth over LAN
        r_unauth = lan_client.get("/api/system/lan-access", headers={"Host": "192.168.1.25:8000"})
        assert r_unauth.status_code == 401
    finally:
        settings.strict_auth = orig_strict
