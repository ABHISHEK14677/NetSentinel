"""
Tests for LAN Dashboard Access & Dynamic QR Code Generator
Verifies dynamic LAN IPv4 detection, container/loopback filtering, QR generation,
no embedded secrets, strict auth enforcement, LAN disablement (with localhost
preserved), multi-interface switching, diagnostics, and audit logging.
"""

import base64
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from netsentinel.config.config import settings
from netsentinel.main import app
from netsentinel.response.audit_logger import audit_logger
from netsentinel.service.lan_access import (
    build_lan_access_payload,
    list_lan_interfaces,
    update_lan_access_config,
)


def _mock_interfaces():
    return [
        {"interface": "wlan0", "ip": "192.168.1.42", "netmask": "255.255.255.0", "is_private": True, "is_primary": True},
        {"interface": "eth0", "ip": "10.0.0.15", "netmask": "255.255.255.0", "is_private": True, "is_primary": False},
    ]


def test_list_lan_interfaces_filters_loopback_and_containers():
    fake_addrs = {
        "lo": [SimpleNamespace(family=2, address="127.0.0.1", netmask="255.0.0.0")],
        "docker0": [SimpleNamespace(family=2, address="172.17.0.1", netmask="255.255.0.0")],
        "wlan0": [SimpleNamespace(family=2, address="192.168.1.42", netmask="255.255.255.0")],
    }
    fake_stats = {
        "lo": SimpleNamespace(isup=True),
        "docker0": SimpleNamespace(isup=True),
        "wlan0": SimpleNamespace(isup=True),
    }
    with patch("psutil.net_if_addrs", return_value=fake_addrs), \
         patch("psutil.net_if_stats", return_value=fake_stats), \
         patch("netsentinel.service.lan_access._detect_default_route_ip", return_value="192.168.1.42"):
        ifaces = list_lan_interfaces()
    ips = [i["ip"] for i in ifaces]
    assert "192.168.1.42" in ips
    assert "127.0.0.1" not in ips
    assert "172.17.0.1" not in ips


def test_qr_generation_uses_detected_ip_and_port_without_secrets(tmp_path):
    with patch("netsentinel.service.lan_access.list_lan_interfaces", return_value=_mock_interfaces()):
        payload = build_lan_access_payload(port=8443, scheme="http", config_dir=str(tmp_path))
    assert payload["available"] is True
    assert payload["dashboard_url"] == "http://192.168.1.42:8443/"
    assert payload["qr_data_uri"].startswith("data:image/png;base64,")
    raw_png = base64.b64decode(payload["qr_data_uri"].split(",", 1)[1])
    assert raw_png[:4] == b"\x89PNG"
    assert settings.dashboard_password not in payload["dashboard_url"]
    assert settings.jwt_secret not in payload["dashboard_url"]
    assert payload["plain_http_warning"] is True
    assert payload["auth_required"] is True


def test_qr_refreshes_on_interface_change_and_rejects_arbitrary_url(tmp_path):
    with patch("netsentinel.service.lan_access.list_lan_interfaces", return_value=_mock_interfaces()):
        p1 = build_lan_access_payload(port=8000, requested_ip="10.0.0.15", config_dir=str(tmp_path))
        assert p1["dashboard_url"] == "http://10.0.0.15:8000/"

        # Arbitrary external IP must not be reflected in URL
        p2 = build_lan_access_payload(port=8000, requested_ip="https://evil.example.com", config_dir=str(tmp_path))
        assert p2["dashboard_url"] == "http://192.168.1.42:8000/"
        assert any("not currently available" in w for w in p2["warnings"])


def test_no_lan_interface_produces_clear_warning(tmp_path):
    with patch("netsentinel.service.lan_access.list_lan_interfaces", return_value=[]):
        payload = build_lan_access_payload(port=8000, config_dir=str(tmp_path))
    assert payload["available"] is False
    assert payload["qr_data_uri"] is None
    assert any("No usable non-loopback" in w for w in payload["warnings"])


def test_lan_access_api_auth_and_disable_enforcement(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSENTINEL_CONFIG_DIR", str(tmp_path))
    orig_strict = settings.strict_auth
    settings.strict_auth = True
    try:
        client = TestClient(app)
        # Unauthenticated request to protected endpoint must fail
        unauth = client.get("/api/system/lan-access")
        assert unauth.status_code == 401

        # Authenticated request succeeds
        login = client.post(
            "/api/login",
            json={"username": settings.dashboard_username, "password": settings.dashboard_password},
        )
        assert login.status_code == 200
        token = login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        with patch("netsentinel.service.lan_access.list_lan_interfaces", return_value=_mock_interfaces()):
            ok = client.get("/api/system/lan-access", headers=headers)
            assert ok.status_code == 200
            assert ok.json()["dashboard_url"] == "http://192.168.1.42:8000/"

            # Disable LAN access
            dis = client.post(
                "/api/system/lan-access/config",
                headers=headers,
                json={"enabled": False, "operator": "TEST_ADMIN"},
            )
            assert dis.status_code == 200
            assert dis.json()["lan_access_enabled"] is False
            assert dis.json()["qr_data_uri"] is None

        # Non-loopback client must be blocked with 403 when LAN access is disabled
        lan_client = TestClient(app, client=("192.168.1.99", 54321))
        blocked = lan_client.get("/")
        assert blocked.status_code == 403

        # Localhost (127.0.0.1) continues to work
        local_client = TestClient(app, client=("127.0.0.1", 54321))
        local_ok = local_client.get("/metrics")
        assert local_ok.status_code == 200

        # Audit chain remains intact
        chain = audit_logger.verify_chain_integrity()
        assert chain["valid"] is True
    finally:
        settings.strict_auth = orig_strict
        update_lan_access_config(enabled=True, config_dir=str(tmp_path))
