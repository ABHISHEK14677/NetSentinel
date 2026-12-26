"""
Comprehensive tests for NetSentinel Windows Desktop conversion:
- App paths & portable/AppData resolution
- Persistent user config & per-install secret generation
- Windows Defender Firewall manager (netsh + validation + simulation)
- Auto-updater version comparison, manifest check, & SHA-256 verification
- Desktop launcher port conflict avoidance & FastAPI backend lifecycle
"""

import hashlib
import http.server
import json
import os
import socket
import sys
import threading
import urllib.request
from unittest.mock import MagicMock, patch

import pytest

from netsentinel.config import app_paths, user_config
from netsentinel.desktop import app as desktop_app
from netsentinel.desktop import updater
from netsentinel.firewall.windows import WindowsDefenderAdapter
from netsentinel.response.windows_firewall import WindowsFirewallManager, _sanitize_rule_target


def test_sqlite_url_from_path():
    posix_url = app_paths.sqlite_url_from_path("/tmp/netsentinel_test.db")
    if os.name == "nt":
        assert posix_url.startswith("sqlite:///")
        assert posix_url.endswith("/tmp/netsentinel_test.db")
    else:
        assert posix_url == "sqlite:////tmp/netsentinel_test.db"

    # Simulated Windows path conversion via PureWindowsPath-like string
    with patch("netsentinel.config.app_paths.os.path.abspath", return_value="C:/Users/Alice/AppData/Local/NetSentinel/data/netsentinel.db"):
        win_url = app_paths.sqlite_url_from_path("C:\\Users\\Alice\\AppData\\Local\\NetSentinel\\data\\netsentinel.db")
        assert win_url.startswith("sqlite:///")
        assert "netsentinel.db" in win_url


def test_portable_and_appdata_paths(monkeypatch, tmp_path):
    monkeypatch.setenv("NETSENTINEL_PORTABLE", "1")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "meipass"), raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "NetSentinel-Portable-x64.exe"))

    assert app_paths.is_frozen() is True
    assert app_paths.is_portable() is True
    assert app_paths.get_app_data_dir() == str(tmp_path / "data")
    assert app_paths.get_evidence_dir() == str(tmp_path / "data" / "evidence")
    assert app_paths.get_resource_path("dashboard", "templates") == str(tmp_path / "meipass" / "dashboard" / "templates")


def test_user_config_preserves_secrets_across_upgrades(tmp_path):
    cfg_dir = str(tmp_path / "cfg")
    first = user_config.ensure_instance_secrets(config_dir=cfg_dir)
    assert len(first["jwt_secret"]) == 64
    assert len(first["audit_secret_key"]) == 64

    # Save an extra preference and re-run ensure_instance_secrets
    user_config.save_user_config({"monitored_interface": "Wi-Fi"}, config_dir=cfg_dir)
    second = user_config.ensure_instance_secrets(config_dir=cfg_dir)
    assert second["jwt_secret"] == first["jwt_secret"]
    assert second["audit_secret_key"] == first["audit_secret_key"]

    # None updates must not clobber existing keys
    merged = user_config.save_user_config({"monitored_interface": None}, config_dir=cfg_dir)
    assert merged["monitored_interface"] == "Wi-Fi"
    assert user_config.mask_secret(first["jwt_secret"]).endswith(first["jwt_secret"][-2:])
    assert user_config.mask_secret("") == "<unset>"


def test_validate_startup_config():
    ok_obj = MagicMock(db_path="/tmp/a.db", database_url=None, jwt_secret="a" * 32, audit_secret_key="b" * 32)
    assert user_config.validate_startup_config(ok_obj)["valid"] is True

    bad_obj = MagicMock(db_path="", database_url=None, jwt_secret="short", audit_secret_key="")
    res = user_config.validate_startup_config(bad_obj)
    assert res["valid"] is False
    assert len(res["warnings"]) >= 3


def test_windows_firewall_validation_and_simulation():
    with pytest.raises(ValueError):
        _sanitize_rule_target("1.2.3.4 & calc.exe")

    fw = WindowsDefenderAdapter(simulate_if_unprivileged=True)
    # Force non-Windows / unprivileged simulation fallback
    with patch.object(fw, "_is_windows_os", return_value=False):
        init_res = fw.initialize_chains(dry_run=False)
        assert init_res["success"] is True
        assert init_res["simulated"] is True

        dry = fw.apply_temporary_block("203.0.113.10", duration_seconds=60, dry_run=True)
        assert dry["dry_run"] is True
        assert "New-NetFirewallRule" in dry["command"]

        applied = fw.apply_temporary_block("203.0.113.10", duration_seconds=60, direction="INBOUND", dry_run=False)
        assert applied["success"] is True
        assert applied["simulated"] is True

        verified = fw.verify_rule_exists("203.0.113.10", direction="INBOUND")
        assert verified["verified"] is True

        removed = fw.remove_rule("203.0.113.10", direction="INBOUND")
        assert removed["success"] is True
        assert fw.verify_rule_exists("203.0.113.10", direction="INBOUND")["verified"] is False


def test_windows_firewall_live_powershell_mock():
    fw = WindowsDefenderAdapter(simulate_if_unprivileged=False)
    fw.powershell_binary = "powershell"

    def fake_ps(script: str):
        if "Get-NetFirewallProfile" in script:
            return (True, '[{"Name":"Domain","Enabled":true}]', "")
        if "New-NetFirewallRule" in script:
            return (True, "", "")
        if "Get-NetFirewallRule" in script:
            return (True, "True", "")
        if "Remove-NetFirewallRule" in script:
            return (True, "", "")
        return (False, "", "Unknown")

    with (
        patch.object(fw, "_is_windows_os", return_value=True),
        patch.object(fw, "_is_admin", return_value=True),
        patch.object(fw, "_run_powershell", side_effect=fake_ps),
    ):
        assert fw.initialize_chains()["success"] is True
        res = fw.apply_temporary_block("198.51.100.77", duration_seconds=120, direction="OUTBOUND")
        assert res["success"] is True
        assert res["simulated"] is False
        ver = fw.verify_rule_exists("198.51.100.77", direction="OUTBOUND")
        assert ver["verified"] is True
        assert fw.remove_rule("198.51.100.77", direction="OUTBOUND")["success"] is True


def test_updater_version_and_sha256_verification(tmp_path, monkeypatch):
    assert updater.is_newer_version("14.1.0", "14.0.0") is True
    assert updater.is_newer_version("14.0.0", "14.0.0") is False
    assert updater.is_newer_version("13.9.9", "14.0.0") is False

    monkeypatch.setenv("NETSENTINEL_UPDATES_DIR", str(tmp_path / "updates"))
    payload_bytes = b"NetSentinel-Installer-Binary-Payload"
    good_sha = hashlib.sha256(payload_bytes).hexdigest()
    manifest = {
        "version": "14.1.0",
        "download_url": "",
        "sha256": good_sha,
        "release_notes": "Windows stability release",
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/manifest.json":
                body = json.dumps(manifest).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/NetSentinel-Setup-x64.exe":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(payload_bytes)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    manifest["download_url"] = f"http://127.0.0.1:{port}/NetSentinel-Setup-x64.exe"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        chk = updater.check_for_updates(
            manifest_url=f"http://127.0.0.1:{port}/manifest.json",
            current_version="14.0.0",
        )
        assert chk["checked"] is True
        assert chk["update_available"] is True
        assert chk["latest_version"] == "14.1.0"

        staged_ok = updater.download_and_stage_update(manifest["download_url"], good_sha)
        assert staged_ok["success"] is True
        assert os.path.exists(staged_ok["staged_path"])

        staged_bad = updater.download_and_stage_update(manifest["download_url"], "0" * 64, filename="bad.exe")
        assert staged_bad["success"] is False
        assert not os.path.exists(str(tmp_path / "updates" / "bad.exe"))
    finally:
        server.shutdown()
        server.server_close()


def test_desktop_port_conflict_and_backend_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSENTINEL_LOGS_DIR", str(tmp_path / "logs"))

    # Occupy a port and verify find_available_port skips it cleanly
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", 0))
        busy_port = blocker.getsockname()[1]
        chosen = desktop_app.find_available_port(preferred_port=busy_port, host="127.0.0.1")
        assert chosen != busy_port
        assert chosen > 0

    guard = desktop_app.SingleInstanceGuard()
    assert guard.acquire() is True
    guard.release()

    free_port = desktop_app.find_available_port(preferred_port=18800, host="127.0.0.1")
    backend = desktop_app.BackendServerManager(host="127.0.0.1", port=free_port)
    try:
        assert backend.start(timeout_seconds=15.0) is True
        with urllib.request.urlopen(f"{backend.base_url}/api/desktop/status", timeout=5.0) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["app_name"] == "NetSentinel"
            assert "firewall_backend" in data
        with urllib.request.urlopen(f"{backend.base_url}/login", timeout=5.0) as resp:
            assert resp.status == 200
    finally:
        backend.stop(timeout_seconds=5.0)
