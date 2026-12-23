"""
Unit & Integration Tests for Cross-Platform Background Service & Auto-Startup
Covers Linux systemd, Windows SCM, macOS launchd, startup preference independence,
duplicate prevention, honest health reporting, API routes, CLI commands,
firewall reconciliation, and HMAC-SHA256 audit-log continuity.
"""

from types import SimpleNamespace
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

from netsentinel.cli.main import cli
from netsentinel.main import app
from netsentinel.response.audit_logger import audit_logger
from netsentinel.response.reconciliation import firewall_reconciler
from netsentinel.service.base import ServiceOperationResult, ServicePermissions, ServiceStatus
from netsentinel.service.linux import LinuxSystemdServiceManager
from netsentinel.service.macos import MacOSLaunchdServiceManager
from netsentinel.service.manager import (
    get_runtime_startup_state,
    get_startup_preferences,
    perform_service_action,
    update_startup_preferences,
)
from netsentinel.service.windows import WindowsServiceManager


def test_startup_preferences_independent_persistence(tmp_path):
    cfg_dir = str(tmp_path)
    prefs = get_startup_preferences(config_dir=cfg_dir)
    assert prefs.run_in_background is False
    assert prefs.start_on_app_launch is True
    assert prefs.start_at_system_boot is False
    assert prefs.launch_dashboard_at_login is False

    fake_mgr = LinuxSystemdServiceManager(scope="user")
    with patch.object(fake_mgr, "enable", return_value=ServiceOperationResult(True, "enable", "ok", "systemd")), \
         patch.object(fake_mgr, "set_dashboard_login_autostart", return_value=ServiceOperationResult(True, "dashboard_login_enable", "ok", "systemd")):
        state = update_startup_preferences(
            {"run_in_background": True, "start_on_app_launch": False},
            config_dir=cfg_dir,
            service_manager=fake_mgr,
        )
    assert state["preferences"]["run_in_background"] is True
    assert state["preferences"]["start_on_app_launch"] is False
    assert state["preferences"]["start_at_system_boot"] is False
    assert state["preferences"]["launch_dashboard_at_login"] is False


def test_linux_systemd_manager_lifecycle_and_xdg_autostart(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    mgr = LinuxSystemdServiceManager(scope="user")

    with patch.object(mgr, "_run", return_value=(0, "enabled", "")), \
         patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"):
        inst = mgr.install(enable_boot=True)
        assert inst.success is True
        assert "Restart=on-failure" in open(mgr.unit_path, encoding="utf-8").read()
        assert "StartLimitBurst=5" in open(mgr.unit_path, encoding="utf-8").read()

        login_on = mgr.set_dashboard_login_autostart(True)
        assert login_on.success is True
        assert "netsentinel ui" in open(mgr.desktop_autostart_path, encoding="utf-8").read()

        login_off = mgr.set_dashboard_login_autostart(False)
        assert login_off.success is True

        uninst = mgr.uninstall()
        assert uninst.success is True


def test_linux_system_scope_requires_root_for_unprivileged_user():
    mgr = LinuxSystemdServiceManager(scope="system")
    with patch("netsentinel.service.linux._is_root", return_value=False):
        res = mgr.start()
        assert res.success is False
        assert res.requires_elevation is True


def test_windows_scm_manager_permissions_and_commands():
    mgr = WindowsServiceManager()
    with patch("netsentinel.service.windows._is_windows_admin", return_value=False):
        res = mgr.start()
        assert res.success is False
        assert res.requires_elevation is True

    with patch("netsentinel.service.windows._is_windows_admin", return_value=True), \
         patch.object(mgr, "_run", return_value=(0, "SERVICE_NAME: NetSentinel\n        STATE              : 4  RUNNING\n        PID                : 4242", "")):
        inst = mgr.install(enable_boot=True)
        assert inst.success is True
        st = mgr.get_status()
        assert st.running is True
        assert st.pid == 4242

        ui_res = mgr.set_dashboard_login_autostart(True)
        assert ui_res.success is True


def test_macos_launchd_manager_plists(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    mgr = MacOSLaunchdServiceManager(scope="user")
    with patch.object(mgr, "_run", return_value=(0, "state = running\npid = 9100", "")), \
         patch("shutil.which", return_value="/bin/launchctl"):
        inst = mgr.install(enable_boot=True)
        assert inst.success is True
        st = mgr.get_status()
        assert st.installed is True
        assert st.enabled is True
        assert st.running is True
        assert st.pid == 9100

        ui_res = mgr.set_dashboard_login_autostart(True)
        assert ui_res.success is True
        uninst = mgr.uninstall()
        assert uninst.success is True


def test_honest_health_reporting_when_firewall_unavailable(tmp_path):
    fake_mgr = LinuxSystemdServiceManager(scope="user")
    fake_status = ServiceStatus(
        platform="linux",
        backend="systemd",
        scope="user",
        installed=True,
        enabled=False,
        running=True,
        state="running",
        pid=1234,
        permissions=ServicePermissions(is_privileged=False, can_manage_system_service=True),
    )
    fake_caps = SimpleNamespace(backend_name="linux_nftables", available=False, simulated_mode=False, warnings=["nft binary missing"])
    with patch.object(fake_mgr, "get_status", return_value=fake_status), \
         patch("netsentinel.response.firewall_manager.firewall_manager.check_capabilities", return_value=fake_caps):
        state = get_runtime_startup_state(config_dir=str(tmp_path), service_manager=fake_mgr)
        assert state["protection_health"]["health"] == "unavailable"
        assert state["service"]["health"] == "unavailable"


def test_desktop_connects_without_duplicate_when_engine_running():
    from netsentinel.desktop import app as desktop_app

    with patch("netsentinel.service.manager.is_local_engine_reachable", return_value=True), \
         patch("netsentinel.desktop.app._launch_desktop_window") as mock_ui, \
         patch("netsentinel.desktop.app.BackendServerManager") as mock_srv:
        rc = desktop_app.main(["--port", "8000"])
        assert rc == 0
        mock_ui.assert_called_once()
        mock_srv.assert_not_called()


def test_service_api_endpoints_and_audit_chain_continuity(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSENTINEL_CONFIG_DIR", str(tmp_path))
    client = TestClient(app)

    res_get = client.get("/api/settings/service")
    assert res_get.status_code == 200
    body = res_get.json()
    assert "preferences" in body
    assert "service" in body
    assert "protection_health" in body

    res_pref = client.post(
        "/api/settings/service/preferences",
        json={"run_in_background": True, "operator": "TEST_ADMIN"},
    )
    assert res_pref.status_code == 200
    assert res_pref.json()["preferences"]["run_in_background"] is True

    res_act = client.post(
        "/api/settings/service/action",
        json={"action": "status", "operator": "TEST_ADMIN"},
    )
    assert res_act.status_code == 200
    assert res_act.json()["success"] is True

    res_logs = client.get("/api/settings/service/logs?lines=10")
    assert res_logs.status_code == 200
    assert "lines" in res_logs.json()

    # Verify audit chain integrity & firewall reconciliation remain intact
    chain = audit_logger.verify_chain_integrity()
    assert chain["valid"] is True
    recon = firewall_reconciler.reconcile(auto_heal=False)
    assert "in_sync" in recon


def test_cli_service_status_and_startup(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSENTINEL_CONFIG_DIR", str(tmp_path))
    runner = CliRunner()
    res = runner.invoke(cli, ["service", "status", "--json"])
    assert res.exit_code == 0
    assert '"service"' in res.output

    res_pref = runner.invoke(cli, ["service", "startup", "--background", "true", "--json"])
    assert res_pref.exit_code == 0
    assert '"run_in_background": true' in res_pref.output
