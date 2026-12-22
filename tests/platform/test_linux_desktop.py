"""Tests for NetSentinel Linux desktop packaging, XDG paths, and launcher."""

import os
import tempfile
import urllib.request

from netsentinel.config import app_paths, user_config
from netsentinel.config.config import settings
from netsentinel.desktop.app import (
    BackendServerManager,
    SingleInstanceGuard,
    find_available_port,
    main as desktop_main,
)
from platforms.linux.packaging.generate_icon import create_shield_icons


def test_app_paths_xdg_and_portable(monkeypatch, tmp_path):
    monkeypatch.delenv("NETSENTINEL_PORTABLE", raising=False)
    monkeypatch.setenv("NETSENTINEL_USE_XDG", "1")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    assert app_paths.get_app_config_dir() == str(tmp_path / "cfg" / "netsentinel")
    assert app_paths.get_app_data_dir() == str(tmp_path / "data" / "netsentinel")
    assert app_paths.get_evidence_dir() == str(tmp_path / "data" / "netsentinel" / "evidence")
    assert app_paths.get_logs_dir() == str(tmp_path / "state" / "netsentinel" / "logs")
    assert app_paths.get_updates_dir() == str(tmp_path / "cache" / "netsentinel" / "updates")

    app_paths.ensure_runtime_dirs()
    assert os.path.isdir(app_paths.get_app_config_dir())
    assert os.path.isdir(app_paths.get_app_data_dir())
    assert os.path.isdir(app_paths.get_evidence_dir())
    assert os.path.isdir(app_paths.get_logs_dir())
    assert os.path.isdir(app_paths.get_updates_dir())

    monkeypatch.setenv("NETSENTINEL_PORTABLE", "1")
    assert app_paths.is_portable() is True
    assert app_paths.get_app_data_dir().endswith(os.path.join("data"))


def test_user_config_persistence_and_secrets(tmp_path):
    cfg_dir = str(tmp_path / "config")
    secrets_first = user_config.ensure_instance_secrets(config_dir=cfg_dir)
    assert len(secrets_first["jwt_secret"]) == 64
    assert len(secrets_first["audit_secret_key"]) == 64

    # Subsequent calls preserve existing secrets
    secrets_second = user_config.ensure_instance_secrets(config_dir=cfg_dir)
    assert secrets_second == secrets_first

    user_config.save_user_config({"monitored_interface": "wlan0"}, config_dir=cfg_dir)
    loaded = user_config.load_user_config(config_dir=cfg_dir)
    assert loaded["monitored_interface"] == "wlan0"
    assert loaded["jwt_secret"] == secrets_first["jwt_secret"]
    assert user_config.mask_secret(secrets_first["jwt_secret"]).endswith(secrets_first["jwt_secret"][-2:])
    assert user_config.validate_startup_config(settings)["valid"] is True


def test_single_instance_guard(monkeypatch, tmp_path):
    monkeypatch.setenv("NETSENTINEL_LOGS_DIR", str(tmp_path / "logs"))
    g1 = SingleInstanceGuard("test_ns.lock")
    g2 = SingleInstanceGuard("test_ns.lock")
    assert g1.acquire() is True
    assert g2.acquire() is False
    g1.release()
    assert g2.acquire() is True
    g2.release()


def test_backend_server_manager_and_cli_version():
    assert desktop_main(["--version"]) == 0
    port = find_available_port(preferred_port=18900, host="127.0.0.1")
    manager = BackendServerManager(host="127.0.0.1", port=port)
    try:
        assert manager.start(timeout_seconds=15.0) is True
        with urllib.request.urlopen(f"{manager.base_url}/metrics", timeout=3.0) as resp:
            assert resp.status == 200
    finally:
        manager.stop(timeout_seconds=5.0)


def test_generate_linux_icons():
    with tempfile.TemporaryDirectory() as tmp:
        main_png = create_shield_icons(tmp)
        assert os.path.isfile(main_png)
        assert os.path.isfile(os.path.join(tmp, "icons", "256x256", "apps", "netsentinel.png"))
        assert os.path.isfile(os.path.join(tmp, "icons", "48x48", "apps", "netsentinel.png"))
