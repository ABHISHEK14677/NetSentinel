"""Unit and CLI tests for GitHub Releases auto-updater."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
import pytest
from click.testing import CliRunner

from netsentinel.cli.main import cli
from netsentinel.config.config import settings
from netsentinel.desktop.updater import check_for_updates, is_newer_version


@pytest.mark.unit
def test_default_manifest_url_points_to_github_releases() -> None:
    assert settings.update_manifest_url.startswith("https://github.com/ABHISHEK14677/NetSentinel/releases/")
    assert settings.update_manifest_url.endswith("/manifest.json")


@pytest.mark.unit
def test_version_comparison_and_manifest_check() -> None:
    assert is_newer_version("14.1.0", "14.0.0") is True
    assert is_newer_version("14.0.0", "14.0.0") is False

    manifest = {
        "version": "14.1.0",
        "download_url": "https://github.com/ABHISHEK14677/NetSentinel/releases/download/v14.1.0/NetSentinel-Setup.exe",
        "sha256": "a" * 64,
        "artifacts": {
            "linux_deb": {
                "download_url": "https://github.com/ABHISHEK14677/NetSentinel/releases/download/v14.1.0/netsentinel_14.1.0_amd64.deb",
                "sha256": "b" * 64,
            },
            "windows": {
                "download_url": "https://github.com/ABHISHEK14677/NetSentinel/releases/download/v14.1.0/NetSentinel-Setup.exe",
                "sha256": "c" * 64,
            },
        },
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(manifest).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/manifest.json"
        res = check_for_updates(manifest_url=url, current_version="14.0.0")
        assert res["checked"] is True
        assert res["update_available"] is True
        assert res["latest_version"] == "14.1.0"
        assert res["download_url"].startswith("https://github.com/ABHISHEK14677/NetSentinel/releases/")

        runner = CliRunner()
        cli_res = runner.invoke(cli, ["update", "check", "--manifest-url", url, "--json"])
        assert cli_res.exit_code == 0
        cli_data = json.loads(cli_res.output)
        assert cli_data["update_available"] is True
    finally:
        server.shutdown()
        server.server_close()
