"""Packaging validation tests for Linux .deb, Windows, macOS, and CI workflows."""

from __future__ import annotations

import os
import shutil
import subprocess
import yaml
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


@pytest.mark.unit
def test_packaging_configurations_exist() -> None:
    expected = [
        "packaging/windows/netsentinel-cli.spec",
        "packaging/windows/netsentinel-setup.iss",
        "packaging/windows/version_info.txt",
        "platforms/windows/packaging/netsentinel.spec",
        "platforms/windows/packaging/netsentinel-portable.spec",
        "platforms/windows/packaging/installer.nsi",
        "packaging/linux/netsentinel-cli.spec",
        "packaging/linux/debian/control",
        "packaging/linux/debian/conffiles",
        "packaging/linux/debian/postinst",
        "packaging/linux/debian/prerm",
        "packaging/linux/debian/postrm",
        "packaging/linux/debian/netsentinel.service",
        "packaging/macos/netsentinel.spec",
        "packaging/macos/netsentinel-gui.spec",
        "scripts/build_deb.sh",
        "scripts/build_linux.sh",
        "scripts/build_linux_cli.sh",
        "scripts/build_windows.ps1",
        "scripts/build_macos.sh",
        "platforms/macos/install.sh",
        "platforms/macos/start.sh",
        "platforms/macos/stop.sh",
    ]
    for rel in expected:
        assert os.path.exists(os.path.join(ROOT, rel)), f"Missing packaging file: {rel}"


@pytest.mark.unit
def test_github_workflows_are_valid_yaml() -> None:
    for wf in (".github/workflows/tests.yml", ".github/workflows/build-release.yml"):
        path = os.path.join(ROOT, wf)
        assert os.path.exists(path), f"Missing workflow: {wf}"
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        assert isinstance(data, dict) and "jobs" in data


@pytest.mark.unit
def test_release_workflow_enforces_required_artifacts() -> None:
    path = os.path.join(ROOT, ".github", "workflows", "build-release.yml")
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    for expected_asset in (
        "NetSentinel-Setup-Windows-x64.exe",
        "netsentinel-linux-amd64.deb",
        "NetSentinel-macOS.dmg",
        "netsentinel-cli-windows-x64.zip",
        "netsentinel-cli-linux-x64.tar.gz",
        "netsentinel-cli-macos-arm64.tar.gz",
        "netsentinel-cli-macos-x64.tar.gz",
        "SHA256SUMS",
    ):
        assert expected_asset in content, f"Missing {expected_asset} in build-release.yml"


@pytest.mark.platform_linux
def test_debian_package_metadata_and_contents() -> None:
    deb_path = os.path.join(ROOT, "dist", "netsentinel-linux-amd64.deb")
    if not shutil.which("dpkg-deb") or not os.path.exists(deb_path):
        pytest.skip("dpkg-deb or built .deb package not present")

    info = subprocess.run(
        ["dpkg-deb", "--info", deb_path], capture_output=True, text=True, check=True
    )
    assert "Package: netsentinel" in info.stdout
    assert "Architecture: amd64" in info.stdout

    contents = subprocess.run(
        ["dpkg-deb", "--contents", deb_path], capture_output=True, text=True, check=True
    )
    assert "./usr/bin/netsentinel" in contents.stdout
    assert "./etc/netsentinel/netsentinel.env" in contents.stdout
    assert "./lib/systemd/system/netsentinel.service" in contents.stdout
