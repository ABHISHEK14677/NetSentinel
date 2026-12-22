"""
NetSentinel - Windows Auto-Update & Integrity Verification Manager
Handles version comparison, manifest checks, SHA-256 verification,
staged downloads, and safe installer handoff while preserving user data.
"""

import hashlib
import hmac
import json
import logging
import os
import subprocess
import urllib.request
from typing import Any, Dict, Optional, Tuple

from netsentinel.config.app_paths import get_updates_dir, is_windows
from netsentinel.config.config import settings

logger = logging.getLogger("netsentinel.updater")


def parse_version(version_str: str) -> Tuple[int, ...]:
    """Parse a semantic version string (e.g. '14.0.1' or 'v14.0.1') into a tuple of ints."""
    clean = (version_str or "0.0.0").strip().lstrip("vV")
    parts = []
    for segment in clean.split("."):
        digits = "".join(ch for ch in segment if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if `latest` is strictly newer than `current`."""
    return parse_version(latest) > parse_version(current)


def verify_file_sha256(file_path: str, expected_sha256: str) -> bool:
    """Verify a file's SHA-256 digest in constant time."""
    expected = (expected_sha256 or "").strip().lower()
    if len(expected) != 64:
        return False
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return hmac.compare_digest(digest.hexdigest().lower(), expected)


def check_for_updates(
    manifest_url: Optional[str] = None,
    current_version: Optional[str] = None,
    timeout_seconds: int = 8,
) -> Dict[str, Any]:
    """
    Query the configured update manifest JSON URL and compare versions.
    Expected manifest JSON keys: version, download_url, sha256, release_notes (optional).
    """
    url = (manifest_url if manifest_url is not None else settings.update_manifest_url).strip()
    cur = current_version or settings.version

    if not url:
        return {
            "checked": False,
            "update_available": False,
            "current_version": cur,
            "latest_version": cur,
            "message": "No update manifest URL configured (NETSENTINEL_UPDATE_URL).",
        }

    if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return {
            "checked": False,
            "update_available": False,
            "current_version": cur,
            "error": "Update manifest URL must use HTTPS.",
        }

    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"NetSentinel/{cur}"})
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        latest = str(payload.get("version", cur)).strip()
        available = is_newer_version(latest, cur)

        # Select platform-specific artifact if `artifacts` map is present
        import platform as _plat
        import sys as _sys

        artifacts = payload.get("artifacts") or {}
        if _sys.platform == "win32":
            plat_key = "windows"
        elif _sys.platform == "darwin":
            plat_key = f"macos_{_plat.machine().lower()}"
        else:
            plat_key = "linux_deb"

        plat_info = artifacts.get(plat_key) or {}
        download_url = plat_info.get("download_url") or payload.get("download_url", "")
        sha256 = plat_info.get("sha256") or payload.get("sha256", "")

        return {
            "checked": True,
            "update_available": available,
            "current_version": cur,
            "latest_version": latest,
            "platform_key": plat_key,
            "download_url": download_url,
            "sha256": sha256,
            "release_notes": payload.get("release_notes", ""),
        }
    except Exception as exc:
        logger.warning("Update check failed: %s", exc)
        return {
            "checked": False,
            "update_available": False,
            "current_version": cur,
            "error": str(exc),
        }


def download_and_stage_update(
    download_url: str,
    expected_sha256: str,
    filename: Optional[str] = None,
    timeout_seconds: int = 60,
) -> Dict[str, Any]:
    """
    Download an update artifact into the updates directory and verify its SHA-256 hash.
    Removes the downloaded file if integrity verification fails.
    """
    if not download_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return {"success": False, "error": "Download URL must use HTTPS."}

    updates_dir = get_updates_dir()
    os.makedirs(updates_dir, exist_ok=True)
    target_name = os.path.basename(filename or download_url.split("?")[0]) or "NetSentinel-Setup-x64.exe"
    dest_path = os.path.join(updates_dir, target_name)
    tmp_path = f"{dest_path}.part"

    try:
        req = urllib.request.Request(download_url, headers={"User-Agent": f"NetSentinel/{settings.version}"})
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp, open(tmp_path, "wb") as out_fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out_fh.write(chunk)

        if not verify_file_sha256(tmp_path, expected_sha256):
            os.remove(tmp_path)
            return {
                "success": False,
                "error": "SHA-256 integrity verification failed. Staged file discarded.",
            }

        os.replace(tmp_path, dest_path)

        state_file = os.path.join(updates_dir, "update_state.json")
        with open(state_file, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "previous_version": settings.version,
                    "staged_file": dest_path,
                    "sha256": expected_sha256.lower(),
                },
                fh,
                indent=2,
            )

        return {
            "success": True,
            "staged_path": dest_path,
            "sha256_verified": True,
        }
    except Exception as exc:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return {"success": False, "error": str(exc)}


def launch_staged_installer(staged_path: str, silent: bool = False) -> Dict[str, Any]:
    """Launch a verified staged Windows installer while preserving user data."""
    if not is_windows():
        return {"success": False, "error": "Installer execution is only supported on Windows."}
    if not os.path.exists(staged_path):
        return {"success": False, "error": f"Staged installer not found: {staged_path}"}

    args = [staged_path]
    if silent:
        args.append("/S")
    subprocess.Popen(args, close_fds=True)
    return {"success": True, "launched": staged_path}
