"""
NetSentinel - Secure Persistent User Configuration Manager
Stores per-installation secrets and user preferences in the OS app-config directory
(e.g. %APPDATA%\\NetSentinel\\settings.json on Windows) without overwriting existing data.
"""

import json
import logging
import os
import secrets
from typing import Any, Dict, Optional

from netsentinel.config.app_paths import get_app_config_dir

logger = logging.getLogger("netsentinel.user_config")

CONFIG_FILENAME = "settings.json"
SENSITIVE_KEYS = frozenset({
    "jwt_secret",
    "audit_secret_key",
    "esp32_api_key",
    "smtp_password",
    "dashboard_password",
    "dashboard_password_hash",
})


def mask_secret(value: Optional[str]) -> str:
    """Mask a secret string for safe diagnostic logging."""
    if not value:
        return "<unset>"
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}***{value[-2:]}"


def get_user_config_path(config_dir: Optional[str] = None) -> str:
    """Return the full path to the persistent user configuration JSON file."""
    base = config_dir or get_app_config_dir()
    return os.path.join(base, CONFIG_FILENAME)


def load_user_config(config_dir: Optional[str] = None) -> Dict[str, Any]:
    """
    Load persistent user configuration from disk.
    Returns an empty dict if no file exists or if the file is unreadable/corrupt.
    """
    path = get_user_config_path(config_dir)
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
        logger.warning("Ignoring non-object user config at %s", path)
        return {}
    except Exception as exc:
        logger.warning("Failed to read user config at %s: %s", path, exc)
        return {}


def save_user_config(updates: Dict[str, Any], config_dir: Optional[str] = None) -> Dict[str, Any]:
    """
    Merge updates into existing user configuration and write atomically.
    Never overwrites existing keys with empty/None defaults unless explicitly provided.
    """
    path = get_user_config_path(config_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)

    existing = load_user_config(config_dir)
    merged = dict(existing)
    for key, val in updates.items():
        if val is None and key in merged:
            continue
        merged[key] = val

    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(merged, fh, indent=2, sort_keys=True)
    os.replace(tmp_path, path)

    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    return merged


def ensure_instance_secrets(config_dir: Optional[str] = None) -> Dict[str, str]:
    """
    Ensure per-installation cryptographic secrets exist in user config when
    running in packaged/desktop mode without hardcoded production secrets.
    Preserves any existing secrets across upgrades.
    """
    existing = load_user_config(config_dir)
    to_persist: Dict[str, Any] = {}

    if not existing.get("jwt_secret"):
        to_persist["jwt_secret"] = secrets.token_hex(32)
    if not existing.get("audit_secret_key"):
        to_persist["audit_secret_key"] = secrets.token_hex(32)

    if to_persist:
        existing = save_user_config(to_persist, config_dir=config_dir)

    return {
        "jwt_secret": str(existing["jwt_secret"]),
        "audit_secret_key": str(existing["audit_secret_key"]),
    }


def validate_startup_config(settings_obj: Any) -> Dict[str, Any]:
    """
    Validate required configuration parameters on startup.
    Returns a summary dict with `valid` (bool) and `warnings` (list[str]).
    """
    warnings = []
    if not getattr(settings_obj, "db_path", None) and not getattr(settings_obj, "database_url", None):
        warnings.append("No database path or URL configured.")
    if not getattr(settings_obj, "jwt_secret", None) or len(settings_obj.jwt_secret) < 16:
        warnings.append("JWT secret is missing or shorter than 16 characters.")
    if not getattr(settings_obj, "audit_secret_key", None) or len(settings_obj.audit_secret_key) < 16:
        warnings.append("Audit HMAC secret key is missing or shorter than 16 characters.")
    return {
        "valid": len(warnings) == 0,
        "warnings": warnings,
    }
