"""
NetSentinel - Cross-Platform Application & Resource Path Resolution
Handles development checkouts, PyInstaller frozen executables, portable mode,
and standard Windows %APPDATA% / %LOCALAPPDATA% directories.
"""

import os
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def is_windows() -> bool:
    """Return True when running on Windows."""
    return sys.platform == "win32" or os.name == "nt"


def is_portable() -> bool:
    """Return True when running in portable mode (data stored beside executable)."""
    if os.getenv("NETSENTINEL_PORTABLE", "").lower() in ("1", "true", "yes"):
        return True
    if is_frozen():
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        if os.path.exists(os.path.join(exe_dir, "portable.flag")):
            return True
        if "portable" in os.path.basename(sys.executable).lower():
            return True
    return False


def get_bundle_dir() -> str:
    """Return the root directory containing bundled read-only application assets."""
    if is_frozen():
        return os.path.abspath(getattr(sys, "_MEIPASS"))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_resource_path(*parts: str) -> str:
    """Resolve a read-only resource path inside the repo or PyInstaller _MEIPASS."""
    return os.path.join(get_bundle_dir(), *parts)


def _use_windows_appdata() -> bool:
    """Return True when user-writable data should live in Windows AppData."""
    if os.getenv("NETSENTINEL_USE_APPDATA", "").lower() in ("1", "true", "yes"):
        return True
    return is_windows() and is_frozen()


def get_app_config_dir() -> str:
    """Return the writable directory for persistent user configuration."""
    override = os.getenv("NETSENTINEL_CONFIG_DIR")
    if override:
        return os.path.abspath(override)
    if is_portable():
        base = os.path.dirname(os.path.abspath(sys.executable)) if is_frozen() else get_bundle_dir()
        return os.path.join(base, "data", "config")
    if _use_windows_appdata():
        appdata = os.getenv("APPDATA") or os.path.expanduser("~")
        return os.path.join(appdata, "NetSentinel")
    return os.path.join(get_bundle_dir(), "config")


def get_app_data_dir() -> str:
    """Return the writable directory for SQLite DB, ML models, and ARP snapshots."""
    override = os.getenv("NETSENTINEL_DATA_DIR")
    if override:
        return os.path.abspath(override)
    if is_portable():
        base = os.path.dirname(os.path.abspath(sys.executable)) if is_frozen() else get_bundle_dir()
        return os.path.join(base, "data")
    if _use_windows_appdata():
        local_appdata = os.getenv("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(local_appdata, "NetSentinel", "data")
    return os.path.join(get_bundle_dir(), "database")


def get_evidence_dir() -> str:
    """Return the writable directory for PCAP and JSON threat evidence."""
    override = os.getenv("NETSENTINEL_EVIDENCE_DIR")
    if override:
        return os.path.abspath(override)
    if is_portable():
        base = os.path.dirname(os.path.abspath(sys.executable)) if is_frozen() else get_bundle_dir()
        return os.path.join(base, "data", "evidence")
    if _use_windows_appdata():
        local_appdata = os.getenv("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(local_appdata, "NetSentinel", "evidence")
    return os.path.join(get_bundle_dir(), "evidence")


def get_logs_dir() -> str:
    """Return the writable directory for application log files."""
    override = os.getenv("NETSENTINEL_LOGS_DIR")
    if override:
        return os.path.abspath(override)
    if is_portable():
        base = os.path.dirname(os.path.abspath(sys.executable)) if is_frozen() else get_bundle_dir()
        return os.path.join(base, "data", "logs")
    if _use_windows_appdata():
        local_appdata = os.getenv("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(local_appdata, "NetSentinel", "logs")
    return os.path.join(get_bundle_dir(), "logs")


def get_updates_dir() -> str:
    """Return the writable directory for staged application updates."""
    override = os.getenv("NETSENTINEL_UPDATES_DIR")
    if override:
        return os.path.abspath(override)
    if is_portable():
        base = os.path.dirname(os.path.abspath(sys.executable)) if is_frozen() else get_bundle_dir()
        return os.path.join(base, "data", "updates")
    if _use_windows_appdata():
        local_appdata = os.getenv("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(local_appdata, "NetSentinel", "updates")
    return os.path.join(get_bundle_dir(), "updates")


def sqlite_url_from_path(db_path: str) -> str:
    """Convert a filesystem path (Windows or POSIX) into a valid SQLAlchemy SQLite URL."""
    posix_path = Path(os.path.abspath(db_path)).as_posix()
    return f"sqlite:///{posix_path}"


def ensure_runtime_dirs() -> None:
    """Create all required writable runtime directories if they do not exist."""
    for directory in (
        get_app_config_dir(),
        get_app_data_dir(),
        get_evidence_dir(),
        get_logs_dir(),
        get_updates_dir(),
    ):
        os.makedirs(directory, exist_ok=True)
