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


def is_linux() -> bool:
    """Return True when running on Linux."""
    return sys.platform.startswith("linux")


def is_macos() -> bool:
    """Return True when running on macOS (Darwin)."""
    return sys.platform == "darwin"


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
    env_bundle = os.getenv("NETSENTINEL_BUNDLE_DIR")
    if env_bundle and os.path.isdir(env_bundle):
        return os.path.abspath(env_bundle)
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if os.path.isdir(os.path.join(repo_root, "web")):
        return repo_root
    if os.path.isdir("/opt/netsentinel/web"):
        return "/opt/netsentinel"
    return repo_root


def get_resource_path(*parts: str) -> str:
    """Resolve a read-only resource path inside the repo or PyInstaller _MEIPASS."""
    return os.path.join(get_bundle_dir(), *parts)


def _use_windows_appdata() -> bool:
    """Return True when user-writable data should live in Windows AppData."""
    if os.getenv("NETSENTINEL_USE_APPDATA", "").lower() in ("1", "true", "yes"):
        return True
    return is_windows() and is_frozen()


def _use_linux_system_dirs() -> bool:
    """
    Return True when running under a system-wide Linux (.deb/systemd) installation
    with write access to system directories (root or `netsentinel` service user).
    Unprivileged CLI users fall back to XDG user directories.
    """
    if not is_linux():
        return False
    if os.getenv("NETSENTINEL_SYSTEM_INSTALL", "").lower() not in ("1", "true", "yes"):
        return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        return True
    return os.path.isdir("/var/lib/netsentinel") and os.access("/var/lib/netsentinel", os.W_OK)


def _use_xdg_dirs() -> bool:
    """Return True when user-writable data should live in Linux XDG directories."""
    if os.getenv("NETSENTINEL_USE_XDG", "").lower() in ("1", "true", "yes"):
        return True
    if is_linux() and os.getenv("NETSENTINEL_SYSTEM_INSTALL", "").lower() in ("1", "true", "yes"):
        return not _use_linux_system_dirs()
    return is_linux() and is_frozen()


def _use_macos_dirs() -> bool:
    """Return True when user-writable data should live in macOS Library directories."""
    if os.getenv("NETSENTINEL_USE_MACOS_DIRS", "").lower() in ("1", "true", "yes"):
        return True
    return is_macos() and is_frozen()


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
    if _use_macos_dirs():
        return os.path.join(os.path.expanduser("~"), "Library", "Application Support", "NetSentinel", "config")
    if _use_linux_system_dirs():
        return "/etc/netsentinel"
    if _use_xdg_dirs():
        xdg_cfg = os.getenv("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
        return os.path.join(xdg_cfg, "netsentinel")
    return os.path.join(get_bundle_dir(), "netsentinel", "config")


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
    if _use_macos_dirs():
        return os.path.join(os.path.expanduser("~"), "Library", "Application Support", "NetSentinel", "data")
    if _use_linux_system_dirs():
        return "/var/lib/netsentinel"
    if _use_xdg_dirs():
        xdg_data = os.getenv("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
        return os.path.join(xdg_data, "netsentinel")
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
    if _use_macos_dirs():
        return os.path.join(os.path.expanduser("~"), "Library", "Application Support", "NetSentinel", "evidence")
    if _use_linux_system_dirs():
        return "/var/lib/netsentinel/evidence"
    if _use_xdg_dirs():
        xdg_data = os.getenv("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
        return os.path.join(xdg_data, "netsentinel", "evidence")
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
    if _use_macos_dirs():
        return os.path.join(os.path.expanduser("~"), "Library", "Logs", "NetSentinel")
    if _use_linux_system_dirs():
        return "/var/log/netsentinel"
    if _use_xdg_dirs():
        xdg_state = os.getenv("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
        return os.path.join(xdg_state, "netsentinel", "logs")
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
    if _use_macos_dirs():
        return os.path.join(os.path.expanduser("~"), "Library", "Caches", "NetSentinel", "updates")
    if _use_linux_system_dirs():
        return "/var/lib/netsentinel/updates"
    if _use_xdg_dirs():
        xdg_cache = os.getenv("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        return os.path.join(xdg_cache, "netsentinel", "updates")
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
