"""
NetSentinel - Windows Desktop Application Launcher
Starts the FastAPI/Uvicorn backend on a conflict-free localhost port,
enforces single-instance execution, provides file logging, system tray,
and hosts the Security Console in a native Windows desktop window.
"""

import argparse
import ctypes
from ctypes import wintypes
import logging
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from logging.handlers import RotatingFileHandler
from typing import Optional

from netsentinel.config.app_paths import (
    ensure_runtime_dirs,
    get_app_data_dir,
    get_logs_dir,
    get_resource_path,
    is_windows,
)
from netsentinel.config.config import settings
from netsentinel.config.user_config import validate_startup_config


def configure_desktop_logging() -> logging.Logger:
    """Configure rotating file logging (and console logging when attached)."""
    ensure_runtime_dirs()
    log_path = os.path.join(get_logs_dir(), "netsentinel_desktop.log")
    # In PyInstaller console=False (Windows GUI) builds, sys.stdout/sys.stderr are None.
    # Redirecting them to devnull prevents uvicorn/click/print from crashing on .isatty()/.write().
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    if not any(isinstance(h, RotatingFileHandler) for h in root_logger.handlers):
        file_handler = RotatingFileHandler(
            log_path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

    return logging.getLogger("netsentinel.desktop")


def detect_lan_ip() -> Optional[str]:
    """Detect the primary active LAN IPv4 address for the current network."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                ip = getattr(addr, "address", "")
                if "." in ip and not ip.startswith(("127.", "169.254.")):
                    return ip
    except Exception:
        pass
    return None


def find_available_port(preferred_port: int = 8000, host: str = "0.0.0.0") -> int:
    """Return `preferred_port` if free, else scan nearby ports or pick an OS-assigned port."""
    candidates = [preferred_port] + list(range(preferred_port + 1, preferred_port + 21)) + [0]
    for port in candidates:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                return sock.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("Unable to bind any local TCP port for NetSentinel backend.")


class SingleInstanceGuard:
    """Prevents multiple simultaneous desktop instances via Windows Mutex or lockfile."""

    def __init__(self, name: str = "Local\\NetSentinelDesktopMutex"):
        self.name = name
        self._mutex_handle = None
        self._lock_path = os.path.join(get_logs_dir(), "netsentinel.lock")
        self._lock_fh = None

    def acquire(self) -> bool:
        if is_windows():
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
                kernel32.CreateMutexW.restype = wintypes.HANDLE
                kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel32.CloseHandle.restype = wintypes.BOOL
                ctypes.set_last_error(0)
                handle = kernel32.CreateMutexW(None, False, self.name)
                last_err = ctypes.get_last_error()
                if not handle:
                    return False
                if last_err == 183:  # ERROR_ALREADY_EXISTS
                    kernel32.CloseHandle(handle)
                    return False
                self._mutex_handle = handle
                return True
            except Exception:
                pass

        try:
            ensure_runtime_dirs()
            if os.path.exists(self._lock_path):
                try:
                    with open(self._lock_path, "r", encoding="utf-8") as fh:
                        pid = int(fh.read().strip() or "0")
                    if pid > 0 and _is_pid_running(pid):
                        return False
                except Exception:
                    pass
            with open(self._lock_path, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
            return True
        except Exception:
            return True

    def release(self) -> None:
        if is_windows() and self._mutex_handle:
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
                kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel32.CloseHandle.restype = wintypes.BOOL
                kernel32.CloseHandle(self._mutex_handle)
            except Exception:
                pass
            self._mutex_handle = None
        if os.path.exists(self._lock_path):
            try:
                os.remove(self._lock_path)
            except OSError:
                pass


def _is_pid_running(pid: int) -> bool:
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


class BackendServerManager:
    """Runs the FastAPI/Uvicorn backend in a managed background thread."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8000):
        self.host = host
        self.port = port
        self._server = None
        self._thread: Optional[threading.Thread] = None
        self._started_event = threading.Event()
        self._error: Optional[BaseException] = None

    @property
    def base_url(self) -> str:
        if self.host in ("0.0.0.0", "::"):
            return f"http://127.0.0.1:{self.port}"
        return f"http://{self.host}:{self.port}"

    def start(self, timeout_seconds: float = 20.0) -> bool:
        """Start Uvicorn and block until `/metrics` responds or timeout expires."""
        import uvicorn
        from netsentinel.main import app

        config = uvicorn.Config(
            app=app,
            host=self.host,
            port=self.port,
            log_level="info",
            access_log=False,
            log_config=None if getattr(sys, "frozen", False) else uvicorn.config.LOGGING_CONFIG,
        )
        self._server = uvicorn.Server(config)
        # Prevent uvicorn from installing signal handlers in non-main thread
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

        def _run() -> None:
            try:
                self._started_event.set()
                self._server.run()
            except BaseException as exc:
                self._error = exc
                logging.getLogger("netsentinel.desktop").error(
                    "Backend server thread crashed: %s", exc, exc_info=True
                )

        self._thread = threading.Thread(target=_run, name="NetSentinelBackend", daemon=True)
        self._thread.start()
        self._started_event.wait(timeout=2.0)

        deadline = time.time() + timeout_seconds
        probe_url = f"{self.base_url}/metrics"
        while time.time() < deadline:
            if self._error is not None:
                return False
            try:
                with urllib.request.urlopen(probe_url, timeout=1.0) as resp:
                    if resp.status == 200:
                        return True
            except Exception:
                time.sleep(0.2)
        return False

    def stop(self, timeout_seconds: float = 5.0) -> None:
        """Signal Uvicorn to shut down gracefully and wait for thread exit."""
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout_seconds)


def _find_chromium_app_browser() -> Optional[str]:
    """Locate a Chromium-based browser on Windows, Linux, or macOS for app-mode window."""
    if is_windows():
        candidates = [
            os.path.join(os.getenv("PROGRAMFILES(X86)", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(os.getenv("PROGRAMFILES", ""), "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(os.getenv("PROGRAMFILES", ""), "Google", "Chrome", "Application", "chrome.exe"),
            shutil.which("msedge") or "",
            shutil.which("chrome") or "",
        ]
    else:
        candidates = [
            shutil.which("google-chrome") or "",
            shutil.which("chromium") or "",
            shutil.which("chromium-browser") or "",
            shutil.which("brave-browser") or "",
            shutil.which("microsoft-edge") or "",
        ]
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return None


def _launch_desktop_window(url: str, logger: logging.Logger) -> None:
    """Open NetSentinel UI in a native desktop window (WebView2 -> Edge App -> Browser)."""
    title = f"{settings.app_name} — Security Console v{settings.version}"

    # 1. Primary: pywebview (Edge WebView2 on Windows 10/11)
    try:
        import webview  # type: ignore
        window = webview.create_window(
            title=title,
            url=url,
            width=1366,
            height=860,
            min_size=(1024, 680),
            resizable=True,
        )
        icon_path = get_resource_path("platforms", "windows", "packaging", "assets", "netsentinel.ico")
        if not os.path.exists(icon_path):
            icon_path = get_resource_path("windows", "assets", "netsentinel.ico")
        if os.path.exists(icon_path):
            try:
                webview.start(icon=icon_path)
                return
            except TypeError:
                pass
        webview.start()
        return
    except ImportError:
        logger.info("pywebview not installed; using native Edge app-window fallback.")
    except Exception as exc:
        logger.warning("pywebview launch failed (%s); falling back to Edge app-window.", exc)

    # 2. Fallback: Edge / Chrome native app-mode window (no browser chrome/tabs)
    browser_exe = _find_chromium_app_browser()
    if browser_exe:
        try:
            profile_dir = os.path.join(get_app_data_dir(), "ui-profile")
            os.makedirs(profile_dir, exist_ok=True)
            t0 = time.time()
            proc = subprocess.Popen([
                browser_exe,
                f"--app={url}",
                f"--user-data-dir={profile_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--window-size=1366,860",
                "--new-window",
            ])
            proc.wait()
            if proc.returncode == 0 and (time.time() - t0) >= 5.0:
                return
            logger.info("Browser delegated to existing session or exited early; keeping backend alive until interrupted.")
        except Exception as exc:
            logger.warning("Edge/Chrome app-mode launch failed: %s", exc)

    # 3. Final fallback: Keep backend alive until Ctrl+C
    if not browser_exe:
        webbrowser.open(url)
    print(f"NetSentinel UI running at {url} (press Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass


def _start_detached_backend(host: str, port: int, logger: logging.Logger) -> bool:
    """Spawn NetSentinel engine as a detached background process so it survives UI close."""
    ensure_runtime_dirs()
    log_path = os.path.join(get_logs_dir(), "netsentinel_background.log")
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "serve", "--host", host, "--port", str(port)]
    else:
        cmd = [sys.executable, "-m", "netsentinel.cli.main", "serve", "--host", host, "--port", str(port)]

    log_fh = open(log_path, "a", encoding="utf-8")
    popen_kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh,
        "stderr": subprocess.STDOUT,
    }
    if is_windows():
        creationflags = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        popen_kwargs["creationflags"] = creationflags
    else:
        popen_kwargs["start_new_session"] = True

    try:
        subprocess.Popen(cmd, **popen_kwargs)
    except Exception as exc:
        logger.error("Failed to spawn detached background engine: %s", exc)
        return False
    finally:
        log_fh.close()

    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    probe_url = f"http://{probe_host}:{port}/metrics"
    deadline = time.time() + 20.0
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(probe_url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Support optional leading subcommands when invoked as a frozen desktop binary
    # (e.g. `NetSentinel.exe serve --host ... --port ...` or `NetSentinel.exe ui`).
    if raw_argv and raw_argv[0] == "serve":
        raw_argv = ["--headless"] + raw_argv[1:]
    elif raw_argv and raw_argv[0] == "ui":
        raw_argv = raw_argv[1:]

    parser = argparse.ArgumentParser(description="NetSentinel Desktop Application")
    parser.add_argument("--host", default=os.getenv("NETSENTINEL_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("NETSENTINEL_PORT", "8000")))
    parser.add_argument("--portable", action="store_true", help="Store data beside executable")
    parser.add_argument("--headless", action="store_true", help="Run backend only without GUI window")
    parser.add_argument("--connect-only", action="store_true", help="Connect to an already running engine only")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    args = parser.parse_args(raw_argv)

    if args.version:
        print(f"{settings.app_name} {settings.version}")
        return 0

    if args.portable:
        os.environ["NETSENTINEL_PORTABLE"] = "1"

    logger = configure_desktop_logging()
    cfg_check = validate_startup_config(settings)
    for warn in cfg_check["warnings"]:
        logger.warning("[CONFIG] %s", warn)

    from netsentinel.service.manager import get_startup_preferences, is_local_engine_reachable

    prefs = get_startup_preferences()

    # 1. Connect to an already-running background engine without spawning duplicates
    if is_local_engine_reachable(host=args.host, port=args.port):
        connect_url = f"http://127.0.0.1:{args.port}"
        logger.info("Connected to existing NetSentinel background engine at %s", connect_url)
        if not args.headless:
            _launch_desktop_window(connect_url, logger)
        return 0

    if args.connect_only or (not prefs.start_on_app_launch and not args.headless):
        logger.info("Start on Application Launch is disabled and no background engine is running.")
        print("NetSentinel engine is not running and 'Start on Application Launch' is disabled. Start it via 'netsentinel service start' or 'netsentinel serve'.")
        return 0

    guard = SingleInstanceGuard()
    if not guard.acquire():
        logger.info("NetSentinel is already running. Opening existing instance.")
        webbrowser.open(f"http://127.0.0.1:{args.port}")
        return 0

    port = find_available_port(preferred_port=args.port, host=args.host)

    # 2. If Run in Background is enabled, spawn detached engine so it keeps running after UI closes
    if prefs.run_in_background and not args.headless:
        try:
            logger.info("Starting detached NetSentinel background engine on %s:%s...", args.host, port)
            if not _start_detached_backend(args.host, port, logger):
                logger.error("Detached background engine failed to start within timeout.")
                return 1
            connect_url = f"http://127.0.0.1:{port}"
            logger.info("Detached background engine ready at %s (will remain active after UI closes).", connect_url)
            _launch_desktop_window(connect_url, logger)
            return 0
        finally:
            guard.release()

    backend = BackendServerManager(host=args.host, port=port)

    try:
        logger.info("Starting NetSentinel backend on %s:%s...", args.host, port)
        if not backend.start(timeout_seconds=20.0):
            logger.error("NetSentinel backend failed to start within timeout.")
            return 1

        lan_ip = detect_lan_ip()
        logger.info("NetSentinel backend ready at %s", backend.base_url)
        if args.host in ("0.0.0.0", "::") and lan_ip:
            lan_url = f"http://{lan_ip}:{port}"
            logger.info("NetSentinel LAN URL: %s", lan_url)
            print(f"NetSentinel LAN URL: {lan_url}")
        if args.headless:
            try:
                while True:
                    time.sleep(1.0)
            except KeyboardInterrupt:
                pass
        else:
            _launch_desktop_window(backend.base_url, logger)
        return 0
    finally:
        logger.info("Shutting down NetSentinel desktop application...")
        backend.stop(timeout_seconds=5.0)
        guard.release()


if __name__ == "__main__":
    sys.exit(main())
