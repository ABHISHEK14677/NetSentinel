"""
NetSentinel - LAN Dashboard Access & Dynamic QR Code Generator
Detects usable LAN IPv4 interfaces, validates dashboard URLs, generates QR codes
without embedding secrets, and provides firewall/network isolation diagnostics.
"""

import base64
import io
import ipaddress
import logging
import os
import socket
from typing import Any, Dict, List, Optional

from netsentinel.config.app_paths import is_linux, is_macos, is_windows
from netsentinel.config.config import settings
from netsentinel.config.user_config import load_user_config, save_user_config
from netsentinel.response.audit_logger import audit_logger

logger = logging.getLogger("netsentinel.lan_access")

LAN_CONFIG_KEY = "lan_access"

# Virtual/container interface prefixes that should not be used as primary LAN URLs
_EXCLUDED_IFACE_PREFIXES = (
    "lo",
    "docker",
    "veth",
    "br-",
    "virbr",
    "tun",
    "tap",
    "utun",
    "wg",
    "vmnet",
    "vboxnet",
    "podman",
    "cni",
    "flannel",
    "kube",
)


def _is_excluded_interface(name: str) -> bool:
    low = (name or "").strip().lower()
    if "loopback" in low:
        return True
    return any(low.startswith(prefix) for prefix in _EXCLUDED_IFACE_PREFIXES)


def _is_usable_lan_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    # Exclude Docker default 172.17.0.0/16 if not explicitly selected, keep standard private/LAN
    return True


def _detect_default_route_ip() -> Optional[str]:
    """Detect the outbound/default-route local IPv4 address without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if _is_usable_lan_ipv4(ip):
                return ip
    except OSError:
        pass
    return None


def list_lan_interfaces() -> List[Dict[str, Any]]:
    """
    Enumerate active, non-loopback, non-container IPv4 LAN interfaces.
    Ranks the default-route interface and RFC 1918 private addresses first.
    """
    primary_ip = _detect_default_route_ip()
    interfaces: List[Dict[str, Any]] = []
    seen_ips = set()

    try:
        import psutil

        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for iface, addr_list in addrs.items():
            if _is_excluded_interface(iface):
                continue
            st = stats.get(iface)
            if st is not None and not st.isup:
                continue
            for addr in addr_list:
                if addr.family != socket.AF_INET:
                    continue
                ip = getattr(addr, "address", "")
                if not _is_usable_lan_ipv4(ip) or ip in seen_ips:
                    continue
                seen_ips.add(ip)
                ip_obj = ipaddress.IPv4Address(ip)
                interfaces.append({
                    "interface": iface,
                    "ip": ip,
                    "netmask": getattr(addr, "netmask", None) or "255.255.255.0",
                    "is_private": ip_obj.is_private,
                    "is_primary": ip == primary_ip,
                })
    except Exception as exc:
        logger.warning("Failed to enumerate interfaces via psutil: %s", exc)

    if not interfaces and primary_ip:
        interfaces.append({
            "interface": "default",
            "ip": primary_ip,
            "netmask": "255.255.255.0",
            "is_private": ipaddress.IPv4Address(primary_ip).is_private,
            "is_primary": True,
        })

    interfaces.sort(key=lambda item: (not item["is_primary"], not item["is_private"], item["interface"]))
    if interfaces and not any(i["is_primary"] for i in interfaces):
        interfaces[0]["is_primary"] = True
    return interfaces


def get_primary_lan_ip() -> Optional[str]:
    """Return the top-ranked usable LAN IPv4 address, or None if unavailable."""
    interfaces = list_lan_interfaces()
    return interfaces[0]["ip"] if interfaces else None


def resolve_server_config(
    cli_host: Optional[str] = None,
    cli_port: Optional[int] = None,
    default_host: str = "0.0.0.0",
    default_port: int = 8000,
) -> Dict[str, Any]:
    """
    Resolve server bind host and port with strict precedence:
      1. Explicit CLI argument
      2. Environment variable (HOST/PORT, then NETSENTINEL_HOST/NETSENTINEL_PORT)
      3. Default value (0.0.0.0:8000)

    Validates TCP port range (1-65535) and raises ValueError with actionable text.
    """
    if cli_host is not None and str(cli_host).strip() != "":
        host = str(cli_host).strip()
        host_source = "cli"
    elif os.getenv("HOST", "").strip():
        host = os.getenv("HOST", "").strip()
        host_source = "HOST"
    elif os.getenv("NETSENTINEL_HOST", "").strip():
        host = os.getenv("NETSENTINEL_HOST", "").strip()
        host_source = "NETSENTINEL_HOST"
    else:
        host = default_host
        host_source = "default"

    raw_port: Any
    if cli_port is not None:
        raw_port = cli_port
        port_source = "cli"
    elif os.getenv("PORT", "").strip():
        raw_port = os.getenv("PORT", "").strip()
        port_source = "PORT"
    elif os.getenv("NETSENTINEL_PORT", "").strip():
        raw_port = os.getenv("NETSENTINEL_PORT", "").strip()
        port_source = "NETSENTINEL_PORT"
    else:
        raw_port = default_port
        port_source = "default"

    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Invalid port '{raw_port}' from {port_source}. Port must be an integer between 1 and 65535."
        ) from exc

    if not (1 <= port <= 65535):
        raise ValueError(
            f"Invalid port '{port}' from {port_source}. Port must be between 1 and 65535."
        )

    return {
        "host": host,
        "port": port,
        "host_source": host_source,
        "port_source": port_source,
    }


def check_port_available(host: str, port: int) -> None:
    """
    Verify that `(host, port)` can be bound for TCP listening.
    Raises RuntimeError with an actionable message if the port is already in use
    or cannot be bound. Never silently picks a different port.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            raise RuntimeError(
                f"Cannot bind to {host}:{port} ({exc.strerror or exc}). "
                f"The port may already be in use or require elevated privileges. "
                f"Stop the conflicting process or choose another port with --port <PORT> or PORT=<PORT>."
            ) from exc


def format_startup_banner(
    host: str,
    port: int,
    scheme: str = "http",
    lan_ip: Optional[str] = None,
) -> str:
    """Format the human-readable NetSentinel Server startup banner."""
    if lan_ip is None and host in ("0.0.0.0", "::", ""):
        lan_ip = get_primary_lan_ip()

    lines = [
        "NetSentinel Server",
        "Status: Starting...",
        f"Listening host: {host}",
        f"Listening port: {port}",
        "",
        f"Local URL:   {scheme}://127.0.0.1:{port}",
    ]

    if host in ("0.0.0.0", "::", ""):
        if lan_ip:
            lines.append(f"Network URL: {scheme}://{lan_ip}:{port}")
        else:
            lines.append(
                "Warning:     No usable non-loopback LAN IPv4 interface detected. "
                "Local access remains available at the Local URL above."
            )
    else:
        lines.append(f"Bound URL:   {scheme}://{host}:{port}")

    lines.append("")
    lines.append("Press Ctrl+C to stop the server.")
    return "\n".join(lines)


def get_lan_access_config(config_dir: Optional[str] = None) -> Dict[str, Any]:
    """Return persisted LAN access enabled flag and optional preferred interface IP."""
    env_flag = os.getenv("NETSENTINEL_LAN_ACCESS_ENABLED")
    cfg = load_user_config(config_dir=config_dir)
    raw = cfg.get(LAN_CONFIG_KEY) if isinstance(cfg.get(LAN_CONFIG_KEY), dict) else {}

    if env_flag is not None:
        enabled = env_flag.strip().lower() in ("1", "true", "yes", "on")
    else:
        enabled = bool(raw.get("enabled", True))

    selected_ip = raw.get("selected_ip")
    return {
        "enabled": enabled,
        "selected_ip": str(selected_ip) if selected_ip else None,
    }


def is_lan_access_enabled(config_dir: Optional[str] = None) -> bool:
    """Return True when LAN access is enabled by configuration."""
    return bool(get_lan_access_config(config_dir=config_dir)["enabled"])


def update_lan_access_config(
    enabled: Optional[bool] = None,
    selected_ip: Optional[str] = None,
    operator: str = "OPERATOR",
    config_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Persist LAN access toggle and/or selected interface IP (validated against
    detected LAN interfaces) and record an HMAC-SHA256 audit entry.
    """
    current = get_lan_access_config(config_dir=config_dir)
    new_enabled = current["enabled"] if enabled is None else bool(enabled)
    new_ip = current["selected_ip"]

    if selected_ip is not None:
        if selected_ip == "":
            new_ip = None
        else:
            valid_ips = {item["ip"] for item in list_lan_interfaces()}
            if selected_ip not in valid_ips:
                raise ValueError(f"Selected IP '{selected_ip}' is not an active local LAN interface.")
            new_ip = selected_ip

    payload = {"enabled": new_enabled, "selected_ip": new_ip}
    save_user_config({LAN_CONFIG_KEY: payload}, config_dir=config_dir)

    audit_logger.log_event(
        event_type="LAN_ACCESS_CONFIG_UPDATED",
        operator=operator,
        target="lan_access",
        result="SUCCESS",
        details=f"LAN access enabled={new_enabled}, selected_ip={new_ip or 'auto'}",
    )
    return payload


def generate_qr_png_data_uri(url: str) -> str:
    """
    Generate a high-contrast QR code data URI (PNG when Pillow/PyPNG is available,
    falling back to zero-dependency SVG) for a validated NetSentinel URL.
    """
    import qrcode

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(url)
    qr.make(fit=True)
    buf = io.BytesIO()
    try:
        img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
        img.save(buf, format="PNG")
        encoded = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/png;base64,{encoded}"
    except Exception:
        from qrcode.image.svg import SvgPathImage

        svg_img = qr.make_image(image_factory=SvgPathImage)
        svg_img.save(buf)
        encoded = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/svg+xml;base64,{encoded}"


def get_lan_firewall_diagnostics(port: int) -> Dict[str, Any]:
    """Return platform-specific firewall port and network isolation guidance."""
    if is_windows():
        rule_hint = f'New-NetFirewallRule -DisplayName "NetSentinel Dashboard" -Direction Inbound -Protocol TCP -LocalPort {port} -Action Allow'
        os_name = "Windows"
    elif is_macos():
        rule_hint = f"System Settings -> Network -> Firewall -> Options (allow Python/NetSentinel on TCP {port})"
        os_name = "macOS"
    else:
        rule_hint = f"sudo ufw allow {port}/tcp  # or allow tcp dport {port} in nftables"
        os_name = "Linux"

    return {
        "os": os_name,
        "port": port,
        "firewall_rule_hint": rule_hint,
        "isolation_notes": [
            "Both devices must be on the same reachable local network (Wi-Fi / Ethernet).",
            "Guest Wi-Fi client isolation, VLAN separation, or active VPN tunnels can block LAN access.",
            "Ensure the host firewall allows inbound TCP traffic on the configured port.",
        ],
    }


def build_lan_access_payload(
    port: int = 8000,
    scheme: str = "http",
    requested_ip: Optional[str] = None,
    config_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build the complete LAN access state and QR code payload.
    Only validated local LAN IPv4 addresses are accepted; no secrets are embedded.
    """
    cfg = get_lan_access_config(config_dir=config_dir)
    interfaces = list_lan_interfaces()
    valid_ips = {item["ip"] for item in interfaces}

    selected_ip: Optional[str] = None
    warnings: List[str] = []

    if requested_ip:
        if requested_ip in valid_ips:
            selected_ip = requested_ip
        else:
            warnings.append(f"Requested interface IP '{requested_ip}' is not currently available; falling back to primary LAN IP.")

    if selected_ip is None and cfg["selected_ip"] in valid_ips:
        selected_ip = cfg["selected_ip"]

    if selected_ip is None and interfaces:
        selected_ip = interfaces[0]["ip"]

    lan_enabled = cfg["enabled"]
    available = bool(lan_enabled and selected_ip)
    normalized_scheme = "https" if (scheme == "https" or (settings.ssl_certfile and settings.ssl_keyfile)) else "http"

    dashboard_url: Optional[str] = None
    qr_data_uri: Optional[str] = None
    if available and selected_ip:
        dashboard_url = f"{normalized_scheme}://{selected_ip}:{port}/"
        qr_data_uri = generate_qr_png_data_uri(dashboard_url)
    elif not lan_enabled:
        warnings.append("LAN access is disabled. Localhost (127.0.0.1) access remains active.")
    else:
        warnings.append("No usable non-loopback LAN IPv4 interface was detected.")

    if normalized_scheme == "http" and lan_enabled:
        warnings.append("Plain HTTP is active on the local network. Use TLS/HTTPS on untrusted networks.")

    return {
        "lan_access_enabled": lan_enabled,
        "available": available,
        "selected_ip": selected_ip,
        "port": port,
        "scheme": normalized_scheme,
        "dashboard_url": dashboard_url,
        "qr_data_uri": qr_data_uri,
        "interfaces": interfaces,
        "auth_required": True,
        "strict_auth": bool(settings.strict_auth),
        "plain_http_warning": normalized_scheme == "http",
        "diagnostics": get_lan_firewall_diagnostics(port),
        "warnings": warnings,
    }
