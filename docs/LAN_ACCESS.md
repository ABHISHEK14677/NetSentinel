# NetSentinel — Linked Devices & LAN Access QR Code Guide

NetSentinel includes a **Linked Devices** view (and an Overview **Connect Device** card) that dynamically detects the host's LAN IPv4 address and generates a scannable QR code so authorized operators can open the dashboard from a phone, tablet, or second computer on the same local network.

---

## 1. How URL & QR Generation Works

1. `netsentinel/service/lan_access.py` enumerates active network interfaces via `psutil`, filtering out loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), and container/virtual interfaces (`docker0`, `veth*`, `br-*`, `virbr*`, `tun*`, `vmnet*`).
2. The primary LAN IPv4 address (or an operator-selected active LAN interface) is combined with the active server scheme (`http` or `https`) and port (default `8000`) to form a validated URL such as `http://192.168.1.25:8000/`.
3. The QR code is generated dynamically using `qrcode` + `Pillow` as a PNG data URI (`GET /api/system/lan-access`). Arbitrary external URLs are never accepted.

---

## 2. Security Guarantees

- **No embedded secrets:** Passwords, API keys, JWTs, and session tokens are never included in the QR code.
- **Authentication enforced:** Scanning the QR code opens `/`, which redirects to `/login` until the operator authenticates.
- **LAN access toggle:** Operators can disable LAN access from **Linked Devices** (or `NETSENTINEL_LAN_ACCESS_ENABLED=false`). Non-loopback clients receive `403 Forbidden`, while `127.0.0.1` localhost access remains operational.
- **Plain HTTP warning:** When TLS is not configured (`NETSENTINEL_SSL_CERT` / `NETSENTINEL_SSL_KEY`), the UI displays a clear warning about plain HTTP on the local network.

---

## 3. Firewall & Network Isolation Troubleshooting

If another device on the same Wi-Fi cannot reach the URL:
- **Host listening address:** Ensure the server is started with `--host 0.0.0.0` (default for `netsentinel ui`).
- **Linux (`ufw` / `nftables`):** Allow inbound TCP port `8000` (`sudo ufw allow 8000/tcp`).
- **Windows Defender Firewall:** Allow TCP port `8000` inbound:
  ```powershell
  New-NetFirewallRule -DisplayName "NetSentinel Dashboard" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
  ```
- **macOS Application Firewall:** Allow Python / NetSentinel in *System Settings → Network → Firewall → Options*.
- **Wi-Fi / Network Isolation:** Guest Wi-Fi client isolation, VLAN separation, or an active VPN on either device can block local LAN traffic even when both devices share the same SSID.
