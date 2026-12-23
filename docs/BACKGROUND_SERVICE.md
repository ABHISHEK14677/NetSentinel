# NetSentinel — Background Service & Auto-Startup Guide

NetSentinel supports continuous background operation, application-launch connection, system-boot startup, and graphical dashboard login startup across **Linux (`systemd`)**, **Windows (Service Control Manager)**, and **macOS (`launchd`)**.

---

## 1. Independent Startup Options

All four options are independently configurable under **Dashboard → Settings → Runtime & Startup** or via `netsentinel service startup`:

| Option | Key | Default | Behavior |
|---|---|---|---|
| **Run in Background** | `run_in_background` | `false` | Keeps the NetSentinel engine running in a detached background process when the dashboard window closes. |
| **Start on Application Launch** | `start_on_app_launch` | `true` | Starts the engine (or connects to an already-running engine without duplicates) when `netsentinel ui` is opened. |
| **Start at System Boot** | `start_at_system_boot` | `false` | Enables OS service startup at boot (`systemd`, Windows SCM, or `launchd`) without opening the app manually. |
| **Launch Dashboard at Login** | `launch_dashboard_at_login` | `false` | Opens the graphical dashboard automatically when the user logs into a desktop session. |

---

## 2. Platform Backends & Permissions

### Linux (`systemd` + XDG Autostart)
- **System service (root / `.deb`):** `/etc/systemd/system/netsentinel.service` or `/lib/systemd/system/netsentinel.service`, running as least-privilege `netsentinel` user with `CAP_NET_ADMIN` and `CAP_NET_RAW`, `NoNewPrivileges=true`, `Restart=on-failure`, `StartLimitBurst=5`.
- **User service (unprivileged):** `~/.config/systemd/user/netsentinel.service` via `systemctl --user`.
- **Dashboard at login:** `~/.config/autostart/netsentinel-ui.desktop`.
- **Install / Remove:**
  ```bash
  sudo netsentinel service install --boot
  sudo netsentinel service start
  # Removal:
  sudo netsentinel service uninstall
  ```

### Windows (Service Control Manager + `HKCU\...\Run`)
- **System service (Administrator):** SCM service `NetSentinel` configured via `sc.exe` with automatic crash recovery (`restart/5000/restart/5000/restart/10000`).
- **Standard user session:** Per-user dashboard login autostart (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\NetSentinelDashboard`) works without elevation; SCM service install/start/stop/enable requires Administrator privileges and reports `requires_elevation=true` if unprivileged.
- **Install / Remove (Elevated PowerShell):**
  ```powershell
  netsentinel service install --boot
  netsentinel service start
  # Removal:
  netsentinel service uninstall
  ```

### macOS (`launchd`)
- **System LaunchDaemon (root):** `/Library/LaunchDaemons/com.netsentinel.engine.plist` with `KeepAlive` (`SuccessfulExit: false`) and `ThrottleInterval: 5`.
- **User LaunchAgent (unprivileged):** `~/Library/LaunchAgents/com.netsentinel.engine.plist`.
- **Dashboard at login:** `~/Library/LaunchAgents/com.netsentinel.ui.plist` (`RunAtLoad: true`).
- **Install / Remove:**
  ```bash
  netsentinel service install --boot
  netsentinel service start
  # Removal:
  netsentinel service uninstall
  ```

---

## 3. CLI & API Reference

- `netsentinel service status [--logs] [--json]`
- `netsentinel service install [--boot]` / `uninstall`
- `netsentinel service start` / `stop` / `restart`
- `netsentinel service enable` / `disable`
- `netsentinel service startup [--background true|false] [--app-launch true|false] [--boot true|false] [--login-ui true|false]`
- `netsentinel service logs [--lines 50]`

REST API endpoints (authenticated):
- `GET /api/settings/service`
- `POST /api/settings/service/preferences`
- `POST /api/settings/service/action`
- `GET /api/settings/service/logs`

---

## 4. Security & Reliability Guarantees

- **No silent policy mutation:** Changing startup or service options never alters `protection_mode`, allowlists, `dry_run_mode`, or `emergency_stop_active`.
- **Honest health reporting:** If firewall enforcement or detection is unavailable, `protection_health.health` reports `unavailable` or `degraded` rather than `healthy`.
- **Audit continuity:** All startup preference updates (`STARTUP_PREFERENCES_UPDATED`) and service lifecycle actions (`SERVICE_ACTION`) are recorded in the HMAC-SHA256 hash-chained audit ledger.
- **Duplicate prevention:** `netsentinel ui` probes the local engine (`/metrics`) and acquires `SingleInstanceGuard` before spawning a new backend.
