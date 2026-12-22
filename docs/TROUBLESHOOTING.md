# NetSentinel Troubleshooting

## Common Issues

### 1. `netsentinel` command not found
Ensure your virtual environment is activated and the package is installed in editable mode:
```bash
pip install -e .
```
Or run directly via module: `python -m cli.main --help`.

### 2. Firewall runs in simulated mode
- **Linux**: Run with `sudo` or grant `CAP_NET_ADMIN` to Python / systemd service. Verify `nft --version` succeeds.
- **Windows**: Run PowerShell as Administrator and ensure `Get-Module -ListAvailable NetSecurity` succeeds.
- To enforce fail-closed behavior instead of simulation when unprivileged, set `NETSENTINEL_FIREWALL_FAIL_CLOSED=true`.

### 3. `audit verify` returns exit code 2
The audit hash chain detected a mismatch or modification in `AuditLogEntryModel`. Inspect database records or restore from a trusted backup.

### 4. Packet capture unavailable
Live BUM packet capture requires `scapy` (`pip install -e ".[capture]"`) and `NETSENTINEL_CAPTURE_ENABLED=true`, plus root/`CAP_NET_RAW` (Linux) or Npcap (Windows).
