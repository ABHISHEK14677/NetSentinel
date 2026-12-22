# NetSentinel on Windows (10 / 11)

## Prerequisites

- Windows 10 or Windows 11 (x64)
- Python 3.10+ (`py` launcher or `python` in PATH)
- PowerShell 5.1+ or PowerShell 7+ with the built-in `NetSecurity` module
- Administrator privileges for live Windows Defender Firewall rule creation

## Installation

```powershell
.\platforms\windows\install.ps1
```

Or manually:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Running

```powershell
.\platforms\windows\start.ps1
# Or via CLI:
netsentinel serve
```

Stop the server:

```powershell
.\platforms\windows\stop.ps1
```

## Firewall Adapter Behavior

- Uses `New-NetFirewallRule`, `Get-NetFirewallRule`, and `Remove-NetFirewallRule` under the `NetSentinel Managed Rules` group (`NetSentinel_IN_<target>` / `NetSentinel_OUT_<target>`).
- Never disables Windows Defender Firewall globally and never deletes unrelated rules.
- Verifies rule presence after creation.
- **Unprivileged fallback**: If not running as Administrator and `NETSENTINEL_FIREWALL_FAIL_CLOSED` is not `true`, operates in simulated mode (`simulated=true`). Set `NETSENTINEL_FIREWALL_FAIL_CLOSED=true` to fail closed on enforcement actions when unprivileged.

## Known Windows Limitations

- Live packet capture (`scapy`) on Windows requires Npcap installed in WinPcap-compatible mode.
- Windows Defender Firewall does not provide native per-IP kernel packet rate-limiting equivalent to nftables sets; `RATE_LIMIT` actions map to connection block rules with expiry.
