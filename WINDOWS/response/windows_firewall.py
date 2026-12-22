"""
NetSentinel - Windows Defender Firewall Manager (netsh advfirewall)
Provides native Windows 10 / 11 x64 firewall enforcement with scoped rule naming,
dry-run previews, live verification, expiration tracking, and safe unprivileged simulation.
Never flushes or modifies unrelated Windows Firewall rules.
"""

import ipaddress
import logging
import shutil
import subprocess
import time
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("netsentinel.windows_firewall")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _sanitize_rule_target(target: str) -> str:
    """Validate an IPv4/IPv6 address or CIDR and return a safe rule-name suffix."""
    clean = (target or "").strip()
    try:
        ipaddress.ip_network(clean, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid firewall target '{target}': {exc}") from exc
    return clean.replace(":", "_").replace("/", "_")


class WindowsFirewallManager:
    """
    Manages dedicated 'NetSentinel_*' rules in Windows Defender Firewall via netsh.
    Matches the interface of LinuxFirewallManager for seamless cross-platform use.
    """

    RULE_PREFIX_IN = "NetSentinel_IN_"
    RULE_PREFIX_OUT = "NetSentinel_OUT_"
    SET_BLOCKED_IPV4 = "windows_defender_inbound"
    SET_BLOCKED_OUTBOUND = "windows_defender_outbound"
    SET_RATE_LIMITED = "windows_defender_ratelimit"

    def __init__(self, simulate_if_unprivileged: bool = True):
        self.netsh_binary = shutil.which("netsh") or "netsh"
        self.simulate_if_unprivileged = simulate_if_unprivileged
        self._simulated_sets: Dict[str, Dict[str, float]] = {
            self.SET_BLOCKED_IPV4: {},
            self.SET_BLOCKED_OUTBOUND: {},
            self.SET_RATE_LIMITED: {},
        }
        self.is_initialized = False

    def _rule_name(self, target: str, direction: str = "INBOUND") -> str:
        suffix = _sanitize_rule_target(target)
        prefix = self.RULE_PREFIX_OUT if direction == "OUTBOUND" else self.RULE_PREFIX_IN
        return f"{prefix}{suffix}"

    def _execute_netsh(self, args: list[str]) -> Tuple[bool, str, str]:
        """Execute netsh without spawning a visible console window."""
        try:
            res = subprocess.run(
                [self.netsh_binary] + args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=8,
                creationflags=_CREATE_NO_WINDOW,
            )
            return (res.returncode == 0, res.stdout.strip(), res.stderr.strip())
        except PermissionError as pe:
            return (False, "", f"Permission denied executing netsh: {pe}")
        except FileNotFoundError:
            return (False, "", "netsh executable not found on this system.")
        except Exception as exc:
            return (False, "", f"Execution error: {exc}")

    def initialize_chains(self, dry_run: bool = False) -> Dict[str, Any]:
        """Verify Windows Defender Firewall accessibility."""
        if dry_run:
            return {
                "success": True,
                "dry_run": True,
                "commands": ["netsh advfirewall show currentprofile"],
                "message": "Dry-run Windows Firewall initialization preview generated.",
            }

        ok, _out, err = self._execute_netsh(["advfirewall", "show", "currentprofile"])
        if ok:
            self.is_initialized = True
            return {
                "success": True,
                "message": "Windows Defender Firewall subsystem initialized successfully.",
            }

        if self.simulate_if_unprivileged:
            self.is_initialized = True
            return {
                "success": True,
                "simulated": True,
                "message": (
                    f"Windows Firewall live query unavailable ({err}). "
                    "Operating in high-fidelity simulated mode (run as Administrator for live netsh enforcement)."
                ),
            }
        return {"success": False, "error": err}

    def format_proposed_rule(
        self,
        target: str,
        action_type: str,
        duration_seconds: int,
        direction: str = "INBOUND",
    ) -> Dict[str, Any]:
        """Generate the exact proposed Windows netsh rule specification and scope."""
        is_outbound = action_type in ("RESTRICT_OUTBOUND", "BLOCK_MALICIOUS_DEST") or direction == "OUTBOUND"
        dir_flag = "out" if is_outbound else "in"
        try:
            rule_name = self._rule_name(target, "OUTBOUND" if is_outbound else "INBOUND")
        except ValueError:
            rule_name = f"NetSentinel_{dir_flag.upper()}_{target}"

        spec = (
            f'netsh advfirewall firewall add rule name="{rule_name}" '
            f"dir={dir_flag} action=block remoteip={target} enable=yes profile=any"
        )
        if is_outbound:
            scope = f"Blocks all outbound Windows traffic to {target} for {duration_seconds}s"
        elif action_type == "RATE_LIMIT":
            scope = f"Applies Windows Firewall connection restriction for {target} for {duration_seconds}s"
        else:
            scope = f"Blocks all incoming Windows traffic from {target} across all protocols for {duration_seconds}s"

        return {
            "target": target,
            "action_type": action_type,
            "duration_seconds": duration_seconds,
            "direction": "OUTBOUND" if is_outbound else "INBOUND",
            "nftables_command": spec,
            "windows_command": spec,
            "scope_description": scope,
        }

    def apply_temporary_block(
        self,
        ip_address: str,
        duration_seconds: int = 300,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Apply a scoped Windows Defender Firewall block rule."""
        action_type = "RESTRICT_OUTBOUND" if direction == "OUTBOUND" else "BLOCK_SOURCE_IP"
        rule_info = self.format_proposed_rule(ip_address, action_type, duration_seconds, direction)
        target_set = self.SET_BLOCKED_OUTBOUND if direction == "OUTBOUND" else self.SET_BLOCKED_IPV4

        if dry_run:
            return {
                "success": True,
                "dry_run": True,
                "rule_spec": rule_info["windows_command"],
                "scope": rule_info["scope_description"],
                "message": "DRY-RUN: Windows Firewall rule previewed but NOT applied.",
            }

        try:
            rule_name = self._rule_name(ip_address, direction)
        except ValueError as exc:
            return {"success": False, "dry_run": False, "error": str(exc)}

        dir_flag = "out" if direction == "OUTBOUND" else "in"
        args = [
            "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            f"dir={dir_flag}",
            "action=block",
            f"remoteip={ip_address.strip()}",
            "enable=yes",
            "profile=any",
            f"description=NetSentinel managed block ({duration_seconds}s)",
        ]
        ok, _out, err = self._execute_netsh(args)
        if ok:
            return {
                "success": True,
                "dry_run": False,
                "command": rule_info["windows_command"],
                "target_set": target_set,
                "ip": ip_address,
                "duration": duration_seconds,
                "message": f"Successfully applied Windows Firewall rule {rule_name} for {ip_address}.",
            }

        if self.simulate_if_unprivileged:
            self._simulated_sets[target_set][ip_address] = time.time() + duration_seconds
            return {
                "success": True,
                "dry_run": False,
                "simulated": True,
                "command": rule_info["windows_command"],
                "target_set": target_set,
                "ip": ip_address,
                "duration": duration_seconds,
                "message": f"[Simulated Windows Firewall] Applied block for {ip_address} ({rule_name}).",
            }

        return {
            "success": False,
            "dry_run": False,
            "error": err or "Failed to add Windows Firewall rule",
            "command": rule_info["windows_command"],
        }

    def apply_ip_block(
        self,
        ip_address: str,
        duration_seconds: int = 300,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Alias for apply_temporary_block used by reconciliation."""
        return self.apply_temporary_block(
            ip_address=ip_address,
            duration_seconds=duration_seconds,
            direction=direction,
            dry_run=dry_run,
        )

    def verify_rule_exists(self, ip_address: str, direction: str = "INBOUND") -> Dict[str, Any]:
        """Verify whether the NetSentinel rule is active in Windows Defender Firewall."""
        target_set = self.SET_BLOCKED_OUTBOUND if direction == "OUTBOUND" else self.SET_BLOCKED_IPV4
        try:
            rule_name = self._rule_name(ip_address, direction)
        except ValueError as exc:
            return {"verified": False, "in_kernel": False, "target_set": target_set, "details": str(exc)}

        ok, out, _err = self._execute_netsh(["advfirewall", "firewall", "show", "rule", f"name={rule_name}"])
        if ok and rule_name in out:
            return {
                "verified": True,
                "in_kernel": True,
                "target_set": target_set,
                "details": out,
            }

        if target_set in self._simulated_sets and ip_address in self._simulated_sets[target_set]:
            exp = self._simulated_sets[target_set][ip_address]
            if exp > time.time():
                return {
                    "verified": True,
                    "simulated": True,
                    "target_set": target_set,
                    "expires_in": round(exp - time.time(), 1),
                    "details": f"Rule {rule_name} active in simulated Windows Firewall state.",
                }
            del self._simulated_sets[target_set][ip_address]

        return {
            "verified": False,
            "in_kernel": False,
            "target_set": target_set,
            "details": f"Rule {rule_name} was not found in Windows Defender Firewall.",
        }

    def remove_rule(self, ip_address: str, direction: str = "INBOUND") -> Dict[str, Any]:
        """Remove a NetSentinel-managed Windows Defender Firewall rule."""
        target_set = self.SET_BLOCKED_OUTBOUND if direction == "OUTBOUND" else self.SET_BLOCKED_IPV4
        try:
            rule_name = self._rule_name(ip_address, direction)
        except ValueError as exc:
            return {"success": False, "command": "", "details": str(exc)}

        args = ["advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
        ok, out, err = self._execute_netsh(args)

        if target_set in self._simulated_sets and ip_address in self._simulated_sets[target_set]:
            del self._simulated_sets[target_set][ip_address]

        return {
            "success": ok or (ip_address not in self._simulated_sets.get(target_set, {})),
            "command": " ".join(["netsh"] + args),
            "details": out if ok else err,
        }


windows_firewall = WindowsFirewallManager()
