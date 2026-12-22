"""
NetSentinel - Windows Defender Firewall Adapter

Uses Windows NetSecurity PowerShell module (`Get-NetFirewallRule`,
`New-NetFirewallRule`, `Remove-NetFirewallRule`) with `netsh advfirewall`
fallback for diagnostics. Creates uniquely identified, application-managed
rules (`NetSentinel_IN_*` / `NetSentinel_OUT_*`), verifies effective state,
never disables Windows Defender globally, and never removes unrelated rules.
"""

from __future__ import annotations

import ctypes
import datetime
import json
import logging
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from netsentinel.firewall.base import (
    FirewallAdapter,
    FirewallCapabilities,
    FirewallDirection,
    FirewallOperationResult,
    FirewallRuleRequest,
    FirewallStateSnapshot,
    LegacyFirewallCompatMixin,
    ManagedRuleInfo,
    validate_ip_or_cidr,
)

logger = logging.getLogger("netsentinel.firewall.windows")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _sanitize_rule_suffix(target: str) -> str:
    clean = validate_ip_or_cidr(target)
    return clean.replace(":", "_").replace("/", "_")


class WindowsDefenderAdapter(LegacyFirewallCompatMixin, FirewallAdapter):
    """Windows 10/11 Defender Firewall adapter using NetSecurity PowerShell / netsh."""

    backend_name = "windows-defender"

    RULE_PREFIX_IN = "NetSentinel_IN_"
    RULE_PREFIX_OUT = "NetSentinel_OUT_"
    RULE_GROUP = "NetSentinel Managed Rules"

    def __init__(self, simulate_if_unprivileged: bool = True, timeout_seconds: int = 10) -> None:
        self.powershell_binary = shutil.which("powershell") or shutil.which("pwsh")
        self.netsh_binary = shutil.which("netsh") or "netsh"
        self.simulate_if_unprivileged = simulate_if_unprivileged
        self.timeout_seconds = timeout_seconds
        self._simulated_rules: Dict[str, Dict[str, Any]] = {}
        self.is_initialized = False

    def _is_windows_os(self) -> bool:
        return sys.platform == "win32"

    def _is_admin(self) -> bool:
        if not self._is_windows_os():
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False

    def _rule_name(self, target: str, direction: str = "INBOUND") -> str:
        suffix = _sanitize_rule_suffix(target)
        prefix = self.RULE_PREFIX_OUT if str(direction).upper() == "OUTBOUND" else self.RULE_PREFIX_IN
        return f"{prefix}{suffix}"

    def _run_powershell(self, script: str) -> Tuple[bool, str, str]:
        if not self.powershell_binary:
            return (False, "", "PowerShell executable not found.")
        try:
            res = subprocess.run(
                [
                    self.powershell_binary,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    script,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout_seconds,
                creationflags=_CREATE_NO_WINDOW,
            )
            return (res.returncode == 0, res.stdout.strip(), res.stderr.strip())
        except subprocess.TimeoutExpired:
            return (False, "", f"PowerShell command timed out after {self.timeout_seconds}s")
        except PermissionError as exc:
            return (False, "", f"Permission denied executing PowerShell: {exc}")
        except Exception as exc:
            return (False, "", f"PowerShell execution error: {exc}")

    def _run_netsh(self, args: List[str]) -> Tuple[bool, str, str]:
        if not self._is_windows_os() and not shutil.which(self.netsh_binary):
            return (False, "", "netsh executable not available on this OS.")
        try:
            res = subprocess.run(
                [self.netsh_binary] + args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout_seconds,
                creationflags=_CREATE_NO_WINDOW,
            )
            return (res.returncode == 0, res.stdout.strip(), res.stderr.strip())
        except subprocess.TimeoutExpired:
            return (False, "", f"netsh timed out after {self.timeout_seconds}s")
        except PermissionError as exc:
            return (False, "", f"Permission denied executing netsh: {exc}")
        except FileNotFoundError:
            return (False, "", "netsh executable not found on this system.")
        except Exception as exc:
            return (False, "", f"netsh execution error: {exc}")

    def _purge_expired_simulated(self) -> None:
        now = time.time()
        expired = [k for k, v in self._simulated_rules.items() if v["expires_ts"] <= now]
        for k in expired:
            del self._simulated_rules[k]

    def _build_rule_preview_command(
        self, target: str, action_type: str, duration_seconds: int, direction: str
    ) -> str:
        norm_dir = "Outbound" if str(direction).upper() == "OUTBOUND" else "Inbound"
        rule_name = self._rule_name(target, direction)
        return (
            f"New-NetFirewallRule -DisplayName '{rule_name}' -Group '{self.RULE_GROUP}' "
            f"-Direction {norm_dir} -Action Block -RemoteAddress '{target}' -Profile Any -Enabled True"
        )

    def check_capabilities(self) -> FirewallCapabilities:
        is_win = self._is_windows_os()
        privileged = self._is_admin()
        warnings: List[str] = []
        if not is_win:
            warnings.append("Not running on Windows; Windows Defender Firewall cannot enforce rules on this host.")
        elif not self.powershell_binary:
            warnings.append("PowerShell not found; NetSecurity module unavailable.")
        elif not privileged:
            warnings.append("Process is not elevated (Administrator); live Windows Firewall rule creation requires elevation.")

        return FirewallCapabilities(
            backend_name=self.backend_name,
            os_platform="windows",
            available=is_win and bool(self.powershell_binary or shutil.which(self.netsh_binary)),
            privileged=is_win and privileged,
            supports_expiry=True,
            supports_rate_limit=False,
            supports_outbound=True,
            supports_state_inspection=True,
            simulated_mode=self.simulate_if_unprivileged and not (is_win and privileged),
            binary_path=self.powershell_binary or shutil.which(self.netsh_binary),
            warnings=warnings,
            details=(
                "Windows Defender Firewall (NetSecurity) ready."
                if (is_win and privileged)
                else "Windows Defender Firewall requires Windows Administrator privileges for live enforcement."
            ),
        )

    def initialize_chains(self, dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return {
                "success": True,
                "dry_run": True,
                "commands": ["Get-NetFirewallProfile | Select-Object Name,Enabled"],
                "message": "Dry-run Windows Defender Firewall initialization preview generated.",
            }

        if self._is_windows_os() and self.powershell_binary:
            ok, _out, err = self._run_powershell("Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json")
            if ok:
                self.is_initialized = True
                return {"success": True, "simulated": False, "message": "Windows Defender Firewall subsystem initialized."}
        else:
            err = "Windows NetSecurity unavailable on non-Windows host"

        if self.simulate_if_unprivileged:
            self.is_initialized = True
            return {
                "success": True,
                "simulated": True,
                "message": f"Windows Firewall live query unavailable ({err}). Operating in simulated mode.",
            }
        return {"success": False, "simulated": False, "error": err, "message": err}

    def add_block(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        rule_name = self._rule_name(request.target, request.direction.value)
        cmd = self._build_rule_preview_command(
            request.target, request.action_type, request.duration_seconds, request.direction.value
        )

        if request.dry_run:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_name,
                dry_run=True,
                simulated=False,
                verified=False,
                command=cmd,
                message=f"Dry-run preview: would create Windows Firewall rule '{rule_name}' for {request.target} ({request.duration_seconds}s).",
                details={"target_set": self.RULE_GROUP},
            )

        if self._is_windows_os() and self._is_admin() and self.powershell_binary:
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            expires_at = now + datetime.timedelta(seconds=request.duration_seconds)
            desc = (
                f"owner=NetSentinel;reason={request.reason};"
                f"event={request.source_event_id or 'none'};"
                f"created={now.isoformat()};expires={expires_at.isoformat()}"
            ).replace("'", "")
            ps_dir = "Outbound" if request.direction == FirewallDirection.OUTBOUND else "Inbound"
            # Remove any existing NetSentinel rule with same name first to prevent duplicates
            ps_script = (
                f"Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue; "
                f"New-NetFirewallRule -DisplayName '{rule_name}' -Group '{self.RULE_GROUP}' "
                f"-Direction {ps_dir} -Action Block -RemoteAddress '{request.target}' "
                f"-Profile Any -Enabled True -Description '{desc}' | Out-Null"
            )
            ok, _out, err = self._run_powershell(ps_script)
            if ok:
                verify = self.verify_rule(request.target, direction=request.direction.value)
                return FirewallOperationResult(
                    success=verify.verified,
                    backend_name=self.backend_name,
                    operation="add_block",
                    target=request.target,
                    direction=request.direction.value,
                    rule_id=rule_name,
                    dry_run=False,
                    simulated=False,
                    verified=verify.verified,
                    command=cmd,
                    message=(
                        f"Windows Defender Firewall rule '{rule_name}' applied and verified."
                        if verify.verified
                        else f"Rule '{rule_name}' could not be verified after creation."
                    ),
                    error=None if verify.verified else "Post-enforcement verification failed.",
                    details={"target_set": self.RULE_GROUP},
                )
        else:
            err = "Administrator privileges on Windows are required for live Windows Defender Firewall enforcement."

        if self.simulate_if_unprivileged:
            self._purge_expired_simulated()
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            self._simulated_rules[rule_name] = {
                "rule_id": rule_name,
                "target": request.target,
                "direction": request.direction,
                "action_type": request.action_type,
                "reason": request.reason,
                "source_event_id": request.source_event_id,
                "created_at": now,
                "expires_at": now + datetime.timedelta(seconds=request.duration_seconds),
                "expires_ts": time.time() + request.duration_seconds,
            }
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_name,
                dry_run=False,
                simulated=True,
                verified=True,
                command=cmd,
                message=f"Simulated Windows Firewall rule '{rule_name}' applied ({request.duration_seconds}s) [{err}].",
                details={"target_set": self.RULE_GROUP},
            )

        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="add_block",
            target=request.target,
            direction=request.direction.value,
            rule_id=rule_name,
            dry_run=False,
            simulated=False,
            verified=False,
            command=cmd,
            error=err,
            message=f"Failed to apply Windows Firewall rule '{rule_name}': {err}",
            details={"target_set": self.RULE_GROUP},
        )

    def remove_block(
        self,
        target: str,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> FirewallOperationResult:
        norm = validate_ip_or_cidr(target)
        norm_dir = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        rule_name = self._rule_name(norm, norm_dir)
        cmd = f"Remove-NetFirewallRule -DisplayName '{rule_name}'"

        if dry_run:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=norm_dir,
                rule_id=rule_name,
                dry_run=True,
                command=cmd,
                message=f"Dry-run preview: would remove Windows Firewall rule '{rule_name}'.",
            )

        if self._is_windows_os() and self._is_admin() and self.powershell_binary:
            ok, _out, err = self._run_powershell(
                f"Remove-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue"
            )
            if ok:
                return FirewallOperationResult(
                    success=True,
                    backend_name=self.backend_name,
                    operation="remove_block",
                    target=norm,
                    direction=norm_dir,
                    rule_id=rule_name,
                    simulated=False,
                    verified=True,
                    command=cmd,
                    message=f"Removed Windows Firewall rule '{rule_name}'.",
                )
        else:
            err = "Administrator privileges on Windows are required."

        if self.simulate_if_unprivileged:
            self._purge_expired_simulated()
            self._simulated_rules.pop(rule_name, None)
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=norm_dir,
                rule_id=rule_name,
                simulated=True,
                verified=True,
                command=cmd,
                message=f"Removed simulated Windows Firewall rule '{rule_name}'.",
            )

        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="remove_block",
            target=norm,
            direction=norm_dir,
            rule_id=rule_name,
            simulated=False,
            verified=False,
            command=cmd,
            error=err,
            message=f"Failed to remove Windows Firewall rule '{rule_name}': {err}",
        )

    def verify_rule(self, target: str, direction: str = "INBOUND") -> FirewallOperationResult:
        norm = validate_ip_or_cidr(target)
        norm_dir = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        rule_name = self._rule_name(norm, norm_dir)

        if self._is_windows_os() and self.powershell_binary:
            ok, out, err = self._run_powershell(
                f"Get-NetFirewallRule -DisplayName '{rule_name}' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Enabled"
            )
            if ok and "True" in out:
                return FirewallOperationResult(
                    success=True,
                    backend_name=self.backend_name,
                    operation="verify_rule",
                    target=norm,
                    direction=norm_dir,
                    rule_id=rule_name,
                    simulated=False,
                    verified=True,
                    message=f"Verified active Windows Firewall rule '{rule_name}'.",
                    details={"target_set": self.RULE_GROUP},
                )
            if ok:
                return FirewallOperationResult(
                    success=False,
                    backend_name=self.backend_name,
                    operation="verify_rule",
                    target=norm,
                    direction=norm_dir,
                    rule_id=rule_name,
                    simulated=False,
                    verified=False,
                    message=f"Windows Firewall rule '{rule_name}' not active.",
                    details={"target_set": self.RULE_GROUP},
                )
        else:
            err = "Windows NetSecurity unavailable"

        if self.simulate_if_unprivileged:
            self._purge_expired_simulated()
            found = rule_name in self._simulated_rules
            return FirewallOperationResult(
                success=found,
                backend_name=self.backend_name,
                operation="verify_rule",
                target=norm,
                direction=norm_dir,
                rule_id=rule_name,
                simulated=True,
                verified=found,
                message=f"Simulated Windows Firewall rule '{rule_name}' {'active' if found else 'not found'}.",
                details={"target_set": self.RULE_GROUP},
            )

        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="verify_rule",
            target=norm,
            direction=norm_dir,
            rule_id=rule_name,
            simulated=False,
            verified=False,
            error=err,
            message=f"Could not verify Windows Firewall rule '{rule_name}': {err}",
            details={"target_set": self.RULE_GROUP},
        )

    def list_managed_rules(self) -> List[ManagedRuleInfo]:
        self._purge_expired_simulated()
        if self._is_windows_os() and self.powershell_binary:
            ok, out, _err = self._run_powershell(
                f"Get-NetFirewallRule -Group '{self.RULE_GROUP}' -ErrorAction SilentlyContinue | "
                "Select-Object DisplayName,Direction,Enabled,Description | ConvertTo-Json"
            )
            if ok and out:
                try:
                    raw = json.loads(out)
                    items = raw if isinstance(raw, list) else [raw]
                    rules: List[ManagedRuleInfo] = []
                    for item in items:
                        name = str(item.get("DisplayName", ""))
                        is_out = str(item.get("Direction", "")).lower() == "outbound" or name.startswith(self.RULE_PREFIX_OUT)
                        target = name.replace(self.RULE_PREFIX_OUT, "").replace(self.RULE_PREFIX_IN, "").replace("_", ".")
                        rules.append(
                            ManagedRuleInfo(
                                rule_id=name,
                                target=target,
                                direction=FirewallDirection.OUTBOUND if is_out else FirewallDirection.INBOUND,
                                backend=self.RULE_GROUP,
                                reason=str(item.get("Description", "")),
                                simulated=False,
                            )
                        )
                    return rules
                except Exception:
                    pass

        if self.simulate_if_unprivileged:
            now_ts = time.time()
            return [
                ManagedRuleInfo(
                    rule_id=meta["rule_id"],
                    target=meta["target"],
                    direction=meta["direction"],
                    action_type=meta["action_type"],
                    backend=self.RULE_GROUP,
                    expires_at=meta["expires_at"],
                    ttl_remaining_seconds=max(0, int(meta["expires_ts"] - now_ts)),
                    reason=meta["reason"],
                    source_event_id=meta["source_event_id"],
                    created_at=meta["created_at"],
                    simulated=True,
                )
                for meta in self._simulated_rules.values()
            ]
        return []

    def inspect_state(self) -> FirewallStateSnapshot:
        rules = self.list_managed_rules()
        caps = self.check_capabilities()
        return FirewallStateSnapshot(
            backend_name=self.backend_name,
            initialized=self.is_initialized or caps.privileged,
            simulated=caps.simulated_mode,
            managed_rules=rules,
            raw_summary=f"{len(rules)} managed rule(s) in '{self.RULE_GROUP}'",
        )

    def health_check(self) -> FirewallOperationResult:
        caps = self.check_capabilities()
        if caps.available and caps.privileged:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="health_check",
                simulated=False,
                verified=True,
                message="Windows Defender Firewall accessible with Administrator privileges.",
            )
        if self.simulate_if_unprivileged:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="health_check",
                simulated=True,
                verified=False,
                message="Windows Defender Firewall adapter running in simulated mode.",
            )
        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="health_check",
            simulated=False,
            verified=False,
            error="; ".join(caps.warnings),
            message="Windows Defender Firewall health check failed.",
        )

    def emergency_flush_managed_rules(self) -> FirewallOperationResult:
        """Remove ONLY NetSentinel-managed rules; never touch unrelated Windows Firewall rules."""
        self._simulated_rules.clear()
        if self._is_windows_os() and self._is_admin() and self.powershell_binary:
            ok, _out, err = self._run_powershell(
                f"Get-NetFirewallRule -Group '{self.RULE_GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
            )
            if ok:
                return FirewallOperationResult(
                    success=True,
                    backend_name=self.backend_name,
                    operation="emergency_flush",
                    simulated=False,
                    verified=True,
                    message=f"Removed all NetSentinel-managed rules in '{self.RULE_GROUP}'.",
                )
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="emergency_flush",
                simulated=False,
                verified=False,
                error=err,
                message=f"Failed to flush '{self.RULE_GROUP}': {err}",
            )

        if self.simulate_if_unprivileged:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="emergency_flush",
                simulated=True,
                verified=True,
                message=f"Cleared simulated Windows Firewall rules in '{self.RULE_GROUP}'.",
            )
        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="emergency_flush",
            simulated=False,
            verified=False,
            error="Administrator privileges required.",
            message="Cannot flush Windows Firewall rules without Administrator privileges.",
        )
