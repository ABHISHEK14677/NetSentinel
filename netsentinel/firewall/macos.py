"""
NetSentinel - macOS Firewall Adapter

Inspects native macOS firewall capabilities (`pfctl` Packet Filter and
`/usr/libexec/ApplicationFirewall/socketfilterfw`) without assuming Linux
nftables capabilities or modifying unrelated macOS security settings.

Live packet-filter enforcement on macOS requires root privileges and an
explicitly configured `pf` anchor (`netsentinel`) via `NETSENTINEL_MACOS_PF_ENABLE=1`.
When unavailable or unprivileged, enforcement operations fail closed and report
the exact capability gap rather than silently faking enforcement.
"""

from __future__ import annotations

import datetime
import logging
import os
import platform
import shutil
import subprocess
import sys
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

logger = logging.getLogger("netsentinel.firewall.macos")


class MacOSFirewallAdapter(LegacyFirewallCompatMixin, FirewallAdapter):
    """macOS firewall inspection and scoped pf anchor adapter."""

    backend_name = "macos-pf"
    PF_ANCHOR = "netsentinel"
    PF_TABLE = "netsentinel_blocked"

    def __init__(self, timeout_seconds: int = 5) -> None:
        self.pfctl_binary = shutil.which("pfctl") or "/sbin/pfctl"
        self.socketfilterfw_binary = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        self.timeout_seconds = timeout_seconds
        self.is_initialized = False

    def _is_macos_os(self) -> bool:
        return sys.platform == "darwin"

    def _is_privileged(self) -> bool:
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid is not None and geteuid() == 0)

    def _pf_enforcement_opted_in(self) -> bool:
        return os.getenv("NETSENTINEL_MACOS_PF_ENABLE", "false").lower() in ("1", "true", "yes")

    def _run_cmd(self, args: List[str]) -> Tuple[bool, str, str]:
        try:
            res = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout_seconds,
            )
            return (res.returncode == 0, res.stdout.strip(), res.stderr.strip())
        except subprocess.TimeoutExpired:
            return (False, "", f"Command timed out after {self.timeout_seconds}s: {' '.join(args)}")
        except FileNotFoundError:
            return (False, "", f"Executable not found: {args[0]}")
        except Exception as exc:
            return (False, "", f"Command execution error: {exc}")

    def _build_rule_preview_command(
        self, target: str, action_type: str, duration_seconds: int, direction: str
    ) -> str:
        return f"pfctl -a {self.PF_ANCHOR} -t {self.PF_TABLE} -T add {target}"

    def check_capabilities(self) -> FirewallCapabilities:
        arch = platform.machine() or "unknown"
        is_darwin = self._is_macos_os()
        has_pfctl = is_darwin and (os.path.exists(self.pfctl_binary) or shutil.which("pfctl") is not None)
        has_alf = is_darwin and os.path.exists(self.socketfilterfw_binary)
        privileged = is_darwin and self._is_privileged()
        opted_in = self._pf_enforcement_opted_in()

        warnings: List[str] = []
        if not is_darwin:
            warnings.append("MacOSFirewallAdapter is running on a non-macOS host.")
        if is_darwin and not has_pfctl:
            warnings.append("macOS `pfctl` binary was not found at /sbin/pfctl.")
        if is_darwin and not privileged:
            warnings.append(
                "Process is not running as root; macOS pfctl enforcement requires sudo/root privileges."
            )
        if is_darwin and not opted_in:
            warnings.append(
                "Live macOS pf enforcement is disabled by default; set NETSENTINEL_MACOS_PF_ENABLE=1 "
                "with a configured `netsentinel` pf anchor to enable blocking."
            )

        alf_status = "unknown"
        if has_alf:
            ok, out, _ = self._run_cmd([self.socketfilterfw_binary, "--getglobalstate"])
            if ok and out:
                alf_status = out

        available = is_darwin and has_pfctl and privileged and opted_in
        details = (
            f"macOS ({arch}) | pfctl={'present' if has_pfctl else 'missing'} | "
            f"ApplicationFirewall={alf_status} | pf_anchor_opt_in={opted_in}"
        )

        return FirewallCapabilities(
            backend_name=self.backend_name,
            os_platform=f"darwin-{arch}",
            available=available,
            privileged=privileged,
            supports_expiry=False,
            supports_rate_limit=False,
            supports_outbound=True,
            supports_state_inspection=is_darwin and has_pfctl,
            simulated_mode=False,
            binary_path=self.pfctl_binary if has_pfctl else None,
            warnings=warnings,
            details=details,
        )

    def initialize_chains(self, dry_run: bool = False) -> Dict[str, Any]:
        cmd_preview = f"pfctl -a {self.PF_ANCHOR} -t {self.PF_TABLE} -T show"
        if dry_run:
            return {
                "success": True,
                "dry_run": True,
                "simulated": False,
                "commands": [cmd_preview],
                "message": "Dry-run macOS pf anchor inspection preview generated.",
            }
        caps = self.check_capabilities()
        if not caps.available:
            return {
                "success": False,
                "simulated": False,
                "message": (
                    "macOS live firewall enforcement is unavailable or not opted in. "
                    + " ".join(caps.warnings)
                ),
            }
        self.is_initialized = True
        return {
            "success": True,
            "simulated": False,
            "message": f"macOS pf anchor `{self.PF_ANCHOR}` verified.",
        }

    def inspect_state(self) -> FirewallStateSnapshot:
        caps = self.check_capabilities()
        if not self._is_macos_os():
            return FirewallStateSnapshot(
                backend_name=self.backend_name,
                initialized=False,
                simulated=False,
                managed_rules=[],
                raw_summary="macOS pfctl inspection unavailable on non-macOS host.",
            )
        rules = self.list_managed_rules()
        return FirewallStateSnapshot(
            backend_name=self.backend_name,
            initialized=self.is_initialized or caps.available,
            simulated=False,
            managed_rules=rules,
            raw_summary=caps.details,
        )

    def add_block(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        cmd = self._build_rule_preview_command(
            request.target, request.action_type, request.duration_seconds, request.direction.value
        )
        rule_id = f"macos_pf_{request.direction.value}_{request.target.replace(':', '_').replace('/', '_')}"
        if request.dry_run:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_id,
                dry_run=True,
                simulated=False,
                verified=False,
                message=f"[DRY-RUN] Would execute: {cmd}",
                command=cmd,
            )

        caps = self.check_capabilities()
        if not caps.available:
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_id,
                simulated=False,
                verified=False,
                message="macOS firewall enforcement unsupported or unprivileged.",
                error="; ".join(caps.warnings) or "macOS pfctl enforcement not enabled.",
                command=cmd,
            )

        ok, out, err = self._run_cmd(
            [self.pfctl_binary, "-a", self.PF_ANCHOR, "-t", self.PF_TABLE, "-T", "add", request.target]
        )
        if not ok:
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_id,
                simulated=False,
                verified=False,
                message=f"Failed to add {request.target} to macOS pf table {self.PF_TABLE}: {err or out}",
                error=err or out,
                command=cmd,
            )

        verified_res = self.verify_rule(request.target, direction=request.direction.value)
        return FirewallOperationResult(
            success=verified_res.verified,
            backend_name=self.backend_name,
            operation="add_block",
            target=request.target,
            direction=request.direction.value,
            rule_id=rule_id,
            simulated=False,
            verified=verified_res.verified,
            message=(
                f"Added and verified {request.target} in macOS pf table {self.PF_TABLE}."
                if verified_res.verified
                else f"pfctl succeeded but {request.target} was not verified in {self.PF_TABLE}."
            ),
            command=cmd,
        )

    def remove_block(self, target: str, direction: str = "INBOUND") -> FirewallOperationResult:
        norm = validate_ip_or_cidr(target)
        dir_norm = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        cmd = f"pfctl -a {self.PF_ANCHOR} -t {self.PF_TABLE} -T delete {norm}"
        caps = self.check_capabilities()
        if not caps.available:
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=dir_norm,
                simulated=False,
                verified=False,
                message="macOS firewall enforcement unsupported or unprivileged.",
                error="; ".join(caps.warnings) or "macOS pfctl enforcement not enabled.",
                command=cmd,
            )

        ok, out, err = self._run_cmd(
            [self.pfctl_binary, "-a", self.PF_ANCHOR, "-t", self.PF_TABLE, "-T", "delete", norm]
        )
        if not ok:
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=dir_norm,
                simulated=False,
                verified=False,
                message=f"Failed to remove {norm} from macOS pf table {self.PF_TABLE}: {err or out}",
                error=err or out,
                command=cmd,
            )
        return FirewallOperationResult(
            success=True,
            backend_name=self.backend_name,
            operation="remove_block",
            target=norm,
            direction=dir_norm,
            simulated=False,
            verified=True,
            message=f"Removed {norm} from macOS pf table {self.PF_TABLE}.",
            command=cmd,
        )

    def list_managed_rules(self) -> List[ManagedRuleInfo]:
        if not self._is_macos_os() or not self._is_privileged():
            return []
        ok, out, _ = self._run_cmd(
            [self.pfctl_binary, "-a", self.PF_ANCHOR, "-t", self.PF_TABLE, "-T", "show"]
        )
        if not ok or not out:
            return []
        rules: List[ManagedRuleInfo] = []
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        for line in out.splitlines():
            ip = line.strip()
            if not ip:
                continue
            rules.append(
                ManagedRuleInfo(
                    rule_id=f"macos_pf_INBOUND_{ip.replace(':', '_').replace('/', '_')}",
                    target=ip,
                    direction=FirewallDirection.INBOUND,
                    backend=self.backend_name,
                    reason="macOS pf anchor table entry",
                    created_at=now,
                    simulated=False,
                )
            )
        return rules

    def verify_rule(self, target: str, direction: str = "INBOUND") -> FirewallOperationResult:
        norm = validate_ip_or_cidr(target)
        dir_norm = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        if not self._is_macos_os() or not self._is_privileged():
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="verify_rule",
                target=norm,
                direction=dir_norm,
                simulated=False,
                verified=False,
                message="Cannot verify macOS pf rule without root privileges on macOS.",
            )
        rules = self.list_managed_rules()
        found = any(r.target == norm for r in rules)
        return FirewallOperationResult(
            success=found,
            backend_name=self.backend_name,
            operation="verify_rule",
            target=norm,
            direction=dir_norm,
            simulated=False,
            verified=found,
            message=(
                f"Verified {norm} in macOS pf table {self.PF_TABLE}."
                if found
                else f"{norm} not found in macOS pf table {self.PF_TABLE}."
            ),
        )

    def restore_rule(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        res = self.add_block(request)
        res.operation = "restore_rule"
        return res

    def health_check(self) -> FirewallOperationResult:
        caps = self.check_capabilities()
        if not self._is_macos_os():
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="health_check",
                simulated=False,
                message="MacOSFirewallAdapter is only operational on macOS.",
                details=caps.model_dump(),
            )
        return FirewallOperationResult(
            success=True,
            backend_name=self.backend_name,
            operation="health_check",
            simulated=False,
            verified=caps.available,
            message=(
                "macOS pfctl enforcement ready."
                if caps.available
                else "macOS monitoring/inspection active; live pf enforcement requires root + NETSENTINEL_MACOS_PF_ENABLE=1."
            ),
            details=caps.model_dump(),
        )

    def emergency_flush_managed_rules(self) -> FirewallOperationResult:
        cmd = f"pfctl -a {self.PF_ANCHOR} -t {self.PF_TABLE} -T flush"
        caps = self.check_capabilities()
        if not caps.available:
            return FirewallOperationResult(
                success=False,
                backend_name=self.backend_name,
                operation="emergency_flush",
                simulated=False,
                verified=False,
                message="macOS firewall flush unsupported or unprivileged.",
                error="; ".join(caps.warnings) or "macOS pfctl enforcement not enabled.",
                command=cmd,
            )
        ok, out, err = self._run_cmd(
            [self.pfctl_binary, "-a", self.PF_ANCHOR, "-t", self.PF_TABLE, "-T", "flush"]
        )
        return FirewallOperationResult(
            success=ok,
            backend_name=self.backend_name,
            operation="emergency_flush",
            simulated=False,
            verified=ok,
            message=(
                f"Flushed only NetSentinel pf table {self.PF_TABLE}."
                if ok
                else f"Failed to flush macOS pf table {self.PF_TABLE}: {err or out}"
            ),
            error=None if ok else (err or out),
            command=cmd,
        )
