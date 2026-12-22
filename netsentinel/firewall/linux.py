"""
NetSentinel - Linux nftables Firewall Adapter

Manages ONLY the dedicated `inet netsentinel` nftables table and its timed
sets (`blocked_ipv4`, `blocked_outbound_ipv4`, `ratelimit_ipv4`).
Never flushes or modifies unrelated tables or chains.
"""

from __future__ import annotations

import datetime
import logging
import os
import re
import shutil
import subprocess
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

logger = logging.getLogger("netsentinel.firewall.linux")


class LinuxNftablesAdapter(LegacyFirewallCompatMixin, FirewallAdapter):
    """Linux kernel enforcement adapter backed by nftables."""

    backend_name = "linux-nftables"

    TABLE_FAMILY = "inet"
    TABLE_SHORT = "netsentinel"
    TABLE_NAME = "inet netsentinel"
    CHAIN_INPUT = "netsentinel_input"
    CHAIN_FORWARD = "netsentinel_forward"
    CHAIN_OUTPUT = "netsentinel_output"

    SET_BLOCKED_IPV4 = "blocked_ipv4"
    SET_BLOCKED_OUTBOUND = "blocked_outbound_ipv4"
    SET_RATE_LIMITED = "ratelimit_ipv4"

    def __init__(self, simulate_if_unprivileged: bool = True, timeout_seconds: int = 5) -> None:
        self.nft_binary = shutil.which("nft") or "/usr/sbin/nft"
        self.simulate_if_unprivileged = simulate_if_unprivileged
        self.timeout_seconds = timeout_seconds
        self._simulated_sets: Dict[str, Dict[str, Dict[str, Any]]] = {
            self.SET_BLOCKED_IPV4: {},
            self.SET_BLOCKED_OUTBOUND: {},
            self.SET_RATE_LIMITED: {},
        }
        self.is_initialized = False

    def _is_privileged(self) -> bool:
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid is not None and geteuid() == 0)

    def _execute_nft(self, args: List[str]) -> Tuple[bool, str, str]:
        """Execute `nft` using explicit argument list (no shell interpolation)."""
        if not os.path.exists(self.nft_binary) and not shutil.which(self.nft_binary):
            return (False, "", f"nft binary not found at '{self.nft_binary}'")
        try:
            res = subprocess.run(
                [self.nft_binary] + args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.timeout_seconds,
            )
            return (res.returncode == 0, res.stdout.strip(), res.stderr.strip())
        except subprocess.TimeoutExpired:
            return (False, "", f"nft command timed out after {self.timeout_seconds}s")
        except PermissionError as exc:
            return (False, "", f"Permission denied executing nft: {exc}")
        except FileNotFoundError:
            return (False, "", "nft executable not found on this system.")
        except Exception as exc:
            return (False, "", f"nft execution error: {exc}")

    def _target_set(self, direction: str, action_type: str = "BLOCK_SOURCE_IP") -> str:
        if action_type == "RATE_LIMIT":
            return self.SET_RATE_LIMITED
        if str(direction).upper() == "OUTBOUND" or action_type in ("RESTRICT_OUTBOUND", "BLOCK_MALICIOUS_DEST"):
            return self.SET_BLOCKED_OUTBOUND
        return self.SET_BLOCKED_IPV4

    def _purge_expired_simulated(self) -> None:
        now = time.time()
        for set_dict in self._simulated_sets.values():
            expired = [ip for ip, meta in set_dict.items() if meta["expires_ts"] <= now]
            for ip in expired:
                del set_dict[ip]

    def _build_rule_preview_command(
        self, target: str, action_type: str, duration_seconds: int, direction: str
    ) -> str:
        target_set = self._target_set(direction, action_type)
        return (
            f"nft add element {self.TABLE_NAME} {target_set} "
            f"{{ {target} timeout {duration_seconds}s }}"
        )

    def check_capabilities(self) -> FirewallCapabilities:
        nft_path = shutil.which("nft") or (self.nft_binary if os.path.exists(self.nft_binary) else None)
        privileged = self._is_privileged()
        warnings: List[str] = []
        available = bool(nft_path)
        if not nft_path:
            warnings.append("nftables (`nft`) binary is not installed or not in PATH.")
        elif not privileged:
            warnings.append("Process is not running as root; live nftables enforcement requires root or CAP_NET_ADMIN.")

        can_query = False
        if nft_path and privileged:
            ok, _out, err = self._execute_nft(["list", "tables"])
            can_query = ok
            if not ok:
                warnings.append(f"nftables query failed: {err}")

        return FirewallCapabilities(
            backend_name=self.backend_name,
            os_platform="linux",
            available=available,
            privileged=privileged and can_query,
            supports_expiry=True,
            supports_rate_limit=True,
            supports_outbound=True,
            supports_state_inspection=True,
            simulated_mode=self.simulate_if_unprivileged and not (privileged and can_query),
            binary_path=nft_path,
            warnings=warnings,
            details=(
                "Live nftables enforcement ready."
                if (privileged and can_query)
                else "Unprivileged or missing nftables; live enforcement unavailable."
            ),
        )

    def initialize_chains(self, dry_run: bool = False) -> Dict[str, Any]:
        """Initialize dedicated `inet netsentinel` table, sets, and chains."""
        commands_args: List[List[str]] = [
            ["add", "table", self.TABLE_FAMILY, self.TABLE_SHORT],
            ["add", "set", self.TABLE_FAMILY, self.TABLE_SHORT, self.SET_BLOCKED_IPV4, "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
            ["add", "set", self.TABLE_FAMILY, self.TABLE_SHORT, self.SET_BLOCKED_OUTBOUND, "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
            ["add", "set", self.TABLE_FAMILY, self.TABLE_SHORT, self.SET_RATE_LIMITED, "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
            ["add", "chain", self.TABLE_FAMILY, self.TABLE_SHORT, self.CHAIN_INPUT, "{", "type", "filter", "hook", "input", "priority", "-10;", "policy", "accept;", "}"],
            ["add", "chain", self.TABLE_FAMILY, self.TABLE_SHORT, self.CHAIN_FORWARD, "{", "type", "filter", "hook", "forward", "priority", "-10;", "policy", "accept;", "}"],
            ["add", "chain", self.TABLE_FAMILY, self.TABLE_SHORT, self.CHAIN_OUTPUT, "{", "type", "filter", "hook", "output", "priority", "-10;", "policy", "accept;", "}"],
            ["add", "rule", self.TABLE_FAMILY, self.TABLE_SHORT, self.CHAIN_INPUT, "ip", "saddr", f"@{self.SET_BLOCKED_IPV4}", "drop"],
            ["add", "rule", self.TABLE_FAMILY, self.TABLE_SHORT, self.CHAIN_FORWARD, "ip", "saddr", f"@{self.SET_BLOCKED_IPV4}", "drop"],
            ["add", "rule", self.TABLE_FAMILY, self.TABLE_SHORT, self.CHAIN_OUTPUT, "ip", "daddr", f"@{self.SET_BLOCKED_OUTBOUND}", "drop"],
        ]
        preview = ["nft " + " ".join(c) for c in commands_args]

        if dry_run:
            return {
                "success": True,
                "dry_run": True,
                "commands": preview,
                "message": "Dry-run nftables initialization preview generated.",
            }

        err_msg = ""
        real_success = True
        for args in commands_args:
            ok, _out, err = self._execute_nft(args)
            if not ok:
                real_success = False
                err_msg = err
                break

        if real_success:
            self.is_initialized = True
            return {"success": True, "simulated": False, "message": "nftables tables and chains initialized successfully."}

        if self.simulate_if_unprivileged:
            self.is_initialized = True
            return {
                "success": True,
                "simulated": True,
                "message": f"Real nft command unavailable ({err_msg}). Operating in simulated kernel mode.",
            }
        return {"success": False, "simulated": False, "error": err_msg, "message": err_msg}

    def add_block(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        target_set = self._target_set(request.direction.value, request.action_type)
        cmd = self._build_rule_preview_command(
            request.target, request.action_type, request.duration_seconds, request.direction.value
        )
        rule_id = f"nft_{target_set}_{request.target.replace(':', '_').replace('/', '_')}"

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
                command=cmd,
                message=f"Dry-run preview: would add {request.target} to {target_set} for {request.duration_seconds}s.",
                details={"target_set": target_set},
            )

        # Prevent duplicates by replacing/updating element cleanly
        elem_spec = f"{{ {request.target} timeout {request.duration_seconds}s }}"
        ok, _out, err = self._execute_nft(
            ["add", "element", self.TABLE_FAMILY, self.TABLE_SHORT, target_set, elem_spec]
        )

        if ok:
            verify = self.verify_rule(request.target, direction=request.direction.value)
            return FirewallOperationResult(
                success=verify.verified,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_id,
                dry_run=False,
                simulated=False,
                verified=verify.verified,
                command=cmd,
                message=(
                    f"Active nftables rule applied and verified for {request.target} ({request.duration_seconds}s)."
                    if verify.verified
                    else f"nft command returned success but rule for {request.target} could not be verified in {target_set}."
                ),
                error=None if verify.verified else "Post-enforcement verification failed.",
                details={"target_set": target_set},
            )

        if self.simulate_if_unprivileged:
            self._purge_expired_simulated()
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            self._simulated_sets[target_set][request.target] = {
                "rule_id": rule_id,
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
                rule_id=rule_id,
                dry_run=False,
                simulated=True,
                verified=True,
                command=cmd,
                message=f"Simulated nftables block applied for {request.target} ({request.duration_seconds}s) [unprivileged fallback: {err}].",
                details={"target_set": target_set},
            )

        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="add_block",
            target=request.target,
            direction=request.direction.value,
            rule_id=rule_id,
            dry_run=False,
            simulated=False,
            verified=False,
            command=cmd,
            error=err,
            message=f"Failed to apply nftables block for {request.target}: {err}",
            details={"target_set": target_set},
        )

    def remove_block(
        self,
        target: str,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> FirewallOperationResult:
        norm = validate_ip_or_cidr(target)
        norm_dir = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        target_set = self._target_set(norm_dir)
        cmd = f"nft delete element {self.TABLE_NAME} {target_set} {{ {norm} }}"

        if dry_run:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=norm_dir,
                dry_run=True,
                command=cmd,
                message=f"Dry-run preview: would remove {norm} from {target_set}.",
            )

        ok, _out, err = self._execute_nft(
            ["delete", "element", self.TABLE_FAMILY, self.TABLE_SHORT, target_set, f"{{ {norm} }}"]
        )
        # Also remove from rate-limit set if present
        self._execute_nft(
            ["delete", "element", self.TABLE_FAMILY, self.TABLE_SHORT, self.SET_RATE_LIMITED, f"{{ {norm} }}"]
        )

        if ok:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=norm_dir,
                simulated=False,
                verified=True,
                command=cmd,
                message=f"Removed {norm} from nftables set {target_set}.",
            )

        if self.simulate_if_unprivileged:
            self._purge_expired_simulated()
            self._simulated_sets[target_set].pop(norm, None)
            self._simulated_sets[self.SET_RATE_LIMITED].pop(norm, None)
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=norm_dir,
                simulated=True,
                verified=True,
                command=cmd,
                message=f"Removed {norm} from simulated nftables set {target_set}.",
            )

        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="remove_block",
            target=norm,
            direction=norm_dir,
            simulated=False,
            verified=False,
            command=cmd,
            error=err,
            message=f"Failed to remove {norm} from nftables: {err}",
        )

    def verify_rule(self, target: str, direction: str = "INBOUND") -> FirewallOperationResult:
        norm = validate_ip_or_cidr(target)
        norm_dir = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        target_set = self._target_set(norm_dir)

        ok, out, err = self._execute_nft(
            ["list", "set", self.TABLE_FAMILY, self.TABLE_SHORT, target_set]
        )
        if ok:
            # Match exact IP token in nftables output to avoid substring false positives
            pattern = re.compile(rf"(?<![0-9.]){re.escape(norm)}(?![0-9./])")
            found = bool(pattern.search(out))
            return FirewallOperationResult(
                success=found,
                backend_name=self.backend_name,
                operation="verify_rule",
                target=norm,
                direction=norm_dir,
                simulated=False,
                verified=found,
                message=(
                    f"Verified {norm} present in nftables set {target_set}."
                    if found
                    else f"Target {norm} not found in nftables set {target_set}."
                ),
                details={"target_set": target_set},
            )

        if self.simulate_if_unprivileged:
            self._purge_expired_simulated()
            found = norm in self._simulated_sets[target_set]
            return FirewallOperationResult(
                success=found,
                backend_name=self.backend_name,
                operation="verify_rule",
                target=norm,
                direction=norm_dir,
                simulated=True,
                verified=found,
                message=(
                    f"Verified {norm} in simulated nftables set {target_set}."
                    if found
                    else f"Target {norm} not found in simulated set {target_set}."
                ),
                details={"target_set": target_set},
            )

        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="verify_rule",
            target=norm,
            direction=norm_dir,
            simulated=False,
            verified=False,
            error=err,
            message=f"Could not verify {norm} in nftables: {err}",
            details={"target_set": target_set},
        )

    def list_managed_rules(self) -> List[ManagedRuleInfo]:
        self._purge_expired_simulated()
        rules: List[ManagedRuleInfo] = []
        now_ts = time.time()

        # Query real nftables sets if privileged
        for set_name, direction in [
            (self.SET_BLOCKED_IPV4, FirewallDirection.INBOUND),
            (self.SET_BLOCKED_OUTBOUND, FirewallDirection.OUTBOUND),
            (self.SET_RATE_LIMITED, FirewallDirection.INBOUND),
        ]:
            ok, out, _err = self._execute_nft(
                ["list", "set", self.TABLE_FAMILY, self.TABLE_SHORT, set_name]
            )
            if ok and out:
                # Parse elements like: 192.168.1.50 timeout 5m expires 4m58s
                for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+(?:/\d+)?)", out):
                    ip = m.group(1)
                    rules.append(
                        ManagedRuleInfo(
                            rule_id=f"nft_{set_name}_{ip.replace('/', '_')}",
                            target=ip,
                            direction=direction,
                            action_type="RATE_LIMIT" if set_name == self.SET_RATE_LIMITED else "BLOCK_SOURCE_IP",
                            backend=set_name,
                            simulated=False,
                        )
                    )

        if not rules and self.simulate_if_unprivileged:
            for set_name, set_dict in self._simulated_sets.items():
                direction = (
                    FirewallDirection.OUTBOUND
                    if set_name == self.SET_BLOCKED_OUTBOUND
                    else FirewallDirection.INBOUND
                )
                for ip, meta in set_dict.items():
                    rem = max(0, int(meta["expires_ts"] - now_ts))
                    rules.append(
                        ManagedRuleInfo(
                            rule_id=meta["rule_id"],
                            target=ip,
                            direction=direction,
                            action_type=meta["action_type"],
                            backend=set_name,
                            expires_at=meta["expires_at"],
                            ttl_remaining_seconds=rem,
                            reason=meta["reason"],
                            source_event_id=meta["source_event_id"],
                            created_at=meta["created_at"],
                            simulated=True,
                        )
                    )
        return rules

    def inspect_state(self) -> FirewallStateSnapshot:
        rules = self.list_managed_rules()
        caps = self.check_capabilities()
        return FirewallStateSnapshot(
            backend_name=self.backend_name,
            initialized=self.is_initialized or caps.privileged,
            simulated=caps.simulated_mode,
            managed_rules=rules,
            raw_summary=f"{len(rules)} managed rule(s) in {self.TABLE_NAME}",
        )

    def health_check(self) -> FirewallOperationResult:
        caps = self.check_capabilities()
        if caps.privileged:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="health_check",
                simulated=False,
                verified=True,
                message="nftables kernel subsystem accessible and healthy.",
            )
        if self.simulate_if_unprivileged:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="health_check",
                simulated=True,
                verified=False,
                message="nftables running in simulated mode (unprivileged user).",
            )
        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="health_check",
            simulated=False,
            verified=False,
            error="; ".join(caps.warnings),
            message="nftables health check failed.",
        )

    def emergency_flush_managed_rules(self) -> FirewallOperationResult:
        """Flush ONLY NetSentinel's dedicated table, never unrelated system rules."""
        ok, _out, err = self._execute_nft(["flush", "table", self.TABLE_FAMILY, self.TABLE_SHORT])
        for set_dict in self._simulated_sets.values():
            set_dict.clear()
        if ok:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="emergency_flush",
                simulated=False,
                verified=True,
                message=f"Flushed NetSentinel table '{self.TABLE_NAME}' (system rules untouched).",
            )
        if self.simulate_if_unprivileged:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="emergency_flush",
                simulated=True,
                verified=True,
                message=f"Simulated flush of '{self.TABLE_NAME}' completed.",
            )
        return FirewallOperationResult(
            success=False,
            backend_name=self.backend_name,
            operation="emergency_flush",
            simulated=False,
            verified=False,
            error=err,
            message=f"Failed to flush '{self.TABLE_NAME}': {err}",
        )
