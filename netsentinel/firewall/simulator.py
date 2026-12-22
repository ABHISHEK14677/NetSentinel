"""
NetSentinel - Simulated Firewall Adapter

Provides a deterministic, in-memory firewall adapter for unit tests and
unprivileged local development. Every operation explicitly marks
`simulated=True` so simulated state is never confused with kernel enforcement.
"""

from __future__ import annotations

import datetime
import time
from typing import Any, Dict, List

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


class SimulatorFirewallAdapter(LegacyFirewallCompatMixin, FirewallAdapter):
    """In-memory firewall simulator for testing and unprivileged environments."""

    backend_name = "simulator"

    def __init__(self) -> None:
        self.is_initialized = False
        self._rules: Dict[str, Dict[str, Any]] = {}

    def _key(self, target: str, direction: str) -> str:
        norm = validate_ip_or_cidr(target)
        d = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        return f"{d}:{norm}"

    def _purge_expired(self) -> None:
        now = time.time()
        expired = [k for k, v in self._rules.items() if v["expires_ts"] <= now]
        for k in expired:
            del self._rules[k]

    def _build_rule_preview_command(
        self, target: str, action_type: str, duration_seconds: int, direction: str
    ) -> str:
        return f"sim-fw block {direction.lower()} {target} --ttl {duration_seconds}s"

    def initialize_chains(self, dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return {
                "success": True,
                "dry_run": True,
                "simulated": True,
                "commands": ["sim-fw init"],
                "message": "Dry-run simulator firewall initialization preview generated.",
            }
        self.is_initialized = True
        return {
            "success": True,
            "simulated": True,
            "message": "Simulator firewall adapter initialized (no OS firewall rules modified).",
        }

    def check_capabilities(self) -> FirewallCapabilities:
        return FirewallCapabilities(
            backend_name=self.backend_name,
            os_platform="cross-platform",
            available=True,
            privileged=False,
            supports_expiry=True,
            supports_rate_limit=True,
            supports_outbound=True,
            supports_state_inspection=True,
            simulated_mode=True,
            warnings=["Running in simulated firewall mode; no OS firewall rules are modified."],
            details="In-memory simulator adapter active.",
        )

    def inspect_state(self) -> FirewallStateSnapshot:
        rules = self.list_managed_rules()
        return FirewallStateSnapshot(
            backend_name=self.backend_name,
            initialized=self.is_initialized,
            simulated=True,
            managed_rules=rules,
            raw_summary=f"{len(rules)} active simulated rule(s)",
        )

    def add_block(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        self._purge_expired()
        cmd = self._build_rule_preview_command(
            request.target, request.action_type, request.duration_seconds, request.direction.value
        )
        rule_id = f"sim_{request.direction.value}_{request.target.replace(':', '_').replace('/', '_')}"
        if request.dry_run:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="add_block",
                target=request.target,
                direction=request.direction.value,
                rule_id=rule_id,
                dry_run=True,
                simulated=True,
                verified=False,
                command=cmd,
                message=f"Dry-run preview: would block {request.target} ({request.direction.value}) for {request.duration_seconds}s.",
            )

        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        expires_at = now + datetime.timedelta(seconds=request.duration_seconds)
        key = self._key(request.target, request.direction.value)
        self._rules[key] = {
            "rule_id": rule_id,
            "target": request.target,
            "direction": request.direction,
            "action_type": request.action_type,
            "reason": request.reason,
            "source_event_id": request.source_event_id,
            "created_at": now,
            "expires_at": expires_at,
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
            message=f"Simulated block applied for {request.target} ({request.duration_seconds}s).",
            details={"target_set": f"sim_{request.direction.value.lower()}"},
        )

    def remove_block(
        self,
        target: str,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> FirewallOperationResult:
        self._purge_expired()
        norm = validate_ip_or_cidr(target)
        d = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        if dry_run:
            return FirewallOperationResult(
                success=True,
                backend_name=self.backend_name,
                operation="remove_block",
                target=norm,
                direction=d,
                dry_run=True,
                simulated=True,
                message=f"Dry-run preview: would remove simulated rule for {norm} ({d}).",
            )
        key = self._key(norm, d)
        removed = self._rules.pop(key, None) is not None
        return FirewallOperationResult(
            success=True,
            backend_name=self.backend_name,
            operation="remove_block",
            target=norm,
            direction=d,
            simulated=True,
            verified=True,
            message=f"Simulated rule for {norm} ({d}) {'removed' if removed else 'not present'}.",
        )

    def list_managed_rules(self) -> List[ManagedRuleInfo]:
        self._purge_expired()
        now_ts = time.time()
        out: List[ManagedRuleInfo] = []
        for item in self._rules.values():
            rem = max(0, int(item["expires_ts"] - now_ts))
            out.append(
                ManagedRuleInfo(
                    rule_id=item["rule_id"],
                    target=item["target"],
                    direction=item["direction"],
                    action_type=item["action_type"],
                    backend=self.backend_name,
                    expires_at=item["expires_at"],
                    ttl_remaining_seconds=rem,
                    reason=item["reason"],
                    source_event_id=item["source_event_id"],
                    created_at=item["created_at"],
                    simulated=True,
                )
            )
        return out

    def verify_rule(self, target: str, direction: str = "INBOUND") -> FirewallOperationResult:
        self._purge_expired()
        norm = validate_ip_or_cidr(target)
        d = "OUTBOUND" if str(direction).upper() == "OUTBOUND" else "INBOUND"
        key = self._key(norm, d)
        present = key in self._rules
        return FirewallOperationResult(
            success=present,
            backend_name=self.backend_name,
            operation="verify_rule",
            target=norm,
            direction=d,
            simulated=True,
            verified=present,
            message=f"Simulated rule for {norm} ({d}) {'is active' if present else 'not found'}.",
            details={"target_set": f"sim_{d.lower()}"},
        )

    def health_check(self) -> FirewallOperationResult:
        return FirewallOperationResult(
            success=True,
            backend_name=self.backend_name,
            operation="health_check",
            simulated=True,
            verified=True,
            message="Simulator firewall adapter healthy.",
        )

    def emergency_flush_managed_rules(self) -> FirewallOperationResult:
        count = len(self._rules)
        self._rules.clear()
        return FirewallOperationResult(
            success=True,
            backend_name=self.backend_name,
            operation="emergency_flush",
            simulated=True,
            verified=True,
            message=f"Cleared {count} simulated firewall rule(s).",
        )
