"""
NetSentinel - Cross-Platform Firewall Adapter Interface & Typed Models

Defines the platform-independent contract for firewall enforcement, state
inspection, rule verification, expiry/rollback, and health checks.
"""

from __future__ import annotations

import datetime
import ipaddress
import time
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class FirewallDirection(str, Enum):
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"


def validate_ip_or_cidr(target: str) -> str:
    """Validate an IPv4/IPv6 address or CIDR network and return normalized string."""
    clean = (target or "").strip()
    if not clean:
        raise ValueError("Firewall target cannot be empty.")
    net = ipaddress.ip_network(clean, strict=False)
    # Preserve bare IP format when a single host was passed without mask
    if "/" not in clean:
        return str(ipaddress.ip_address(clean))
    return str(net)


class FirewallCapabilities(BaseModel):
    backend_name: str
    os_platform: str
    available: bool
    privileged: bool
    supports_expiry: bool = True
    supports_rate_limit: bool = False
    supports_outbound: bool = True
    supports_state_inspection: bool = True
    simulated_mode: bool = False
    binary_path: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)
    details: str = ""


class FirewallRuleRequest(BaseModel):
    target: str
    direction: FirewallDirection = FirewallDirection.INBOUND
    duration_seconds: int = Field(default=300, ge=1, le=86400)
    action_type: str = "BLOCK_SOURCE_IP"
    reason: str = "NetSentinel policy enforcement"
    source_event_id: Optional[str] = None
    operator: str = "SYSTEM"
    dry_run: bool = False

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        return validate_ip_or_cidr(value)

    @field_validator("direction", mode="before")
    @classmethod
    def _normalize_direction(cls, value: Any) -> FirewallDirection:
        if isinstance(value, FirewallDirection):
            return value
        s = str(value or "INBOUND").strip().upper()
        if s in ("OUT", "OUTBOUND"):
            return FirewallDirection.OUTBOUND
        return FirewallDirection.INBOUND


class ManagedRuleInfo(BaseModel):
    rule_id: str
    target: str
    direction: FirewallDirection = FirewallDirection.INBOUND
    action_type: str = "BLOCK_SOURCE_IP"
    backend: str
    expires_at: Optional[datetime.datetime] = None
    ttl_remaining_seconds: Optional[int] = None
    reason: str = ""
    source_event_id: Optional[str] = None
    created_at: Optional[datetime.datetime] = None
    simulated: bool = False


class FirewallStateSnapshot(BaseModel):
    backend_name: str
    initialized: bool
    simulated: bool = False
    managed_rules: List[ManagedRuleInfo] = Field(default_factory=list)
    raw_summary: str = ""
    checked_at: datetime.datetime = Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    )


class FirewallOperationResult(BaseModel):
    success: bool
    backend_name: str
    operation: str
    target: Optional[str] = None
    direction: Optional[str] = None
    rule_id: Optional[str] = None
    dry_run: bool = False
    simulated: bool = False
    verified: bool = False
    message: str = ""
    error: Optional[str] = None
    command: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class FirewallAdapter(ABC):
    """Abstract base class for OS-specific and simulated firewall adapters."""

    backend_name: str = "abstract"

    @abstractmethod
    def check_capabilities(self) -> FirewallCapabilities:
        """Inspect OS tools, privileges, and supported firewall capabilities."""

    @abstractmethod
    def inspect_state(self) -> FirewallStateSnapshot:
        """Inspect current application-managed firewall state."""

    @abstractmethod
    def add_block(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        """Add or update a scoped, application-managed block rule."""

    @abstractmethod
    def remove_block(
        self,
        target: str,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> FirewallOperationResult:
        """Remove an application-managed block rule for target."""

    @abstractmethod
    def list_managed_rules(self) -> List[ManagedRuleInfo]:
        """List active application-managed rules."""

    @abstractmethod
    def verify_rule(self, target: str, direction: str = "INBOUND") -> FirewallOperationResult:
        """Verify whether an active rule for target exists in the actual firewall state."""

    def restore_rule(self, request: FirewallRuleRequest) -> FirewallOperationResult:
        """Restore a missing rule during reconciliation."""
        return self.add_block(request)

    @abstractmethod
    def health_check(self) -> FirewallOperationResult:
        """Verify firewall subsystem health without altering rules."""

    @abstractmethod
    def emergency_flush_managed_rules(self) -> FirewallOperationResult:
        """Remove all NetSentinel-managed rules without touching unrelated OS rules."""


class LegacyFirewallCompatMixin:
    """
    Preserves backward-compatible method signatures and dict return payloads
    for existing response_engine, rollback_manager, reconciliation, and tests.
    """

    def format_proposed_rule(
        self,
        target: str,
        action_type: str,
        duration_seconds: int,
        direction: str = "INBOUND",
    ) -> Dict[str, Any]:
        is_outbound = action_type in ("RESTRICT_OUTBOUND", "BLOCK_MALICIOUS_DEST") or str(direction).upper() == "OUTBOUND"
        norm_dir = "OUTBOUND" if is_outbound else "INBOUND"
        cmd = self._build_rule_preview_command(target, action_type, duration_seconds, norm_dir)  # type: ignore[attr-defined]
        if is_outbound:
            scope = f"Blocks all outbound traffic to {target} for {duration_seconds}s"
        elif action_type == "RATE_LIMIT":
            scope = f"Applies rate-limit / connection restriction for {target} for {duration_seconds}s"
        else:
            scope = f"Blocks all incoming traffic from {target} across all protocols for {duration_seconds}s"
        return {
            "target": target,
            "action_type": action_type,
            "duration_seconds": duration_seconds,
            "direction": norm_dir,
            "nftables_command": cmd,
            "windows_command": cmd,
            "command": cmd,
            "scope_description": scope,
        }

    def apply_temporary_block(
        self,
        ip_address: str,
        duration_seconds: int = 300,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        action_type = "RESTRICT_OUTBOUND" if str(direction).upper() == "OUTBOUND" else "BLOCK_SOURCE_IP"
        req = FirewallRuleRequest(
            target=ip_address,
            direction=direction,
            duration_seconds=max(1, int(duration_seconds)),
            action_type=action_type,
            dry_run=dry_run,
        )
        res = self.add_block(req)  # type: ignore[attr-defined]
        payload: Dict[str, Any] = {
            "success": res.success,
            "dry_run": res.dry_run,
            "simulated": res.simulated,
            "verified": res.verified,
            "target": res.target,
            "direction": res.direction,
            "rule_id": res.rule_id,
            "duration_seconds": req.duration_seconds,
            "command": res.command,
            "message": res.message,
            "error": res.error,
        }
        payload.update(res.details)
        return payload

    def apply_ip_block(
        self,
        ip_address: str,
        duration_seconds: int = 300,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        return self.apply_temporary_block(
            ip_address=ip_address,
            duration_seconds=duration_seconds,
            direction="INBOUND",
            dry_run=dry_run,
        )

    def remove_rule(
        self,
        ip_address: str,
        direction: str = "INBOUND",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        res = self.remove_block(ip_address, direction=direction, dry_run=dry_run)  # type: ignore[attr-defined]
        return {
            "success": res.success,
            "dry_run": res.dry_run,
            "simulated": res.simulated,
            "target": res.target,
            "direction": res.direction,
            "message": res.message,
            "error": res.error,
        }

    def verify_rule_exists(self, ip_address: str, direction: str = "INBOUND") -> Dict[str, Any]:
        res = self.verify_rule(ip_address, direction=direction)  # type: ignore[attr-defined]
        return {
            "verified": res.verified,
            "simulated": res.simulated,
            "target": res.target,
            "direction": res.direction,
            "target_set": res.details.get("target_set", self.backend_name),  # type: ignore[attr-defined]
            "details": res.message,
        }

    def list_active_rules(self) -> Dict[str, Any]:
        rules = self.list_managed_rules()  # type: ignore[attr-defined]
        now = time.time()
        formatted = []
        for r in rules:
            rem = r.ttl_remaining_seconds
            if rem is None and r.expires_at is not None:
                rem = max(0, int((r.expires_at - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).total_seconds()))
            formatted.append({
                "rule_id": r.rule_id,
                "target": r.target,
                "direction": r.direction.value,
                "set": r.backend,
                "ttl_remaining_seconds": rem or 0,
                "simulated": r.simulated,
                "reason": r.reason,
                "checked_at": now,
            })
        return {
            "backend": self.backend_name,  # type: ignore[attr-defined]
            "rules": formatted,
            "count": len(formatted),
        }

    def emergency_flush_netsentinel_table(self) -> Dict[str, Any]:
        res = self.emergency_flush_managed_rules()  # type: ignore[attr-defined]
        return {
            "success": res.success,
            "simulated": res.simulated,
            "message": res.message,
            "error": res.error,
        }
