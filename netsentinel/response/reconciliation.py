"""
NetSentinel - Periodic Firewall State Reconciliation
Compares desired active firewall restrictions in the database against actual
nftables / simulated firewall state and records any discrepancies.
"""

import datetime
import logging
from typing import Dict, Any, List

from netsentinel.config.config import settings
from netsentinel.database.db_service import SessionLocal
from netsentinel.database.models import BlockedTargetModel
from netsentinel.response.firewall_manager import firewall_manager
from netsentinel.response.audit_logger import audit_logger

logger = logging.getLogger("netsentinel.reconciliation")


class FirewallReconciler:
    """Periodically reconciles desired DB block state with actual firewall state."""

    def __init__(self):
        self._last_report: Dict[str, Any] = {
            "checked_at": None,
            "dry_run": settings.dry_run_mode,
            "total_active_blocks": 0,
            "in_sync": 0,
            "discrepancies": [],
            "status": "NOT_RUN",
        }

    def reconcile(self, auto_heal: bool = False) -> Dict[str, Any]:
        """
        Compares active IP blocks in DB with linux_firewall.verify_rule_exists().
        When auto_heal=True and not in dry_run_mode, missing rules are re-applied
        for remaining TTL.
        """
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        if settings.dry_run_mode:
            report = {
                "checked_at": now.isoformat(),
                "dry_run": True,
                "total_active_blocks": 0,
                "in_sync": 0,
                "discrepancies": [],
                "status": "SKIPPED_DRY_RUN",
            }
            self._last_report = report
            return report

        db = SessionLocal()
        try:
            active_blocks = (
                db.query(BlockedTargetModel)
                .filter_by(is_active=True)
                .all()
            )
            in_sync = 0
            discrepancies: List[Dict[str, Any]] = []

            for bt in active_blocks:
                if bt.target_type not in (None, "IP", "SUBNET"):
                    in_sync += 1
                    continue

                if bt.expires_at and bt.expires_at <= now:
                    continue

                check = firewall_manager.verify_rule_exists(bt.target)
                if check.get("verified"):
                    in_sync += 1
                    continue

                repaired = False
                if auto_heal and bt.expires_at:
                    rem = max(1, int((bt.expires_at - now).total_seconds()))
                    apply_res = firewall_manager.apply_ip_block(bt.target, duration_seconds=rem, dry_run=False)
                    repaired = bool(apply_res.get("success"))

                discrepancies.append({
                    "target": bt.target,
                    "action_uuid": bt.action_uuid,
                    "reason": "MISSING_IN_FIREWALL",
                    "repaired": repaired,
                    "details": check.get("details"),
                })

            if discrepancies:
                logger.warning(f"Firewall reconciliation detected {len(discrepancies)} discrepancy(ies).")
                audit_logger.log_event(
                    event_type="FIREWALL_RECONCILIATION_DRIFT",
                    details=f"Detected {len(discrepancies)} missing firewall rule(s); auto_heal={auto_heal}",
                    result="WARNING",
                    operator="SYSTEM_RECONCILER",
                )

            report = {
                "checked_at": now.isoformat(),
                "dry_run": False,
                "total_active_blocks": len(active_blocks),
                "in_sync": in_sync,
                "discrepancies": discrepancies,
                "status": "DRIFT_DETECTED" if discrepancies else "IN_SYNC",
            }
            self._last_report = report
            return report
        finally:
            db.close()

    def get_status(self) -> Dict[str, Any]:
        return self._last_report


firewall_reconciler = FirewallReconciler()
