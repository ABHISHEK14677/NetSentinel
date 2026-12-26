"""
NetSentinel - Cross-Platform Command-Line Interface

Uses the shared `netsentinel` application core, policy engine, database,
audit ledger, and OS-specific firewall adapters, or an authenticated
HTTP API client when `--api-url` / `NETSENTINEL_API_URL` is configured.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from typing import Any, Dict, Optional

import click
import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netsentinel.api.health import get_system_health
from netsentinel.config.app_paths import ensure_runtime_dirs
from netsentinel.config.config import ProtectionMode, settings
from netsentinel.database.db_service import SessionLocal, init_db
from netsentinel.database.models import (
    ApprovalRequestModel,
    AuditLogEntryModel,
    BlockedTargetModel,
    ResponseActionModel,
)
from netsentinel.firewall.factory import firewall_adapter, get_firewall_backend_name
from netsentinel.response.audit_logger import audit_logger
from netsentinel.response.rollback_manager import rollback_manager
from netsentinel.threat_engine.correlator import threat_correlator

console = Console()


def _init_runtime() -> None:
    ensure_runtime_dirs()
    init_db()


def _emit_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, default=str))


def _remote_request(
    ctx: click.Context,
    method: str,
    path: str,
    json_body: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Execute an authenticated remote API request if --api-url is configured."""
    obj = ctx.obj or {}
    api_url: Optional[str] = obj.get("api_url")
    if not api_url:
        return None
    api_key: Optional[str] = obj.get("api_key")
    headers: Dict[str, str] = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
        headers["X-API-Key"] = api_key
    url = f"{api_url.rstrip('/')}{path}"
    try:
        resp = httpx.request(method, url, json=json_body, headers=headers, timeout=10.0)
        resp.raise_for_status()
        return resp.json()
    except httpx.HTTPStatusError as exc:
        raise click.ClickException(
            f"Remote API error ({exc.response.status_code}) on {method} {url}: {exc.response.text}"
        ) from exc
    except httpx.HTTPError as exc:
        raise click.ClickException(f"Cannot reach NetSentinel API at {url}: {exc}") from exc


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--api-url",
    envvar="NETSENTINEL_API_URL",
    default=None,
    help="Operate against a remote NetSentinel API URL (e.g. http://127.0.0.1:8000).",
)
@click.option(
    "--api-key",
    envvar="NETSENTINEL_API_KEY",
    default=None,
    help="Bearer token or API key for remote NetSentinel API authentication.",
)
@click.pass_context
def cli(ctx: click.Context, api_url: Optional[str], api_key: Optional[str]) -> None:
    """NetSentinel — Cross-Platform NIDS/NIPS & Automated Response CLI."""
    ctx.ensure_object(dict)
    ctx.obj["api_url"] = api_url
    ctx.obj["api_key"] = api_key


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def version(as_json: bool) -> None:
    """Show NetSentinel version and platform information."""
    payload = {
        "app": settings.app_name,
        "version": settings.version,
        "python": platform.python_version(),
        "os": platform.system(),
        "arch": platform.machine(),
        "platform": platform.platform(),
        "firewall_backend": get_firewall_backend_name(),
    }
    if as_json:
        _emit_json(payload)
        return
    console.print(
        f"[bold cyan]{settings.app_name}[/bold cyan] v{settings.version} "
        f"(Python {payload['python']}, {payload['os']}/{payload['arch']}, "
        f"backend: {payload['firewall_backend']})"
    )


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
@click.pass_context
def status(ctx: click.Context, as_json: bool) -> None:
    """Show current protection mode, firewall state, and operational counts."""
    remote = _remote_request(ctx, "GET", "/api/status")
    if remote is not None:
        if as_json:
            _emit_json(remote)
            return
        console.print_json(data=remote)
        return

    _init_runtime()
    caps = firewall_adapter.check_capabilities()
    db = SessionLocal()
    try:
        active_blocks = db.query(BlockedTargetModel).filter_by(is_active=True).count()
        pending_approvals = db.query(ApprovalRequestModel).filter_by(status="PENDING").count()
        response_actions = db.query(ResponseActionModel).count()
        audit_entries = db.query(AuditLogEntryModel).count()
    finally:
        db.close()

    payload = {
        "app": settings.app_name,
        "version": settings.version,
        "protection_mode": settings.protection_mode.value,
        "dry_run_mode": settings.dry_run_mode,
        "firewall_modification_enabled": settings.firewall_modification_enabled,
        "emergency_stop_active": settings.emergency_stop_active,
        "firewall_backend": caps.backend_name,
        "firewall_privileged": caps.privileged,
        "firewall_simulated": caps.simulated_mode,
        "active_blocks": active_blocks,
        "pending_approvals": pending_approvals,
        "active_incidents": len(threat_correlator.active_incidents),
        "response_actions": response_actions,
        "audit_entries": audit_entries,
    }
    if as_json:
        _emit_json(payload)
        return

    table = Table(title="NetSentinel Operational Status", show_header=False)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    for k, v in payload.items():
        table.add_row(k, str(v))
    console.print(table)


@cli.command()
@click.option("--foreground", is_flag=True, help="Run the server in the foreground instead of the background service.")
@click.option("--host", default=None, help="Bind host address for foreground mode.")
@click.option("--port", default=None, type=int, help="Bind TCP port for foreground mode.")
@click.option("--open-browser", is_flag=True, default=False, help="Open the local dashboard in the default browser.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON (background mode).")
@click.pass_context
def start(
    ctx: click.Context,
    foreground: bool,
    host: Optional[str],
    port: Optional[int],
    open_browser: bool,
    as_json: bool,
) -> None:
    """Start NetSentinel (background service by default, or foreground with --foreground)."""
    if foreground:
        ctx.invoke(serve, host=host, port=port, open_browser=open_browser, reload=False)
        return
    ctx.invoke(service_start, as_json=as_json)


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
@click.pass_context
def stop(ctx: click.Context, as_json: bool) -> None:
    """Gracefully stop the NetSentinel background service."""
    ctx.invoke(service_stop, as_json=as_json)


@cli.command()
@click.option("--host", default=None, help="Host address of the running dashboard (default: 127.0.0.1).")
@click.option("--port", default=None, type=int, help="TCP port of the running dashboard (default: 8000).")
def dashboard(host: Optional[str], port: Optional[int]) -> None:
    """Open the NetSentinel web dashboard in the default browser."""
    import webbrowser
    from netsentinel.service.lan_access import resolve_server_config

    try:
        cfg = resolve_server_config(cli_host=host, cli_port=port, default_host="127.0.0.1")
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    open_host = "127.0.0.1" if cfg["host"] in ("0.0.0.0", "::", "") else cfg["host"]
    scheme = "https" if (settings.ssl_certfile and settings.ssl_keyfile) else "http"
    url = f"{scheme}://{open_host}:{cfg['port']}"
    console.print(f"[cyan]Opening NetSentinel Dashboard:[/cyan] {url}")
    webbrowser.open(url)


@cli.command()
@click.option("--host", default=None, help="Bind host address (env: HOST / NETSENTINEL_HOST; default: 0.0.0.0).")
@click.option("--port", default=None, type=int, help="Bind TCP port 1-65535 (env: PORT / NETSENTINEL_PORT; default: 8000).")
@click.option("--open-browser", is_flag=True, default=False, help="Open the local dashboard in the default browser.")
@click.option("--reload", is_flag=True, help="Enable auto-reload for development.")
def serve(host: Optional[str], port: Optional[int], open_browser: bool, reload: bool) -> None:
    """Start the NetSentinel FastAPI server and web dashboard."""
    import threading
    import webbrowser
    import uvicorn
    from netsentinel.service.lan_access import (
        check_port_available,
        format_startup_banner,
        resolve_server_config,
    )

    try:
        cfg = resolve_server_config(cli_host=host, cli_port=port)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    bind_host = cfg["host"]
    bind_port = cfg["port"]

    try:
        check_port_available(bind_host, bind_port)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc

    scheme = "https" if (settings.ssl_certfile and settings.ssl_keyfile) else "http"
    click.echo(format_startup_banner(bind_host, bind_port, scheme=scheme))

    should_open = open_browser or os.getenv("NETSENTINEL_OPEN_BROWSER", "").strip().lower() in ("1", "true", "yes", "on")
    if should_open:
        local_url = f"{scheme}://127.0.0.1:{bind_port}"
        threading.Timer(1.5, lambda: webbrowser.open(local_url)).start()

    uvicorn_kwargs: Dict[str, Any] = {"host": bind_host, "port": bind_port, "reload": reload}
    if settings.ssl_certfile and settings.ssl_keyfile:
        uvicorn_kwargs["ssl_certfile"] = settings.ssl_certfile
        uvicorn_kwargs["ssl_keyfile"] = settings.ssl_keyfile
    try:
        uvicorn.run("netsentinel.main:app", **uvicorn_kwargs)
    except KeyboardInterrupt:
        click.echo("\nNetSentinel Server stopped.")


@cli.command()
@click.option("--host", default=None, help="Bind host address (env: HOST / NETSENTINEL_HOST; default: 0.0.0.0).")
@click.option("--port", default=None, type=int, help="Preferred TCP port (env: PORT / NETSENTINEL_PORT; default: 8000).")
def ui(host: Optional[str], port: Optional[int]) -> None:
    """Launch NetSentinel as a local desktop software window with its HTML dashboard."""
    from netsentinel.desktop.app import main as desktop_main
    from netsentinel.service.lan_access import resolve_server_config

    try:
        cfg = resolve_server_config(cli_host=host, cli_port=port)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    sys.argv = ["netsentinel-ui", "--host", cfg["host"], "--port", str(cfg["port"])]
    desktop_main()


# ── Mode Commands ─────────────────────────────────────────────────────────────


@cli.group()
def mode() -> None:
    """Inspect or change the active protection mode."""


@mode.command("show")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def mode_show(as_json: bool) -> None:
    """Show the current protection mode and enforcement flags."""
    payload = {
        "protection_mode": settings.protection_mode.value,
        "dry_run_mode": settings.dry_run_mode,
        "firewall_modification_enabled": settings.firewall_modification_enabled,
        "automatic_temporary_blocking_enabled": settings.automatic_temporary_blocking_enabled,
        "automatic_permanent_blocking_enabled": settings.automatic_permanent_blocking_enabled,
        "emergency_stop_active": settings.emergency_stop_active,
    }
    if as_json:
        _emit_json(payload)
        return
    console.print(Panel.fit(
        f"Mode: [bold]{payload['protection_mode']}[/bold]\n"
        f"Dry-Run: {payload['dry_run_mode']}\n"
        f"Firewall Modification: {payload['firewall_modification_enabled']}\n"
        f"Emergency Stop: {payload['emergency_stop_active']}",
        title="Protection Policy",
    ))


@mode.command("set")
@click.argument(
    "new_mode",
    type=click.Choice([m.value for m in ProtectionMode], case_sensitive=False),
)
@click.option("--operator", default="CLI_OPERATOR", show_default=True, help="Operator identity for audit log.")
@click.option("--yes", is_flag=True, help="Confirm mode change without interactive prompt.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
@click.pass_context
def mode_set(ctx: click.Context, new_mode: str, operator: str, yes: bool, as_json: bool) -> None:
    """Change the active protection mode (audited)."""
    target_mode = ProtectionMode(new_mode.upper())
    if target_mode == ProtectionMode.MODE_D and not yes:
        if not click.confirm(f"Enable {target_mode.value} (active blocking)?", default=False):
            raise click.Abort()

    remote = _remote_request(
        ctx, "POST", "/api/protection-mode", json_body={"mode": target_mode.value, "operator": operator}
    )
    if remote is not None:
        if as_json:
            _emit_json(remote)
            return
        console.print(f"[green]Remote protection mode updated:[/green] [bold]{target_mode.value}[/bold]")
        return

    _init_runtime()
    prev = settings.protection_mode.value
    settings.protection_mode = target_mode
    audit_logger.log_event(
        event_type="PROTECTION_MODE_CHANGED",
        details=f"CLI changed mode from {prev} to {target_mode.value}",
        result="SUCCESS",
        operator=operator,
    )
    payload = {"previous_mode": prev, "current_mode": target_mode.value, "operator": operator}
    if as_json:
        _emit_json(payload)
        return
    console.print(f"[green]Protection mode updated:[/green] {prev} -> [bold]{target_mode.value}[/bold]")


# ── Threat Commands ───────────────────────────────────────────────────────────


@cli.group()
def threats() -> None:
    """Inspect or ingest threat events."""


@threats.command("list")
@click.option("--limit", default=20, show_default=True, type=int, help="Maximum events to display.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def threats_list(limit: int, as_json: bool) -> None:
    """List recent threat incidents and response actions."""
    _init_runtime()
    db = SessionLocal()
    try:
        rows = (
            db.query(ResponseActionModel)
            .order_by(ResponseActionModel.created_at.desc())
            .limit(max(1, limit))
            .all()
        )
        items = [
            {
                "id": r.id,
                "action_uuid": r.action_uuid,
                "source_ip": r.target,
                "category": r.threat_category,
                "action_type": r.action_type,
                "risk_score": r.risk_score,
                "status": r.execution_status,
                "timestamp": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    finally:
        db.close()

    if as_json:
        _emit_json({"count": len(items), "threats": items})
        return

    table = Table(title=f"Recent Threat Events ({len(items)})")
    table.add_column("ID", style="dim")
    table.add_column("Source IP", style="cyan")
    table.add_column("Category")
    table.add_column("Score", justify="right")
    table.add_column("Status")
    table.add_column("Timestamp")
    for it in items:
        table.add_row(
            str(it["id"]),
            str(it["source_ip"]),
            str(it["category"]),
            str(it["risk_score"]),
            str(it["status"]),
            str(it["timestamp"] or ""),
        )
    console.print(table)


@threats.command("ingest")
@click.option("--source-ip", required=True, help="Source IP address of the event.")
@click.option("--category", default="PORT_SCAN", show_default=True, help="Threat category.")
@click.option("--severity", default=65, show_default=True, type=int, help="Signature severity (0-100).")
@click.option("--description", default="CLI ingested threat event", show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
@click.pass_context
def threats_ingest(
    ctx: click.Context,
    source_ip: str,
    category: str,
    severity: int,
    description: str,
    as_json: bool,
) -> None:
    """Ingest a threat event through the shared detector and policy engine."""
    remote = _remote_request(
        ctx,
        "POST",
        "/api/threats/ingest",
        json_body={
            "source_ip": source_ip,
            "category": category.upper(),
            "signature_severity": severity,
            "description": description,
        },
    )
    if remote is not None:
        if as_json:
            _emit_json(remote)
            return
        console.print(f"[cyan]Remote threat ingested[/cyan] for {source_ip}: {remote}")
        return

    _init_runtime()
    from netsentinel.response.response_engine import response_engine
    from netsentinel.threat_engine.detector import ThreatCategory, threat_detector

    valid_categories = sorted(
        v for k, v in vars(ThreatCategory).items() if not k.startswith("_") and isinstance(v, str)
    )
    cat_val = category.upper()
    if cat_val not in valid_categories:
        raise click.ClickException(
            f"Unknown category '{category}'. Valid: {valid_categories}"
        )

    evaluation = threat_detector.process_event(
        {
            "src_ip": source_ip,
            "category": cat_val,
            "ids_severity": float(severity),
            "description": description,
        }
    )
    decision = response_engine.process_threat(evaluation)
    payload = {
        "incident_id": evaluation.get("incident_id"),
        "source_ip": source_ip,
        "category": cat_val,
        "risk_score": evaluation.get("risk_score"),
        "decision": decision,
    }
    if as_json:
        _emit_json(payload)
        return
    console.print(
        f"[cyan]Processed incident[/cyan] for {source_ip} "
        f"(score={payload['risk_score']}): {decision.get('status')}"
    )


@threats.command("analyze-phishing")
@click.option("--sender", default="", help="Email sender address.")
@click.option("--reply-to", default=None, help="Reply-To address.")
@click.option("--subject", default="", help="Email subject line.")
@click.option("--body", default="", help="Email body text.")
@click.option("--url", "urls", multiple=True, help="URL(s) found in the message.")
@click.option("--source-ip", default="0.0.0.0", show_default=True, help="Originating IP if available.")
@click.option("--spf-fail", is_flag=True, help="Mark SPF authentication as failed.")
@click.option("--dkim-fail", is_flag=True, help="Mark DKIM verification as failed.")
@click.option("--dmarc-fail", is_flag=True, help="Mark DMARC policy as failed.")
@click.option("--ingest", is_flag=True, help="Also ingest non-zero risk results into the policy engine.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def threats_analyze_phishing(
    sender: str,
    reply_to: Optional[str],
    subject: str,
    body: str,
    urls: tuple[str, ...],
    source_ip: str,
    spf_fail: bool,
    dkim_fail: bool,
    dmarc_fail: bool,
    ingest: bool,
    as_json: bool,
) -> None:
    """Analyze an email for phishing indicators (SPF/DKIM/DMARC, lures, URLs)."""
    from netsentinel.threat_engine.phishing_analyzer import PhishingEmailRequest, phishing_analyzer

    req = PhishingEmailRequest(
        sender=sender,
        reply_to=reply_to,
        subject=subject,
        body=body,
        urls=list(urls),
        spf_pass=False if spf_fail else None,
        dkim_pass=False if dkim_fail else None,
        dmarc_pass=False if dmarc_fail else None,
        source_ip=source_ip,
        ingest=ingest,
    )
    res = phishing_analyzer.analyze_email(req)
    payload: Dict[str, Any] = {"analysis": res.model_dump()}

    if ingest and res.risk_score > 0:
        _init_runtime()
        from netsentinel.response.response_engine import response_engine
        from netsentinel.threat_engine.detector import threat_detector

        ev = threat_detector.process_event(
            {
                "src_ip": source_ip,
                "category": res.recommended_category,
                "ids_severity": res.risk_score,
                "confidence": res.confidence,
                "domain": res.extracted_domains[0] if res.extracted_domains else None,
                "description": "; ".join(res.indicators),
            }
        )
        payload["threat_evaluation"] = ev
        payload["response_result"] = response_engine.process_threat(ev)

    if as_json:
        _emit_json(payload)
        return
    console.print(
        f"Phishing Verdict: [bold]{res.verdict}[/bold] (score={res.risk_score}, confidence={res.confidence})"
    )
    for ind in res.indicators:
        console.print(f"  - {ind}")


# ── Block Commands ────────────────────────────────────────────────────────────


@cli.group()
def blocks() -> None:
    """List, inspect, or roll back firewall blocks."""


@blocks.command("list")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def blocks_list(as_json: bool) -> None:
    """List active blocked targets in database and managed firewall rules."""
    _init_runtime()
    db = SessionLocal()
    try:
        rows = db.query(BlockedTargetModel).filter_by(is_active=True).all()
        db_blocks = [
            {
                "target": r.target,
                "target_type": r.target_type,
                "reason": r.reason,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            }
            for r in rows
        ]
    finally:
        db.close()

    fw_rules = [r.model_dump() for r in firewall_adapter.list_managed_rules()]
    payload = {"database_blocks": db_blocks, "firewall_rules": fw_rules}
    if as_json:
        _emit_json(payload)
        return

    table = Table(title=f"Active Blocks (DB: {len(db_blocks)}, Firewall: {len(fw_rules)})")
    table.add_column("Target", style="cyan")
    table.add_column("Type")
    table.add_column("Reason")
    table.add_column("Expires At")
    for b in db_blocks:
        table.add_row(str(b["target"]), str(b["target_type"]), str(b["reason"]), str(b["expires_at"] or "never"))
    console.print(table)


@blocks.command("inspect")
@click.argument("target")
@click.option("--direction", default="INBOUND", type=click.Choice(["INBOUND", "OUTBOUND"], case_sensitive=False))
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def blocks_inspect(target: str, direction: str, as_json: bool) -> None:
    """Inspect database block record and verify live firewall rule state for TARGET."""
    _init_runtime()
    try:
        fw_res = firewall_adapter.verify_rule(target, direction=direction.upper())
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    db = SessionLocal()
    try:
        rec = db.query(BlockedTargetModel).filter_by(target=target, is_active=True).first()
        db_info = (
            {
                "is_active": rec.is_active,
                "reason": rec.reason,
                "expires_at": rec.expires_at.isoformat() if rec.expires_at else None,
            }
            if rec
            else None
        )
    finally:
        db.close()

    payload = {"target": target, "database": db_info, "firewall": fw_res.model_dump()}
    if as_json:
        _emit_json(payload)
        return
    console.print_json(data=payload)


@blocks.command("rollback")
@click.argument("target")
@click.option("--operator", default="CLI_OPERATOR", show_default=True)
@click.option("--yes", is_flag=True, help="Confirm rollback without interactive prompt.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def blocks_rollback(target: str, operator: str, yes: bool, as_json: bool) -> None:
    """Roll back active firewall block(s) for TARGET."""
    _init_runtime()
    if not yes:
        if not click.confirm(f"Roll back active block(s) for {target}?", default=False):
            raise click.Abort()
    res = rollback_manager.rollback_target(target, operator=operator)
    if as_json:
        _emit_json(res)
    else:
        console.print(f"[green]Rollback result for {target}:[/green] {res}")


# ── Approvals & Audit ─────────────────────────────────────────────────────────


@cli.group()
def approvals() -> None:
    """Inspect Mode B operator approval requests."""


@approvals.command("list")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def approvals_list(as_json: bool) -> None:
    """List pending operator approval requests."""
    _init_runtime()
    db = SessionLocal()
    try:
        rows = db.query(ApprovalRequestModel).filter_by(status="PENDING").all()
        items = [
            {
                "id": r.id,
                "request_uuid": r.request_uuid,
                "target": r.target,
                "action_type": r.action_type,
                "risk_score": r.risk_score,
                "severity": r.severity,
                "status": r.status,
            }
            for r in rows
        ]
    finally:
        db.close()

    if as_json:
        _emit_json({"count": len(items), "approvals": items})
        return
    table = Table(title=f"Pending Operator Approvals ({len(items)})")
    table.add_column("UUID")
    table.add_column("Target", style="cyan")
    table.add_column("Action")
    table.add_column("Risk", justify="right")
    for it in items:
        table.add_row(str(it["request_uuid"]), str(it["target"]), str(it["action_type"]), str(it["risk_score"]))
    console.print(table)


@cli.group()
def audit() -> None:
    """Inspect and verify the tamper-evident audit ledger."""


@audit.command("verify")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def audit_verify(as_json: bool) -> None:
    """Verify SHA-256 / HMAC integrity of the audit log chain."""
    _init_runtime()
    result = audit_logger.verify_chain_integrity()
    valid = bool(result.get("valid", False))
    if as_json:
        _emit_json(result)
    else:
        if valid:
            console.print(f"[green]Audit chain VERIFIED[/green] ({result.get('entries_checked', 0)} entries).")
        else:
            console.print(f"[bold red]Audit chain TAMPERED or INVALID:[/bold red] {result}")
    if not valid:
        sys.exit(2)


# ── Health & Doctor ───────────────────────────────────────────────────────────


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
@click.pass_context
def health(ctx: click.Context, as_json: bool) -> None:
    """Check system resource health and firewall adapter status."""
    remote = _remote_request(ctx, "GET", "/health")
    if remote is not None:
        if as_json:
            _emit_json(remote)
        else:
            console.print_json(data=remote)
        return

    sys_health = get_system_health()
    fw_health = firewall_adapter.health_check().model_dump()
    payload = {"system": sys_health, "firewall": fw_health}
    if as_json:
        _emit_json(payload)
    else:
        console.print(f"System Health: [bold]{sys_health.get('health_status', 'UNKNOWN')}[/bold]")
        console.print(f"Firewall ({fw_health['backend_name']}): {fw_health['message']}")
    if not fw_health.get("success", False):
        sys.exit(2)


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def doctor(as_json: bool) -> None:
    """Run cross-platform diagnostics (Python, OS, firewall, DB, audit chain)."""
    _init_runtime()
    caps = firewall_adapter.check_capabilities()
    audit_res = audit_logger.verify_chain_integrity()
    db_ok = True
    db_err: Optional[str] = None
    try:
        db = SessionLocal()
        db.query(BlockedTargetModel).count()
        db.close()
    except Exception as exc:
        db_ok = False
        db_err = str(exc)

    report = {
        "os": platform.system(),
        "arch": platform.machine(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "protection_mode": settings.protection_mode.value,
        "dry_run_mode": settings.dry_run_mode,
        "database_ok": db_ok,
        "database_error": db_err,
        "audit_chain_valid": bool(audit_res.get("valid", False)),
        "firewall": caps.model_dump(),
    }
    if as_json:
        _emit_json(report)
    else:
        table = Table(title="NetSentinel Doctor Diagnostics", show_header=False)
        table.add_column("Check", style="bold cyan")
        table.add_column("Result")
        table.add_row("OS / Platform", f"{report['os']} {report['arch']} ({report['platform']})")
        table.add_row("Python", report["python_version"])
        table.add_row("Database", "OK" if db_ok else f"FAILED: {db_err}")
        table.add_row("Audit Chain", "VALID" if report["audit_chain_valid"] else "INVALID")
        table.add_row("Firewall Backend", caps.backend_name)
        table.add_row("Firewall Available", str(caps.available))
        table.add_row("Firewall Privileged", str(caps.privileged))
        table.add_row("Simulated Mode", str(caps.simulated_mode))
        for w in caps.warnings:
            table.add_row("Warning", f"[yellow]{w}[/yellow]")
        console.print(table)

    if not db_ok or not report["audit_chain_valid"]:
        sys.exit(2)


# ── Update Commands (GitHub Releases) ─────────────────────────────────────────


@cli.group()
def update() -> None:
    """Check for or stage NetSentinel updates from GitHub Releases."""


@update.command("check")
@click.option("--manifest-url", default=None, help="Override update manifest URL.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def update_check(manifest_url: Optional[str], as_json: bool) -> None:
    """Check GitHub Releases for a newer NetSentinel version."""
    from netsentinel.desktop.updater import check_for_updates

    result = check_for_updates(manifest_url=manifest_url)
    if as_json:
        _emit_json(result)
        return
    if not result.get("checked"):
        console.print(f"[yellow]Update check skipped/failed:[/yellow] {result.get('error') or result.get('message')}")
        return
    if result.get("update_available"):
        console.print(
            f"[green]Update available:[/green] v{result['latest_version']} "
            f"(current: v{result['current_version']})\n"
            f"Download: {result.get('download_url')}"
        )
    else:
        console.print(f"[cyan]NetSentinel is up to date[/cyan] (v{result['current_version']}).")


@update.command("stage")
@click.option("--manifest-url", default=None, help="Override update manifest URL.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def update_stage(manifest_url: Optional[str], as_json: bool) -> None:
    """Download and SHA-256 verify the latest release artifact."""
    from netsentinel.desktop.updater import check_for_updates, download_and_stage_update

    info = check_for_updates(manifest_url=manifest_url)
    if not info.get("checked") or not info.get("update_available"):
        if as_json:
            _emit_json({"staged": False, "check": info})
        else:
            console.print("No newer update available to stage.")
        return

    dl_url = info.get("download_url", "")
    sha = info.get("sha256", "")
    if not dl_url or not sha:
        raise click.ClickException("Release manifest is missing download_url or sha256 for this platform.")

    staged = download_and_stage_update(dl_url, sha)
    payload = {"check": info, "stage": staged}
    if as_json:
        _emit_json(payload)
        return
    if staged.get("success"):
        console.print(f"[green]Verified & staged update:[/green] {staged['staged_path']}")
    else:
        raise click.ClickException(staged.get("error", "Failed to stage update."))


# ── Settings & Local Retention Commands ───────────────────────────────────────


@cli.group()
def settings_cmd() -> None:
    """Inspect local storage retention and clear history/logs."""


@settings_cmd.command("storage")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def settings_storage(as_json: bool) -> None:
    """Show local database, logs, and evidence paths and stored counts."""
    _init_runtime()
    from netsentinel.config.app_paths import get_app_config_dir, get_evidence_dir, get_logs_dir

    db = SessionLocal()
    try:
        counts = {
            "response_actions": db.query(ResponseActionModel).count(),
            "blocked_targets": db.query(BlockedTargetModel).count(),
            "audit_entries": db.query(AuditLogEntryModel).count(),
            "approval_requests": db.query(ApprovalRequestModel).count(),
        }
    finally:
        db.close()

    payload = {
        "retention_policy": "Saved locally until cleared by operator",
        "config_dir": get_app_config_dir(),
        "db_path": settings.db_path,
        "logs_dir": get_logs_dir(),
        "evidence_dir": get_evidence_dir(),
        "counts": counts,
    }
    if as_json:
        _emit_json(payload)
        return
    table = Table(title="NetSentinel Local Storage & Retention", show_header=False)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Retention", payload["retention_policy"])
    table.add_row("Config Dir", payload["config_dir"])
    table.add_row("Database", payload["db_path"])
    table.add_row("Logs Dir", payload["logs_dir"])
    table.add_row("Evidence Dir", payload["evidence_dir"])
    for k, v in counts.items():
        table.add_row(k, str(v))
    console.print(table)


@settings_cmd.command("clear-history")
@click.option("--operator", default="CLI_OPERATOR", show_default=True)
@click.option("--yes", is_flag=True, help="Confirm clearing history and logs without prompt.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def settings_clear_history(operator: str, yes: bool, as_json: bool) -> None:
    """Clear stored action history, inactive blocks, evidence files, and log contents."""
    _init_runtime()
    if not yes:
        if not click.confirm(
            "Clear stored action history, inactive blocks, evidence files, and log contents?",
            default=False,
        ):
            raise click.Abort()

    from netsentinel.config.app_paths import get_evidence_dir, get_logs_dir
    from netsentinel.database.models import (
        EnforcementVerificationModel,
        FirewallRuleRecordModel,
        QuarantinedDeviceModel,
        RollbackRecordModel,
    )

    db = SessionLocal()
    try:
        db.query(EnforcementVerificationModel).delete()
        db.query(FirewallRuleRecordModel).delete()
        db.query(RollbackRecordModel).delete()
        db.query(ApprovalRequestModel).delete()
        actions_deleted = db.query(ResponseActionModel).delete()
        blocks_deleted = db.query(BlockedTargetModel).filter_by(is_active=False).delete()
        db.query(QuarantinedDeviceModel).filter_by(is_active=False).delete()
        audit_deleted = db.query(AuditLogEntryModel).delete()
        db.commit()
    finally:
        db.close()

    evidence_removed = 0
    ev_dir = get_evidence_dir()
    if os.path.isdir(ev_dir):
        for fname in os.listdir(ev_dir):
            fpath = os.path.join(ev_dir, fname)
            if os.path.isfile(fpath):
                try:
                    os.remove(fpath)
                    evidence_removed += 1
                except OSError:
                    pass

    logs_cleared = 0
    logs_dir = get_logs_dir()
    if os.path.isdir(logs_dir):
        for fname in os.listdir(logs_dir):
            if ".log" in fname:
                fpath = os.path.join(logs_dir, fname)
                if os.path.isfile(fpath):
                    try:
                        with open(fpath, "w", encoding="utf-8"):
                            pass
                        logs_cleared += 1
                    except OSError:
                        pass

    audit_logger.log_event(
        event_type="HISTORY_CLEARED",
        details=f"CLI cleared history ({actions_deleted} actions, {audit_deleted} audit entries, {blocks_deleted} inactive blocks).",
        result="SUCCESS",
        operator=operator,
    )
    payload = {
        "success": True,
        "actions_deleted": actions_deleted,
        "audit_entries_deleted": audit_deleted,
        "inactive_blocks_deleted": blocks_deleted,
        "evidence_files_removed": evidence_removed,
        "log_files_cleared": logs_cleared,
    }
    if as_json:
        _emit_json(payload)
        return
    console.print(
        f"[green]Cleared[/green] {actions_deleted} action(s), {blocks_deleted} inactive block(s), "
        f"{evidence_removed} evidence file(s), {logs_cleared} log file(s)."
    )


cli.add_command(settings_cmd, name="settings")


# ── Background Service & Auto-Startup Commands ────────────────────────────────


@cli.group()
def service() -> None:
    """Manage background service, boot startup, and dashboard login autostart."""


@service.command("status")
@click.option("--logs/--no-logs", default=False, help="Include recent service log lines.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_status(logs: bool, as_json: bool) -> None:
    """Show background service status, startup toggles, permissions, and health."""
    _init_runtime()
    from netsentinel.service.manager import get_runtime_startup_state

    state = get_runtime_startup_state(include_logs=logs)
    if as_json:
        _emit_json(state)
        return
    svc = state["service"]
    prefs = state["preferences"]
    hlth = state["protection_health"]
    table = Table(title="NetSentinel Background Service & Startup", show_header=False)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Platform / Backend", f"{svc['platform']} / {svc['backend']} ({svc['scope']})")
    table.add_row("Service State", svc["state"])
    table.add_row("Installed / Enabled", f"{svc['installed']} / {svc['enabled']}")
    table.add_row("PID / Uptime", f"{svc.get('pid') or '—'} / {svc.get('uptime_seconds') or '—'}s")
    table.add_row("Protection Health", f"{hlth['health']} — {hlth['detail']}")
    table.add_row("Run in Background", str(prefs["run_in_background"]))
    table.add_row("Start on App Launch", str(prefs["start_on_app_launch"]))
    table.add_row("Start at System Boot", str(prefs["start_at_system_boot"]))
    table.add_row("Launch UI at Login", str(prefs["launch_dashboard_at_login"]))
    table.add_row("Permissions", svc["permissions"]["detail"])
    if svc.get("last_error"):
        table.add_row("Last Error", f"[red]{svc['last_error']}[/red]")
    console.print(table)


@service.command("install")
@click.option("--boot/--no-boot", default=False, help="Also enable startup at system boot.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_install(boot: bool, as_json: bool) -> None:
    """Install the OS background service (systemd / Windows SCM / launchd)."""
    _init_runtime()
    from netsentinel.service.manager import perform_service_action

    res = perform_service_action("install", operator="CLI_OPERATOR", enable_boot=boot)
    if as_json:
        _emit_json(res.to_dict())
    else:
        style = "green" if res.success else "red"
        console.print(f"[{style}]{res.message}[/{style}]")
    if not res.success:
        sys.exit(2)


@service.command("uninstall")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_uninstall(as_json: bool) -> None:
    """Stop, disable, and remove the OS background service."""
    _init_runtime()
    from netsentinel.service.manager import perform_service_action

    res = perform_service_action("uninstall", operator="CLI_OPERATOR")
    if as_json:
        _emit_json(res.to_dict())
    else:
        style = "green" if res.success else "red"
        console.print(f"[{style}]{res.message}[/{style}]")
    if not res.success:
        sys.exit(2)


@service.command("start")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_start(as_json: bool) -> None:
    """Start the NetSentinel background service."""
    _init_runtime()
    from netsentinel.service.manager import perform_service_action

    res = perform_service_action("start", operator="CLI_OPERATOR")
    if as_json:
        _emit_json(res.to_dict())
    else:
        style = "green" if res.success else "red"
        console.print(f"[{style}]{res.message}[/{style}]")
    if not res.success:
        sys.exit(2)


@service.command("stop")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_stop(as_json: bool) -> None:
    """Gracefully stop the NetSentinel background service."""
    _init_runtime()
    from netsentinel.service.manager import perform_service_action

    res = perform_service_action("stop", operator="CLI_OPERATOR")
    if as_json:
        _emit_json(res.to_dict())
    else:
        style = "green" if res.success else "red"
        console.print(f"[{style}]{res.message}[/{style}]")
    if not res.success:
        sys.exit(2)


@service.command("restart")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_restart(as_json: bool) -> None:
    """Gracefully restart the NetSentinel background service."""
    _init_runtime()
    from netsentinel.service.manager import perform_service_action

    res = perform_service_action("restart", operator="CLI_OPERATOR")
    if as_json:
        _emit_json(res.to_dict())
    else:
        style = "green" if res.success else "red"
        console.print(f"[{style}]{res.message}[/{style}]")
    if not res.success:
        sys.exit(2)


@service.command("enable")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_enable(as_json: bool) -> None:
    """Enable automatic background engine startup at system boot."""
    _init_runtime()
    from netsentinel.service.manager import update_startup_preferences

    res = update_startup_preferences({"start_at_system_boot": True}, operator="CLI_OPERATOR")
    if as_json:
        _emit_json(res)
    else:
        if res.get("success"):
            console.print("[green]Enabled system boot startup.[/green]")
        else:
            console.print(f"[red]Failed:[/red] {'; '.join(res.get('warnings', []))}")
    if not res.get("success"):
        sys.exit(2)


@service.command("disable")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_disable(as_json: bool) -> None:
    """Disable automatic background engine startup at system boot."""
    _init_runtime()
    from netsentinel.service.manager import update_startup_preferences

    res = update_startup_preferences({"start_at_system_boot": False}, operator="CLI_OPERATOR")
    if as_json:
        _emit_json(res)
    else:
        if res.get("success"):
            console.print("[green]Disabled system boot startup.[/green]")
        else:
            console.print(f"[red]Failed:[/red] {'; '.join(res.get('warnings', []))}")
    if not res.get("success"):
        sys.exit(2)


@service.command("startup")
@click.option("--background", type=bool, default=None, help="Keep engine running when dashboard closes.")
@click.option("--app-launch", type=bool, default=None, help="Auto-start/connect engine on app launch.")
@click.option("--boot", type=bool, default=None, help="Start engine at system boot.")
@click.option("--login-ui", type=bool, default=None, help="Launch dashboard at user login.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_startup(
    background: Optional[bool],
    app_launch: Optional[bool],
    boot: Optional[bool],
    login_ui: Optional[bool],
    as_json: bool,
) -> None:
    """View or update independent Runtime & Startup preferences."""
    _init_runtime()
    from netsentinel.service.manager import get_runtime_startup_state, update_startup_preferences

    updates: Dict[str, Any] = {}
    if background is not None:
        updates["run_in_background"] = background
    if app_launch is not None:
        updates["start_on_app_launch"] = app_launch
    if boot is not None:
        updates["start_at_system_boot"] = boot
    if login_ui is not None:
        updates["launch_dashboard_at_login"] = login_ui

    state = update_startup_preferences(updates, operator="CLI_OPERATOR") if updates else get_runtime_startup_state()
    if as_json:
        _emit_json(state)
        return
    console.print_json(data=state["preferences"])


@service.command("logs")
@click.option("--lines", default=50, show_default=True, help="Number of recent log lines to display.")
@click.option("--json", "as_json", is_flag=True, help="Output machine-readable JSON.")
def service_logs(lines: int, as_json: bool) -> None:
    """Show recent background service logs."""
    _init_runtime()
    from netsentinel.service.manager import get_service_manager

    mgr = get_service_manager()
    entries = mgr.get_logs(max(1, min(lines, 500)))
    if as_json:
        _emit_json({"backend": mgr.backend_name, "lines": entries})
        return
    for line in entries:
        console.print(line)


if __name__ == "__main__":
    cli()
