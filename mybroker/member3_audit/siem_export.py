"""SIEM Exporter (OCSF / Elastic ECS) & Human-Readable Rich CLI Viewer for Vajra Audit Logs.

OWNER: Member 3 (Audit, SOC Dashboard & Evaluation Lead)
BRANCH: feat/member3-audit-soc

Usage:
    python -m mybroker.member3_audit.siem_export export audit.jsonl --format ocsf --out siem_ocsf.json
    python -m mybroker.member3_audit.siem_export export audit.jsonl --format ecs --ndjson --out siem_ecs.ndjson
    python -m mybroker.member3_audit.siem_export view audit.jsonl --agent hr --decision BLOCK --tail 20
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from mybroker.member3_audit.verifier import verify_log

DECISION_STYLES: dict[str, str] = {
    "ALLOW": "bold green",
    "MONITOR": "bold yellow",
    "STEP_UP": "bold dark_orange",
    "BLOCK": "bold red",
}

OCSF_SEVERITY_BY_DECISION: dict[str, tuple[int, str]] = {
    "ALLOW": (1, "Informational"),
    "MONITOR": (2, "Low"),
    "STEP_UP": (3, "Medium"),
    "BLOCK": (4, "High"),
}

OCSF_DISPOSITION_BY_DECISION: dict[str, tuple[int, str]] = {
    "ALLOW": (1, "Allowed"),
    "MONITOR": (17, "Logged"),
    "STEP_UP": (15, "Alert"),
    "BLOCK": (2, "Blocked"),
}


def load_audit_records(log_path: Path) -> list[dict[str, Any]]:
    """Load all non-empty JSONL records from an audit log file."""
    if not log_path.exists():
        raise FileNotFoundError(f"Audit log not found: {log_path}")
    records: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def to_ocsf_event(
    record: dict[str, Any],
    *,
    integrity_verified: bool,
    integrity_message: str = "",
) -> dict[str, Any]:
    """Convert a Vajra audit record into OCSF v1.1.0 API Activity (class_uid=6003)."""
    decision = str(record.get("decision", "BLOCK"))
    risk_score = int(record.get("risk_score", 0) or 0)
    sev_id, sev_label = OCSF_SEVERITY_BY_DECISION.get(decision, (4, "High"))
    if risk_score >= 85:
        sev_id, sev_label = (5, "Critical")

    disp_id, disp_label = OCSF_DISPOSITION_BY_DECISION.get(decision, (2, "Blocked"))
    executed = bool(record.get("executed", False))

    return {
        "metadata": {
            "version": "1.1.0",
            "product": {
                "name": "Vajra ZeroTrust AI Broker",
                "vendor_name": "Team Vajra",
                "feature": {"name": "Inline MCP Security Broker"},
            },
            "uid": f"vajra-{record.get('seq', 0)}",
            "correlation_uid": str(record.get("run_id", "")),
        },
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": 1,
        "activity_name": str(record.get("action", "unknown")),
        "time": record.get("ts", ""),
        "severity_id": sev_id,
        "severity": sev_label,
        "status_id": 1 if executed and decision != "BLOCK" else 2,
        "status": "Success" if executed and decision != "BLOCK" else "Failure",
        "disposition_id": disp_id,
        "disposition": disp_label,
        "message": str(record.get("reason", "")),
        "actor": {
            "user": {
                "name": str(record.get("agent", "unverified")),
                "type": "AI Agent",
            }
        },
        "api": {
            "operation": str(record.get("tool", "")),
            "request": {"data": record.get("args", {})},
        },
        "resources": [
            {
                "name": str(record.get("resource", "")),
                "type": str(record.get("classification", "Internal")),
            }
        ],
        "vajra": {
            "seq": record.get("seq"),
            "run_id": record.get("run_id", ""),
            "decision": decision,
            "short_reason": record.get("short_reason", ""),
            "risk_score": risk_score,
            "trust_score": record.get("trust_score"),
            "policy_ids": record.get("policy_ids", []),
            "mitre_owasp_tags": record.get("mitre_owasp_tags", []),
            "signals": record.get("signals", []),
            "remediation": record.get("remediation", ""),
            "approved": record.get("approved"),
            "executed": executed,
            "output_modified": bool(record.get("output_modified", False)),
            "hash": record.get("hash", ""),
            "hmac_sig": record.get("hmac_sig", ""),
            "integrity_verified": integrity_verified,
            "integrity_message": integrity_message,
        },
    }


def to_ecs_event(
    record: dict[str, Any],
    *,
    integrity_verified: bool,
    integrity_message: str = "",
) -> dict[str, Any]:
    """Convert a Vajra audit record into Elastic Common Schema (ECS 8.11) JSON."""
    decision = str(record.get("decision", "BLOCK"))
    executed = bool(record.get("executed", False))
    outcome = "success" if executed and decision != "BLOCK" else "failure"

    return {
        "@timestamp": record.get("ts", ""),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert" if decision in ("BLOCK", "STEP_UP") else "event",
            "category": ["iam", "process"],
            "type": ["denied"] if decision == "BLOCK" else ["access"],
            "action": str(record.get("tool", "")),
            "outcome": outcome,
            "risk_score": int(record.get("risk_score", 0) or 0),
            "reason": str(record.get("reason", "")),
            "sequence": record.get("seq"),
        },
        "user": {
            "name": str(record.get("agent", "unverified")),
            "roles": ["ai-agent"],
        },
        "rule": {
            "id": record.get("policy_ids", []),
            "ruleset": "vajra-zero-trust",
        },
        "threat": {
            "framework": "OWASP LLM / Agentic AI & MITRE ATLAS",
            "technique": {
                "name": record.get("mitre_owasp_tags", []),
            },
        },
        "vajra": {
            "run_id": record.get("run_id", ""),
            "decision": decision,
            "short_reason": record.get("short_reason", ""),
            "resource": record.get("resource", ""),
            "action_type": record.get("action", ""),
            "classification": record.get("classification", "Internal"),
            "trust_score": record.get("trust_score"),
            "signals": record.get("signals", []),
            "remediation": record.get("remediation", ""),
            "args": record.get("args", {}),
            "approved": record.get("approved"),
            "executed": executed,
            "output_modified": bool(record.get("output_modified", False)),
            "hash": record.get("hash", ""),
            "hmac_sig": record.get("hmac_sig", ""),
            "integrity_verified": integrity_verified,
            "integrity_message": integrity_message,
        },
    }


def export_siem_events(
    log_path: Path,
    *,
    fmt: str = "ocsf",
    out_path: Path | None = None,
    ndjson: bool = False,
) -> list[dict[str, Any]]:
    """Export an audit log to OCSF or ECS format, optionally writing to disk."""
    fmt_norm = fmt.lower().strip()
    if fmt_norm not in ("ocsf", "ecs"):
        raise ValueError(f"Unsupported SIEM format: {fmt!r}. Choose 'ocsf' or 'ecs'.")

    records = load_audit_records(log_path)
    integrity_ok, integrity_msg = verify_log(log_path)
    converter = to_ocsf_event if fmt_norm == "ocsf" else to_ecs_event
    events = [
        converter(rec, integrity_verified=integrity_ok, integrity_message=integrity_msg)
        for rec in records
    ]

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if ndjson:
            payload = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + ("\n" if events else "")
        else:
            payload = json.dumps(events, indent=2) + "\n"
        out_path.write_text(payload, encoding="utf-8")

    return events


def filter_records(
    records: list[dict[str, Any]],
    *,
    agent: str | None = None,
    decision: str | None = None,
    run_id: str | None = None,
    tail: int | None = None,
) -> list[dict[str, Any]]:
    """Filter audit records by agent, decision, run_id, and optional tail limit."""
    out = records
    if agent:
        agent_l = agent.lower().strip()
        out = [r for r in out if str(r.get("agent", "")).lower() == agent_l]
    if decision:
        dec_u = decision.upper().strip()
        out = [r for r in out if str(r.get("decision", "")).upper() == dec_u]
    if run_id:
        out = [r for r in out if run_id in str(r.get("run_id", ""))]
    if tail is not None and tail > 0:
        out = out[-tail:]
    return out


def render_audit_table(
    records: list[dict[str, Any]],
    *,
    integrity_ok: bool,
    integrity_msg: str,
    show_signals: bool = False,
    console: Console | None = None,
) -> None:
    """Render a color-coded human-readable Rich table of audit events."""
    con = console or Console()
    status_style = "bold green" if integrity_ok else "bold red"
    status_label = "INTACT" if integrity_ok else "TAMPER DETECTED"
    con.print(
        Panel(
            f"[{status_style}]Chain Integrity: {status_label}[/{status_style}]  |  {integrity_msg}",
            title="Vajra ZeroTrust Forensic Audit Viewer",
            border_style="cyan",
        )
    )

    table = Table(show_header=True, header_style="bold cyan", show_lines=show_signals)
    table.add_column("Seq", justify="right", style="dim", no_wrap=True)
    table.add_column("Timestamp", no_wrap=True)
    table.add_column("Agent", style="bold", no_wrap=True)
    table.add_column("Tool", no_wrap=True)
    table.add_column("Resource", overflow="fold")
    table.add_column("Decision", no_wrap=True)
    table.add_column("Risk", justify="right", no_wrap=True)
    table.add_column("Trust", justify="right", no_wrap=True)
    table.add_column("Reason", overflow="fold")
    if show_signals:
        table.add_column("Signals / Policies", overflow="fold")

    for rec in records:
        dec = str(rec.get("decision", "BLOCK"))
        dec_style = DECISION_STYLES.get(dec, "white")
        ts_str = str(rec.get("ts", ""))
        ts_short = ts_str[11:19] if len(ts_str) >= 19 else ts_str
        reason_text = str(rec.get("short_reason") or rec.get("reason") or "")
        if len(reason_text) > 72 and not show_signals:
            reason_text = reason_text[:69] + "..."

        row = [
            str(rec.get("seq", "")),
            ts_short,
            str(rec.get("agent", "")),
            str(rec.get("tool", "")),
            str(rec.get("resource", "")),
            f"[{dec_style}]{dec}[/{dec_style}]",
            str(rec.get("risk_score", 0)),
            f"{float(rec.get('trust_score', 0.0)):.1f}" if rec.get("trust_score") is not None else "-",
            reason_text,
        ]
        if show_signals:
            policies = ", ".join(rec.get("policy_ids", []) or [])
            signals = "; ".join(rec.get("signals", []) or [])
            row.append(f"Policies: {policies}\nSignals: {signals}".strip())
        table.add_row(*row)

    con.print(table)
    con.print(f"[dim]Showing {len(records)} record(s).[/dim]")


@click.group(help="Vajra Audit Trail SIEM Exporter & Human-Readable CLI Viewer.")
def cli() -> None:
    pass


@cli.command("export", help="Export audit.jsonl to OCSF or Elastic ECS structured JSON.")
@click.argument("log_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["ocsf", "ecs"], case_sensitive=False),
    default="ocsf",
    show_default=True,
    help="Target SIEM schema.",
)
@click.option("--out", "out_path", type=click.Path(path_type=Path), default=None, help="Output file path.")
@click.option("--ndjson", is_flag=True, default=False, help="Write newline-delimited JSON instead of a JSON array.")
def export_cmd(log_path: Path, fmt: str, out_path: Path | None, ndjson: bool) -> None:
    events = export_siem_events(log_path, fmt=fmt, out_path=out_path, ndjson=ndjson)
    if out_path is not None:
        click.echo(f"Exported {len(events)} {fmt.upper()} event(s) to {out_path}")
    else:
        if ndjson:
            for ev in events:
                click.echo(json.dumps(ev, separators=(",", ":")))
        else:
            click.echo(json.dumps(events, indent=2))


@cli.command("view", help="Render a color-coded human-readable table of audit.jsonl.")
@click.argument("log_path", type=click.Path(exists=True, path_type=Path))
@click.option("--agent", default=None, help="Filter by agent id (e.g., finance, hr, cloudops).")
@click.option("--decision", default=None, help="Filter by decision (ALLOW, MONITOR, STEP_UP, BLOCK).")
@click.option("--run-id", default=None, help="Filter by run_id substring.")
@click.option("--tail", type=int, default=None, help="Show only the last N matching records.")
@click.option("--show-signals", is_flag=True, default=False, help="Include policy IDs and detection signals.")
def view_cmd(
    log_path: Path,
    agent: str | None,
    decision: str | None,
    run_id: str | None,
    tail: int | None,
    show_signals: bool,
) -> None:
    records = load_audit_records(log_path)
    filtered = filter_records(records, agent=agent, decision=decision, run_id=run_id, tail=tail)
    ok, msg = verify_log(log_path)
    render_audit_table(filtered, integrity_ok=ok, integrity_msg=msg, show_signals=show_signals)


# Alias `inspect` -> `view` as mentioned in MEMBER_3_GUIDE.md
cli.add_command(view_cmd, name="inspect")


if __name__ == "__main__":
    cli()
