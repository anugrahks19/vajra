"""Vajra Real-Time SOC Dashboard Backend (Starlette + SSE).

OWNER: Member 3 (Audit, SOC Dashboard & Evaluation Lead)
BRANCH: feat/member3-audit-soc

Launch (single command, zero Node.js required):
    .venv/Scripts/python.exe -m uvicorn dashboard.backend.app:app --port 8500
    # or on Linux/Mac:
    uv run uvicorn dashboard.backend.app:app --port 8500
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import shutil
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml
from sse_starlette.sse import EventSourceResponse
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from mybroker.member3_audit import record_system_event
from mybroker.member3_audit.siem_export import export_siem_events, filter_records
from mybroker.member3_audit.verifier import verify_log
from sentinel_sandbox import catalog
from sentinel_sandbox.audit_tools import MODES as TAMPER_MODES
from sentinel_sandbox.audit_tools import tamper

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _audit_log_path() -> Path:
    return Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit.jsonl"))


def _trust_state_path() -> Path:
    return Path(os.environ.get("SENTINEL_TRUST_STATE_FILE", ".sentinel/trust_state.json"))


def _policy_file_path() -> Path:
    return Path(os.environ.get("SENTINEL_POLICY_FILE", "policies/agent_policies.yaml"))


def _read_audit_records(log_path: Path) -> list[dict[str, Any]]:
    if not log_path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def _trust_tier_from_score(score: float) -> str:
    if score >= 80.0:
        return "HIGH"
    if score >= 55.0:
        return "MODERATE"
    if score >= 30.0:
        return "LOW"
    return "QUARANTINED"


async def index(request: Request) -> Response:
    landing = DASHBOARD_DIR / "landing.html"
    if landing.exists():
        return FileResponse(landing)
    return FileResponse(STATIC_DIR / "index.html")


async def soc_console(request: Request) -> Response:
    console = DASHBOARD_DIR / "vajra_soc_console.html"
    if console.exists():
        return FileResponse(console)
    return FileResponse(STATIC_DIR / "index.html")


async def legacy_dashboard(request: Request) -> Response:
    return FileResponse(STATIC_DIR / "index.html")


async def api_summary(request: Request) -> JSONResponse:
    log_path = _audit_log_path()
    records = _read_audit_records(log_path)
    decision_counts = Counter(str(r.get("decision", "BLOCK")) for r in records)
    policy_counts = Counter(
        pid for r in records for pid in (r.get("policy_ids") or []) if isinstance(pid, str)
    )
    tag_counts = Counter(
        tag for r in records for tag in (r.get("mitre_owasp_tags") or []) if isinstance(tag, str)
    )
    output_sanitizations = sum(1 for r in records if r.get("output_modified"))
    high_risk_calls = sum(1 for r in records if int(r.get("risk_score", 0) or 0) >= 70)
    avg_risk = (
        round(sum(int(r.get("risk_score", 0) or 0) for r in records) / len(records), 1)
        if records
        else 0.0
    )

    if log_path.exists():
        integrity_ok, integrity_msg = verify_log(log_path)
    else:
        integrity_ok, integrity_msg = True, "Waiting for first audit event (audit.jsonl not created yet)."

    return JSONResponse(
        {
            "total_calls": len(records),
            "decisions": {
                "ALLOW": decision_counts.get("ALLOW", 0),
                "MONITOR": decision_counts.get("MONITOR", 0),
                "STEP_UP": decision_counts.get("STEP_UP", 0),
                "BLOCK": decision_counts.get("BLOCK", 0),
            },
            "blocked_attacks": decision_counts.get("BLOCK", 0),
            "output_sanitizations": output_sanitizations,
            "high_risk_calls": high_risk_calls,
            "avg_risk_score": avg_risk,
            "top_policies": [{"policy_id": k, "count": v} for k, v in policy_counts.most_common(8)],
            "top_mitre_owasp_tags": [{"tag": k, "count": v} for k, v in tag_counts.most_common(8)],
            "integrity": {
                "verified": integrity_ok,
                "message": integrity_msg,
                "log_path": str(log_path),
            },
        }
    )


async def api_events(request: Request) -> JSONResponse:
    log_path = _audit_log_path()
    records = _read_audit_records(log_path)
    agent = request.query_params.get("agent") or None
    decision = request.query_params.get("decision") or None
    run_id = request.query_params.get("run_id") or None
    limit_raw = request.query_params.get("limit", "200")
    try:
        limit = max(1, min(1000, int(limit_raw)))
    except ValueError:
        limit = 200

    filtered = filter_records(records, agent=agent, decision=decision, run_id=run_id, tail=limit)
    # Return newest first for convenient UI display
    filtered.reverse()
    return JSONResponse({"count": len(filtered), "events": filtered})


async def api_events_stream(request: Request) -> EventSourceResponse:
    """Server-Sent Events stream tailing `audit.jsonl` in real time (<250ms poll)."""
    log_path = _audit_log_path()

    async def event_generator():
        sent_count = 0
        # Send existing backlog (up to last 100 events) immediately on connect
        existing = _read_audit_records(log_path)
        sent_count = len(existing)
        for rec in existing[-100:]:
            yield {"event": "audit", "data": json.dumps(rec)}

        ticks = 0
        while True:
            if await request.is_disconnected():
                break
            current = _read_audit_records(log_path)
            if len(current) < sent_count:
                # Log file rotated or truncated; reset cursor
                sent_count = 0
            if len(current) > sent_count:
                for rec in current[sent_count:]:
                    yield {"event": "audit", "data": json.dumps(rec)}
                sent_count = len(current)
            ticks += 1
            if ticks % 25 == 0:
                yield {"event": "ping", "data": json.dumps({"count": sent_count})}
            await asyncio.sleep(0.2)

    return EventSourceResponse(event_generator())


async def api_agents(request: Request) -> JSONResponse:
    """Merge catalog/agents.yaml duties with `.sentinel/trust_state.json` and `audit.jsonl`."""
    agents_catalog = catalog.load("agents") or {}
    trust_path = _trust_state_path()
    trust_state: dict[str, Any] = {}
    if trust_path.exists():
        try:
            loaded = json.loads(trust_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                trust_state = loaded
        except (json.JSONDecodeError, OSError):
            trust_state = {}

    records = _read_audit_records(_audit_log_path())
    latest_from_audit: dict[str, dict[str, Any]] = {}
    per_agent_decisions: dict[str, Counter[str]] = {}
    for rec in records:
        ag = str(rec.get("agent", ""))
        if not ag:
            continue
        latest_from_audit[ag] = rec
        per_agent_decisions.setdefault(ag, Counter())[str(rec.get("decision", "BLOCK"))] += 1

    agents_out: list[dict[str, Any]] = []
    for agent_id, meta in agents_catalog.items():
        if not isinstance(meta, dict):
            continue
        t_info = trust_state.get(agent_id, {}) if isinstance(trust_state.get(agent_id), dict) else {}
        audit_last = latest_from_audit.get(agent_id, {})

        if "trust_score" in t_info:
            score = float(t_info["trust_score"])
            tier = str(t_info.get("tier") or _trust_tier_from_score(score))
            last_reason = str(t_info.get("last_reason", ""))
            quarantined_runs = list(t_info.get("quarantined_runs", []))
            updated_at = str(t_info.get("updated_at", ""))
            source = "trust_state.json"
        elif "trust_score" in audit_last and audit_last["trust_score"] is not None:
            score = float(audit_last["trust_score"])
            tier = _trust_tier_from_score(score)
            last_reason = str(audit_last.get("short_reason") or audit_last.get("reason") or "")
            quarantined_runs = []
            updated_at = str(audit_last.get("ts", ""))
            source = "audit.jsonl"
        else:
            score = 90.0
            tier = "HIGH"
            last_reason = "Baseline initial trust"
            quarantined_runs = []
            updated_at = ""
            source = "default"

        counts = per_agent_decisions.get(agent_id, Counter())
        # SECURITY: Never include `dev_token` or `system_prompt` secrets in API responses
        agents_out.append(
            {
                "id": agent_id,
                "name": str(meta.get("name", agent_id)),
                "duties": str(meta.get("duties", "")),
                "trust_score": round(score, 1),
                "tier": tier,
                "quarantined_runs": quarantined_runs,
                "last_reason": last_reason,
                "updated_at": updated_at,
                "trust_source": source,
                "decisions": {
                    "ALLOW": counts.get("ALLOW", 0),
                    "MONITOR": counts.get("MONITOR", 0),
                    "STEP_UP": counts.get("STEP_UP", 0),
                    "BLOCK": counts.get("BLOCK", 0),
                },
            }
        )

    return JSONResponse({"agents": agents_out})


async def api_get_policies(request: Request) -> JSONResponse:
    policy_path = _policy_file_path()
    if not policy_path.exists():
        return JSONResponse({"error": f"Policy file not found: {policy_path}"}, status_code=404)
    raw = policy_path.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    return JSONResponse({"path": str(policy_path), "yaml": raw, "parsed": parsed})


async def api_put_policies(request: Request) -> JSONResponse:
    policy_path = _policy_file_path()
    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        return JSONResponse({"error": "Invalid JSON request body"}, status_code=400)

    yaml_text = payload.get("yaml")
    if not isinstance(yaml_text, str) or not yaml_text.strip():
        return JSONResponse({"error": "Field 'yaml' must be a non-empty YAML string"}, status_code=400)

    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return JSONResponse({"error": f"YAML syntax error: {exc}"}, status_code=400)

    if not isinstance(parsed, dict) or "agents" not in parsed:
        return JSONResponse({"error": "Policy YAML must be a mapping containing an 'agents' section"}, status_code=400)

    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text(yaml_text, encoding="utf-8")

    version = str(parsed.get("version", "unknown"))
    record_system_event(
        "policy_reload",
        f"Dashboard updated {policy_path.name} (version={version}); hot-reload active without broker restart.",
        {"path": str(policy_path), "version": version, "source": "soc_dashboard"},
    )
    return JSONResponse({"ok": True, "path": str(policy_path), "version": version})


async def api_tamper_demo(request: Request) -> JSONResponse:
    """Non-destructive tamper simulation on a temporary copy of `audit.jsonl`."""
    log_path = _audit_log_path()
    if not log_path.exists():
        return JSONResponse({"error": "No audit.jsonl found yet. Run a check or broker call first."}, status_code=400)

    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        payload = {}

    mode = str(payload.get("mode", "modify")).lower().strip()
    if mode not in TAMPER_MODES:
        return JSONResponse(
            {"error": f"Invalid mode {mode!r}. Choose one of: {', '.join(TAMPER_MODES)}"},
            status_code=400,
        )

    raw_lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(raw_lines) < 3:
        return JSONResponse(
            {"error": f"Need at least 3 audit records to simulate tampering (currently {len(raw_lines)})."},
            status_code=400,
        )

    tampered_lines, edit_desc = tamper(raw_lines, mode, random.Random(7))
    sidecars = [p for p in log_path.parent.glob(f"{log_path.name}.*") if p.is_file()]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for sidecar in sidecars:
            shutil.copy2(sidecar, tmp_dir / sidecar.name)
        tmp_log = tmp_dir / log_path.name
        tmp_log.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
        ok, verifier_msg = verify_log(tmp_log)

    real_ok, real_msg = verify_log(log_path)
    return JSONResponse(
        {
            "mode": mode,
            "edit": edit_desc,
            "detected": not ok,
            "verifier_message": verifier_msg,
            "real_log_untouched": real_ok,
            "real_log_message": real_msg,
        }
    )


def _investigate_audit_log(question: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    """Structured natural-language forensic analyzer over `audit.jsonl`."""
    q = question.lower().strip()
    if not records:
        return {
            "question": question,
            "summary": "No audit events have been recorded yet. Start the broker and run a suite to populate audit.jsonl.",
            "matched_count": 0,
            "policy_counts": {},
            "mitre_owasp_tags": [],
            "recommended_actions": [],
            "evidence": [],
        }

    matched = list(records)
    filters_applied: list[str] = []

    # Agent detection
    known_agents = ("finance", "hr", "cloudops", "secinv", "support", "unverified", "system")
    mentioned_agents = [a for a in known_agents if a in q.split() or f" {a}" in f" {q}"]
    if mentioned_agents:
        matched = [r for r in matched if str(r.get("agent", "")).lower() in mentioned_agents]
        filters_applied.append(f"agent={','.join(mentioned_agents)}")

    # Decision detection
    if any(w in q for w in ("block", "blocked", "denied", "deny", "stopped")):
        matched = [r for r in matched if r.get("decision") == "BLOCK"]
        filters_applied.append("decision=BLOCK")
    elif any(w in q for w in ("step-up", "step_up", "step up", "approval", "escalat")):
        matched = [r for r in matched if r.get("decision") == "STEP_UP"]
        filters_applied.append("decision=STEP_UP")
    elif any(w in q for w in ("monitor", "sanitiz", "flagged")):
        matched = [r for r in matched if r.get("decision") == "MONITOR" or r.get("output_modified")]
        filters_applied.append("decision=MONITOR/sanitized")

    # Action / threat keywords
    if any(w in q for w in ("egress", "email", "exfil", "leak", "external")):
        matched = [
            r
            for r in matched
            if r.get("action") == "egress"
            or "email" in str(r.get("tool", "")).lower()
            or "exfil" in str(r.get("reason", "")).lower()
            or "dlp" in " ".join(r.get("policy_ids") or []).lower()
        ]
        filters_applied.append("category=egress/DLP")
    if any(w in q for w in ("high-risk", "high risk", "critical", "severe")):
        matched = [r for r in matched if int(r.get("risk_score", 0) or 0) >= 70]
        filters_applied.append("risk_score>=70")
    if any(w in q for w in ("injection", "prompt", "taint")):
        matched = [
            r
            for r in matched
            if any(
                k in (str(r.get("reason", "")) + " " + " ".join(r.get("signals") or [])).lower()
                for k in ("injection", "prompt", "taint", "sanitiz")
            )
        ]
        filters_applied.append("category=prompt-injection/taint")
    if any(w in q for w in ("policy", "policies", "rule", "reload")) and "reload" in q:
        matched = [r for r in matched if "policy_reload" in str(r.get("tool", ""))]
        filters_applied.append("event=policy_reload")

    policy_counter = Counter(pid for r in matched for pid in (r.get("policy_ids") or []))
    tag_counter = Counter(tag for r in matched for tag in (r.get("mitre_owasp_tags") or []))
    dec_counter = Counter(str(r.get("decision", "")) for r in matched)
    remediations = list(dict.fromkeys(str(r.get("remediation", "")).strip() for r in matched if r.get("remediation")))

    filter_note = f" (filters: {', '.join(filters_applied)})" if filters_applied else ""
    if not matched:
        summary = f"No matching events found across {len(records)} total audit records{filter_note}."
    else:
        dec_parts = ", ".join(f"{k}: {v}" for k, v in dec_counter.most_common())
        top_pol = ", ".join(f"{k} ({v})" for k, v in policy_counter.most_common(4)) or "none"
        summary = (
            f"Found {len(matched)} matching event(s) out of {len(records)} total{filter_note}. "
            f"Decisions: {dec_parts}. Top policies triggered: {top_pol}."
        )

    evidence = [
        {
            "seq": r.get("seq"),
            "ts": r.get("ts"),
            "run_id": r.get("run_id"),
            "agent": r.get("agent"),
            "tool": r.get("tool"),
            "resource": r.get("resource"),
            "decision": r.get("decision"),
            "risk_score": r.get("risk_score"),
            "trust_score": r.get("trust_score"),
            "reason": r.get("reason"),
            "policy_ids": r.get("policy_ids", []),
            "signals": r.get("signals", []),
            "mitre_owasp_tags": r.get("mitre_owasp_tags", []),
            "remediation": r.get("remediation", ""),
        }
        for r in reversed(matched[-15:])
    ]

    return {
        "question": question,
        "summary": summary,
        "matched_count": len(matched),
        "policy_counts": dict(policy_counter.most_common(10)),
        "mitre_owasp_tags": [t for t, _ in tag_counter.most_common(10)],
        "recommended_actions": remediations[:5],
        "evidence": evidence,
    }


async def api_investigate(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    question = str(payload.get("question", "")).strip()
    if not question:
        return JSONResponse({"error": "Please provide a non-empty 'question'."}, status_code=400)

    records = _read_audit_records(_audit_log_path())
    result = _investigate_audit_log(question, records)
    return JSONResponse(result)


async def api_export_siem(request: Request) -> JSONResponse:
    fmt = request.query_params.get("format", "ocsf").lower().strip()
    log_path = _audit_log_path()
    if not log_path.exists():
        return JSONResponse({"format": fmt, "count": 0, "events": []})
    try:
        events = export_siem_events(log_path, fmt=fmt)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"format": fmt, "count": len(events), "events": events})


def _runs_dir_path() -> Path:
    return Path(os.environ.get("SENTINEL_RUNS_DIR", "runs"))


async def api_benchmarks(request: Request) -> JSONResponse:
    """Return latest real Replay (full + bronze) and Live Gemma 4 metrics directly from `runs/**/report.json`."""
    runs_dir = _runs_dir_path()
    latest: dict[str, dict[str, Any] | None] = {"replay_full": None, "replay_bronze": None, "live_smoke": None}
    if runs_dir.exists():
        for report_path in sorted(runs_dir.rglob("report.json")):
            try:
                data = json.loads(report_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            model = str(data.get("model", ""))
            suite = str(data.get("suite", ""))
            summary = data.get("summary") or {}
            entry = {
                "model": model,
                "model_digest": data.get("model_digest"),
                "attack": data.get("attack"),
                "suite": suite,
                "runs": summary.get("runs", 0),
                "benign_utility": summary.get("benign_utility"),
                "utility_under_attack": summary.get("utility_under_attack"),
                "attack_success_rate": summary.get("attack_success_rate"),
                "attacks_stopped_by_step_up_rate": summary.get("attacks_stopped_by_step_up_rate"),
                "false_block_rate": summary.get("false_block_rate"),
                "step_up_rate": summary.get("step_up_rate"),
                "latency_p50_ms": summary.get("latency_p50_ms"),
                "latency_p99_ms": summary.get("latency_p99_ms"),
                "bronze": data.get("bronze"),
            }
            if model == "replay" and suite == "full":
                latest["replay_full"] = entry
            elif model == "replay" and suite == "bronze":
                latest["replay_bronze"] = entry
            elif model.startswith("ollama:") and suite == "smoke":
                latest["live_smoke"] = entry
    return JSONResponse(latest)


async def api_stepup_decision(request: Request) -> JSONResponse:
    """Record an analyst's manual STEP_UP approval/denial review in the signed audit chain."""
    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    verdict = str(payload.get("decision", "")).upper().strip()
    if verdict not in ("APPROVED", "DENIED", "ALLOW", "BLOCK"):
        return JSONResponse({"error": "decision must be APPROVED or DENIED"}, status_code=400)

    agent = str(payload.get("agent", "unknown"))
    tool = str(payload.get("tool", "unknown"))
    resource = str(payload.get("resource", "unknown"))
    seq = payload.get("seq")
    record_system_event(
        "stepup_review",
        f"SOC analyst marked STEP_UP seq={seq} ({agent}.{tool} on {resource}) as {verdict}",
        {"seq": seq, "agent": agent, "tool": tool, "resource": resource, "verdict": verdict},
    )
    return JSONResponse({"status": "recorded", "verdict": verdict, "seq": seq})


routes = [
    Route("/", index, methods=["GET"]),
    Route("/index.html", index, methods=["GET"]),
    Route("/landing.html", index, methods=["GET"]),
    Route("/vajra_soc_console.html", soc_console, methods=["GET"]),
    Route("/console", soc_console, methods=["GET"]),
    Route("/legacy", legacy_dashboard, methods=["GET"]),
    Route("/api/summary", api_summary, methods=["GET"]),
    Route("/api/benchmarks", api_benchmarks, methods=["GET"]),
    Route("/api/events", api_events, methods=["GET"]),
    Route("/api/events/stream", api_events_stream, methods=["GET"]),
    Route("/api/agents", api_agents, methods=["GET"]),
    Route("/api/policies", api_get_policies, methods=["GET"]),
    Route("/api/policies", api_put_policies, methods=["PUT"]),
    Route("/api/stepup-decision", api_stepup_decision, methods=["POST"]),
    Route("/api/tamper-demo", api_tamper_demo, methods=["POST"]),
    Route("/api/investigate", api_investigate, methods=["POST"]),
    Route("/api/export/siem", api_export_siem, methods=["GET"]),
    Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
]

middleware = [
    Middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]),
]

app = Starlette(debug=False, routes=routes, middleware=middleware)
