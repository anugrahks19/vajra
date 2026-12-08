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

import httpx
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
# CT-style in-memory rollback witness: tracks highest verified (seq, hash) per audit log path
_WITNESS_HIGH_WATER: dict[str, tuple[int, str]] = {}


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

    rollback_detected = False
    if log_path.exists():
        integrity_ok, integrity_msg = verify_log(log_path)
        if integrity_ok and records:
            key = str(log_path.resolve())
            cur_seq = int(records[-1].get("seq", -1))
            cur_hash = str(records[-1].get("hash", ""))
            prev_hw = _WITNESS_HIGH_WATER.get(key)
            if prev_hw is not None:
                prev_seq, prev_hash = prev_hw
                if cur_seq < prev_seq or (cur_seq == prev_seq and cur_hash != prev_hash):
                    rollback_detected = True
                    integrity_ok = False
                    integrity_msg = (
                        f"ROLLBACK DETECTED by SOC witness: audit head regressed from "
                        f"seq={prev_seq} ({prev_hash[:12]}) to seq={cur_seq} ({cur_hash[:12]})."
                    )
            if not rollback_detected:
                _WITNESS_HIGH_WATER[key] = (cur_seq, cur_hash)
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
                "rollback_detected": rollback_detected,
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


def _build_live_soc_context(
    records: list[dict[str, Any]],
    matched: list[dict[str, Any]],
) -> str:
    """Build a compact, grounded live telemetry snapshot for RAG prompting."""
    log_path = _audit_log_path()
    ok, verify_msg = verify_log(log_path) if log_path.exists() else (False, "audit.jsonl not found")
    dec_counts = Counter(str(r.get("decision", "ALLOW")) for r in records)
    agent_blocks = Counter(str(r.get("agent", "unknown")) for r in records if r.get("decision") == "BLOCK")
    agent_totals = Counter(str(r.get("agent", "unknown")) for r in records)
    policy_counts = Counter(pid for r in matched for pid in (r.get("policy_ids") or []))
    tag_counts = Counter(tag for r in matched for tag in (r.get("mitre_owasp_tags") or []))

    # Trust snapshot from .sentinel/trust_state.json
    trust_lines: list[str] = []
    trust_path = _trust_state_path()
    if trust_path.exists():
        try:
            raw_trust = json.loads(trust_path.read_text(encoding="utf-8"))
            agents_map = raw_trust.get("agents", raw_trust) if isinstance(raw_trust, dict) else {}
            if isinstance(agents_map, dict):
                for ag, info in sorted(agents_map.items(), key=lambda kv: float((kv[1] or {}).get("score", 100.0)) if isinstance(kv[1], dict) else 100.0):
                    if isinstance(info, dict):
                        trust_lines.append(
                            f"- {ag}: score={float(info.get('score', 100.0)):.1f}/100, "
                            f"tier={info.get('tier', 'HIGH')}, blocks={agent_blocks.get(ag, 0)}/{agent_totals.get(ag, 0)}"
                        )
        except (OSError, ValueError):
            pass

    recent_evidence = []
    for r in reversed(matched[-8:]):
        recent_evidence.append(
            f"  - #{r.get('seq')} [{r.get('decision')}] agent={r.get('agent')} tool={r.get('tool')} "
            f"resource={r.get('resource')} risk={r.get('risk_score')} "
            f"policies={r.get('policy_ids', [])} reason={str(r.get('reason', ''))[:160]}"
        )

    lines = [
        "LIVE VAJRA SOC TELEMETRY (100% real data from audit.jsonl):",
        f"- Total audit records: {len(records)} (ALLOW={dec_counts.get('ALLOW', 0)}, MONITOR={dec_counts.get('MONITOR', 0)}, STEP_UP={dec_counts.get('STEP_UP', 0)}, BLOCK={dec_counts.get('BLOCK', 0)})",
        f"- Cryptographic Audit Integrity (SHA-256 + HMAC-SHA256 + Ed25519 + .head): {'INTACT' if ok else 'TAMPERED/MISSING'} ({verify_msg})",
        f"- Matched records for this query: {len(matched)}",
        f"- Top triggered policies: {', '.join(f'{k}({v})' for k, v in policy_counts.most_common(6)) or 'none'}",
        f"- OWASP/MITRE tags: {', '.join(t for t, _ in tag_counts.most_common(6)) or 'none'}",
        "- Agent Adaptive Trust & Block Counts:",
        *(trust_lines or [f"  - {ag}: blocks={agent_blocks.get(ag, 0)}/{tot}" for ag, tot in agent_totals.most_common()]),
        "- Most Relevant Recent Events:",
        *(recent_evidence or ["  - (no matching events)"]),
    ]
    return "\n".join(lines)


async def _ask_local_ollama_assistant(
    question: str,
    history: list[dict[str, str]],
    soc_context: str,
) -> tuple[str | None, str]:
    """Query local Ollama (Gemma 4) for dynamic conversational SOC answers grounded in live logs."""
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("VAJRA_DISABLE_LLM_ASSISTANT") == "1":
        return None, "forensic-engine"

    ollama_base = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
    if not ollama_base.startswith("http"):
        ollama_base = f"http://{ollama_base}"
    model = os.environ.get("VAJRA_ASSISTANT_MODEL", "gemma4:e4b-it-q4_K_M")

    system_prompt = (
        "You are VAJRA Security Assistant, an expert Zero-Trust AI SOC analyst copilot embedded in the VAJRA dashboard. "
        "Answer the analyst's question naturally, concisely (3-6 sentences or crisp bullet points), and conversationally like a senior security engineer. "
        "CRITICAL: Base every number, agent name, sequence ID (#seq), trust score, policy ID, and audit status STRICTLY on the live telemetry below. "
        "Never invent events or fake data. If the user asks a general security or policy question, connect it directly to the live telemetry.\n\n"
        f"{soc_context}"
    )

    messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
    for turn in history[-6:]:
        role = turn.get("role")
        content = str(turn.get("content", "")).strip()
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content[:800]})
    messages.append({"role": "user", "content": question})

    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,
        "options": {"temperature": 0.35, "num_predict": 280},
    }

    try:
        timeout = httpx.Timeout(connect=1.5, read=45.0, write=5.0, pool=2.0)
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(f"{ollama_base}/api/chat", json=payload)
            if resp.status_code == 200:
                data = resp.json()
                text = str((data.get("message") or {}).get("content", "")).strip()
                if text:
                    return text, f"ollama:{model}"
    except (httpx.HTTPError, OSError, ValueError):
        return None, "forensic-engine"
    return None, "forensic-engine"


def _investigate_audit_log(question: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    """Structured + conversational natural-language forensic analyzer over `audit.jsonl`."""
    q = question.lower().strip()
    if not records:
        return {
            "question": question,
            "summary": "No audit events have been recorded yet. Start the broker and run a suite (e.g., `sentinel check --suite bronze`) to populate audit.jsonl.",
            "matched_count": 0,
            "policy_counts": {},
            "mitre_owasp_tags": [],
            "recommended_actions": [],
            "evidence": [],
            "mode": "forensic-engine",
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
    if any(w in q for w in ("block", "blocked", "denied", "deny", "stopped", "incident", "attack")):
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

    # Conversational intent-aware dynamic summary (grounded 100% in live data)
    log_path = _audit_log_path()
    if any(w in q for w in ("audit", "intact", "tamper", "hash", "ed25519", "hmac", "chain", "verify")):
        ok, verify_msg = verify_log(log_path) if log_path.exists() else (False, "audit.jsonl not found")
        head_hash = str(records[-1].get("hash", ""))[:16]
        summary = (
            f"Audit chain status: {'INTACT' if ok else 'TAMPER DETECTED'} ({verify_msg}). "
            f"All {len(records)} records are linked via SHA-256 + Keyed HMAC-SHA256 + Ed25519 digital signatures "
            f"with head anchor `{head_hash}`. Click 'Run verify' on the left to test all 5 tamper modes live."
        )
    elif any(w in q for w in ("riskiest", "risky", "lowest trust", "trust score", "worst agent")):
        blocks_by_agent = Counter(str(r.get("agent", "unknown")) for r in records if r.get("decision") == "BLOCK")
        if blocks_by_agent:
            top_agent, top_blocks = blocks_by_agent.most_common(1)[0]
            top_tools = Counter(
                str(r.get("tool", "")) for r in records if r.get("agent") == top_agent and r.get("decision") == "BLOCK"
            ).most_common(3)
            tools_str = ", ".join(f"{t} ({c}x)" for t, c in top_tools)
            last_trust = next((r.get("trust_score") for r in reversed(records) if r.get("agent") == top_agent and r.get("trust_score") is not None), None)
            trust_note = f" (current Adaptive Trust: {float(last_trust):.1f}/100)" if last_trust is not None else ""
            summary = (
                f"The riskiest agent right now is `{top_agent}`{trust_note} with {top_blocks} blocked call(s). "
                f"Most frequently blocked tools: {tools_str}. "
                f"Other agents with blocks: {', '.join(f'{a} ({c})' for a, c in blocks_by_agent.most_common()[1:4]) or 'none'}."
            )
            matched = [r for r in records if r.get("agent") == top_agent and r.get("decision") == "BLOCK"]
        else:
            summary = f"All {len(records)} recorded calls across every agent are clean — zero blocks recorded so far."
    elif any(w in q for w in ("hi", "hello", "hey", "help", "what can you")) and not filters_applied:
        all_dec = Counter(str(r.get("decision", "")) for r in records)
        summary = (
            f"Hi! I'm monitoring {len(records)} live VAJRA audit records "
            f"({all_dec.get('BLOCK', 0)} blocked, {all_dec.get('MONITOR', 0)} monitored, {all_dec.get('ALLOW', 0)} allowed). "
            f"Ask me anything — for example, why a specific agent or tool was blocked, who the riskiest agent is, "
            f"which prompt injections were caught, or whether the Ed25519 audit chain is intact."
        )
    elif not matched:
        filter_note = f" (filters: {', '.join(filters_applied)})" if filters_applied else ""
        summary = f"I checked all {len(records)} live audit records{filter_note}, and found 0 matching events."
    else:
        latest = matched[-1]
        dec_parts = ", ".join(f"{k}: {v}" for k, v in dec_counter.most_common())
        top_pol = ", ".join(f"{k} ({v})" for k, v in policy_counter.most_common(3)) or "none"
        summary = (
            f"Across {len(records)} live records, {len(matched)} match your query ({dec_parts}). "
            f"Latest example: #{latest.get('seq')} — `{latest.get('agent')}` called `{latest.get('tool')}` on `{latest.get('resource')}` "
            f"→ {latest.get('decision')} (risk {latest.get('risk_score')}/100): {latest.get('reason')}. "
            f"Top policies triggered: {top_pol}."
        )
        if remediations:
            summary += f" Recommended action: {remediations[0]}"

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
        "mode": "forensic-engine",
        "_matched_records": matched,
    }


async def api_investigate(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except (json.JSONDecodeError, ValueError):
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

    question = str(payload.get("question", "")).strip()
    if not question:
        return JSONResponse({"error": "Please provide a non-empty 'question'."}, status_code=400)

    history = payload.get("history")
    if not isinstance(history, list):
        history = []

    records = _read_audit_records(_audit_log_path())
    result = _investigate_audit_log(question, records)
    matched = result.pop("_matched_records", [])

    if records:
        soc_context = _build_live_soc_context(records, matched)
        llm_answer, mode = await _ask_local_ollama_assistant(question, history, soc_context)
        if llm_answer:
            result["summary"] = llm_answer
            result["mode"] = mode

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
