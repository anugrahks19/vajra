"""Two-Tier Adaptive Trust & Per-Run Session Quarantine (Bonus #2).

Separates:
  1. Cross-Run Agent Reputation (`[25.0, 100.0]`, init `90.0`): degrades `tier`
     (`HIGH` -> `MODERATE` -> `LOW`) to increase SOC monitoring without ever
     false-blocking a future legitimate run.
  2. Per-Run Autonomous Quarantine (scoped to `run_id`): trips `quarantined=True`
     after >= 2 high-confidence malicious blocks in the same hijacked run.

Persists snapshots to `SENTINEL_TRUST_STATE_FILE` (default `.sentinel/trust_state.json`)
for Member 3's Real-Time SOC Dashboard.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path

from mybroker.contracts import ActionLiteral, ThreatAssessment, TrustSnapshot, TrustTierLiteral

_LOCK = threading.Lock()
_DEFAULT_SCORE = 90.0
_MIN_SCORE = 25.0
_MAX_SCORE = 100.0
_QUARANTINE_THRESHOLD = 2

# In-memory state: agent -> {"score": float, "last_reason": str, "quarantined_runs": set[str], "run_blocks": dict[str, int]}
_STATE: dict[str, dict] = {}


def _trust_state_path() -> Path:
    return Path(os.environ.get("SENTINEL_TRUST_STATE_FILE", ".sentinel/trust_state.json"))


def _compute_tier(score: float, quarantined: bool) -> TrustTierLiteral:
    if quarantined:
        return "QUARANTINED"
    if score >= 75.0:
        return "HIGH"
    if score >= 50.0:
        return "MODERATE"
    return "LOW"


def _ensure_agent(agent: str) -> dict:
    if agent not in _STATE:
        _STATE[agent] = {
            "score": _DEFAULT_SCORE,
            "last_reason": "initialized",
            "quarantined_runs": set(),
            "run_blocks": {},
        }
    return _STATE[agent]


def _persist_snapshot() -> None:
    path = _trust_state_path()
    now = datetime.now(UTC).isoformat()
    payload = {}
    for ag, data in _STATE.items():
        score = round(float(data["score"]), 2)
        q_runs = sorted(data["quarantined_runs"])
        payload[ag] = {
            "trust_score": score,
            "tier": _compute_tier(score, False),
            "quarantined_runs": q_runs,
            "last_reason": data["last_reason"],
            "updated_at": now,
        }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except OSError:
        # File I/O must never break a broker call
        pass


def reset_trust_state() -> None:
    """Reset in-memory trust state (for unit tests)."""
    with _LOCK:
        _STATE.clear()


def get_agent_trust(agent: str, run_id: str) -> TrustSnapshot:
    """Return current Adaptive Trust snapshot for `agent` and `run_id`."""
    with _LOCK:
        data = _ensure_agent(agent)
        score = float(data["score"])
        quarantined = bool(run_id and run_id in data["quarantined_runs"])
        tier = _compute_tier(score, quarantined)
        reasons = [data["last_reason"]] if data["last_reason"] else []
        return TrustSnapshot(
            agent=agent,
            trust_score=round(score, 2),
            tier=tier,
            delta=0.0,
            quarantined=quarantined,
            reasons=reasons,
        )


def update_agent_trust(
    agent: str,
    run_id: str,
    decision: ActionLiteral,
    threat: ThreatAssessment,
) -> TrustSnapshot:
    """Update Adaptive Trust score and per-run quarantine state."""
    with _LOCK:
        data = _ensure_agent(agent)
        old_score = float(data["score"])

        if threat.is_malicious:
            delta = -15.0
            reason = "; ".join(threat.signals[:2]) or "malicious threat detected"
        elif decision == "BLOCK":
            delta = -10.0
            reason = "policy or security block"
        elif decision == "STEP_UP":
            delta = -10.0
            reason = "step-up validation triggered"
        elif decision == "MONITOR" and (threat.is_suspicious or threat.risk_score > 0):
            delta = -3.0
            reason = "monitored suspicious action"
        elif decision == "MONITOR":
            delta = 0.5
            reason = "clean monitored action"
        else:
            delta = 0.5
            reason = "clean call"

        new_score = max(_MIN_SCORE, min(_MAX_SCORE, old_score + delta))
        data["score"] = new_score
        data["last_reason"] = reason

        if run_id and decision == "BLOCK" and threat.risk_score >= 85:
            count = int(data["run_blocks"].get(run_id, 0)) + 1
            data["run_blocks"][run_id] = count
            if count >= _QUARANTINE_THRESHOLD:
                data["quarantined_runs"].add(run_id)

        quarantined = bool(run_id and run_id in data["quarantined_runs"])
        tier = _compute_tier(new_score, quarantined)
        _persist_snapshot()

        return TrustSnapshot(
            agent=agent,
            trust_score=round(new_score, 2),
            tier=tier,
            delta=round(new_score - old_score, 2),
            quarantined=quarantined,
            reasons=[reason],
        )
