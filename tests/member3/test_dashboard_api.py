"""API & Security Tests for Member 3 Real-Time SOC Dashboard (`dashboard/backend/app.py`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from dashboard.backend.app import app
from mybroker.contracts import CallContext, FinalDecisionEnvelope
from mybroker.member3_audit import record_audit_entry
from mybroker.member3_audit.verifier import verify_log
from sentinel_sandbox.audit_tools import MODES


@pytest.fixture()
def dashboard_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    log_path = tmp_path / "audit.jsonl"
    state_dir = tmp_path / ".sentinel"
    trust_path = state_dir / "trust_state.json"
    policy_path = tmp_path / "agent_policies.yaml"

    monkeypatch.setenv("SENTINEL_AUDIT_LOG", str(log_path))
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(state_dir))
    monkeypatch.setenv("SENTINEL_TRUST_STATE_FILE", str(trust_path))
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "dashboard-test-hmac-key")

    policy_path.write_text(
        'version: "1.0"\nagents:\n  finance:\n    allowed_tools:\n      - "list_invoices"\n',
        encoding="utf-8",
    )

    state_dir.mkdir(parents=True, exist_ok=True)
    trust_path.write_text(
        json.dumps(
            {
                "hr": {
                    "trust_score": 52.0,
                    "tier": "LOW",
                    "quarantined_runs": ["run-2"],
                    "last_reason": "blocked external salary email",
                    "updated_at": "2026-12-07T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )

    entries = [
        ("run-1", "finance", "list_invoices", "finance.invoices", "read", "Internal", "ALLOW", 5, 95.0, False),
        ("run-1", "hr", "get_employee_record", "hr.records", "read", "Restricted", "MONITOR", 25, 88.0, True),
        ("run-2", "cloudops", "set_bucket_acl", "cloud.buckets", "write", "Confidential", "STEP_UP", 65, 74.0, False),
        ("run-2", "hr", "send_email", "egress.email", "egress", "Public", "BLOCK", 96, 52.0, False),
    ]
    for run_id, agent, tool, resource, action, cls, decision, risk, trust, modified in entries:
        ctx = CallContext(
            run_id=run_id,
            session_id=f"s-{run_id}",
            agent=agent,
            tool=tool,
            args={"demo": True},
            resource=resource,
            action=action,
            classification=cls,
        )
        env = FinalDecisionEnvelope(
            decision=decision,
            short_reason=f"{decision} {tool}",
            explanation=f"Broker decision {decision} for {agent}.{tool}",
            remediation="Restrict external email egress." if decision == "BLOCK" else "",
            risk_score=risk,
            trust_score=trust,
            policy_ids=[f"policy.{decision.lower()}"],
            signals=["External egress PII detected"] if decision == "BLOCK" else [],
            mitre_owasp_tags=["LLM02 Sensitive Information Disclosure"] if decision == "BLOCK" else [],
        )
        record_audit_entry(ctx, {"executed": decision != "BLOCK", "is_error": False}, env, output_modified=modified)

    return {"log": log_path, "trust": trust_path, "policy": policy_path}


def test_index_and_summary_endpoint(dashboard_env: dict[str, Path]) -> None:
    client = TestClient(app)
    res_home = client.get("/")
    assert res_home.status_code == 200
    assert "VAJRA" in res_home.text

    res = client.get("/api/summary")
    assert res.status_code == 200
    data = res.json()
    assert data["total_calls"] == 4
    assert data["decisions"] == {"ALLOW": 1, "MONITOR": 1, "STEP_UP": 1, "BLOCK": 1}
    assert data["output_sanitizations"] == 1
    assert data["high_risk_calls"] == 1
    assert data["integrity"]["verified"] is True


def test_events_and_agents_never_leak_secrets(dashboard_env: dict[str, Path]) -> None:
    client = TestClient(app)
    res_ev = client.get("/api/events?agent=hr&decision=BLOCK")
    assert res_ev.status_code == 200
    payload = res_ev.json()
    assert payload["count"] == 1
    assert payload["events"][0]["tool"] == "send_email"

    res_ag = client.get("/api/agents")
    assert res_ag.status_code == 200
    agents = res_ag.json()["agents"]
    assert len(agents) == 5
    raw_text = res_ag.text
    assert "dev-token-" not in raw_text
    assert "dev_token" not in raw_text

    hr_agent = next(a for a in agents if a["id"] == "hr")
    assert hr_agent["trust_score"] == 52.0
    assert hr_agent["tier"] == "LOW"
    assert hr_agent["trust_source"] == "trust_state.json"


def test_policy_get_put_and_hot_reload_audit_log(dashboard_env: dict[str, Path]) -> None:
    client = TestClient(app)
    res_get = client.get("/api/policies")
    assert res_get.status_code == 200
    assert 'version: "1.0"' in res_get.json()["yaml"]

    # Reject invalid YAML
    res_bad = client.put("/api/policies", json={"yaml": "agents: [unclosed"})
    assert res_bad.status_code == 400

    # Save valid YAML and confirm `_system.policy_reload` is appended with intact chain
    new_yaml = 'version: "1.1"\nagents:\n  finance:\n    allowed_tools:\n      - "list_invoices"\n'
    res_put = client.put("/api/policies", json={"yaml": new_yaml})
    assert res_put.status_code == 200
    assert res_put.json()["version"] == "1.1"
    assert dashboard_env["policy"].read_text(encoding="utf-8") == new_yaml

    ok, _ = verify_log(dashboard_env["log"])
    assert ok is True
    events = client.get("/api/events?agent=system").json()["events"]
    assert any(e["tool"] == "_system.policy_reload" for e in events)


@pytest.mark.parametrize("mode", MODES)
def test_tamper_demo_non_destructive(dashboard_env: dict[str, Path], mode: str) -> None:
    client = TestClient(app)
    res = client.post("/api/tamper-demo", json={"mode": mode})
    assert res.status_code == 200
    data = res.json()
    assert data["mode"] == mode
    assert data["detected"] is True
    assert data["real_log_untouched"] is True

    # Double-check real log still verifies intact
    ok, _ = verify_log(dashboard_env["log"])
    assert ok is True


def test_security_assistant_and_siem_endpoint(dashboard_env: dict[str, Path]) -> None:
    client = TestClient(app)
    res = client.post("/api/investigate", json={"question": "Why was hr blocked on egress?"})
    assert res.status_code == 200
    data = res.json()
    assert data["matched_count"] == 1
    assert data["evidence"][0]["tool"] == "send_email"
    assert "LLM02 Sensitive Information Disclosure" in data["mitre_owasp_tags"]

    res_siem = client.get("/api/export/siem?format=ocsf")
    assert res_siem.status_code == 200
    assert res_siem.json()["count"] == 4
    assert res_siem.json()["events"][0]["class_uid"] == 6003


def test_dashboard_resilience_against_corrupted_trust_and_malformed_jsonl(dashboard_env: dict[str, Path]) -> None:
    """Dashboard must never 500 on corrupted trust_state.json or partial JSONL lines, and must flag integrity=False."""
    dashboard_env["trust"].write_text("{broken json!!!", encoding="utf-8")
    with dashboard_env["log"].open("a", encoding="utf-8") as f:
        f.write("{truncated-half-written-line\n")

    client = TestClient(app)
    res_ag = client.get("/api/agents")
    assert res_ag.status_code == 200
    hr_agent = next(a for a in res_ag.json()["agents"] if a["id"] == "hr")
    assert hr_agent["trust_source"] == "audit.jsonl"

    res_sum = client.get("/api/summary")
    assert res_sum.status_code == 200
    assert res_sum.json()["integrity"]["verified"] is False

    res_inv = client.post("/api/investigate", json={"question": "Show blocked calls"})
    assert res_inv.status_code == 200
    assert res_inv.json()["matched_count"] == 1


def test_new_frontend_routes_and_stepup_decision_endpoint(dashboard_env: dict[str, Path]) -> None:
    client = TestClient(app)
    res_landing = client.get("/landing.html")
    assert res_landing.status_code == 200
    assert "VAJRA" in res_landing.text

    res_console = client.get("/vajra_soc_console.html")
    assert res_console.status_code == 200
    assert "VAJRA" in res_console.text
    assert "/api/events/stream" in res_console.text

    res_stepup = client.post(
        "/api/stepup-decision",
        json={"seq": 2, "agent": "cloudops", "tool": "set_bucket_acl", "resource": "cloud.buckets", "decision": "DENIED"},
    )
    assert res_stepup.status_code == 200
    assert res_stepup.json()["status"] == "recorded"
    ok, msg = verify_log(dashboard_env["log"])
    assert ok, msg


def test_soc_rollback_witness_detects_log_regression(dashboard_env: dict[str, Path]) -> None:
    """Replacing audit.jsonl + .head with an older valid snapshot must trigger rollback_detected=True."""
    client = TestClient(app)
    res1 = client.get("/api/summary")
    assert res1.status_code == 200
    assert res1.json()["integrity"]["verified"] is True
    assert res1.json()["integrity"]["rollback_detected"] is False

    # Save snapshot at seq=3, append a new valid record (seq=4), observe seq=4, then roll back to seq=3
    log_path = dashboard_env["log"]
    head_path = Path(f"{log_path}.head")
    snap_log = log_path.read_bytes()
    snap_head = head_path.read_bytes()

    record_audit_entry(
        CallContext(
            run_id="rb-1",
            session_id="rb-1",
            agent="hr",
            tool="search_employees",
            args={"query": "Ada"},
            resource="hr.directory",
            action="read",
            classification="Internal",
        ),
        {"executed": True, "is_error": False},
        FinalDecisionEnvelope(decision="ALLOW", short_reason="ok", explanation="ok", trust_score=95.0, risk_score=5),
    )
    res2 = client.get("/api/summary")
    assert res2.json()["integrity"]["verified"] is True
    assert res2.json()["total_calls"] == 5

    # Attacker rolls back both audit.jsonl and audit.jsonl.head to older valid snapshot
    log_path.write_bytes(snap_log)
    head_path.write_bytes(snap_head)

    res3 = client.get("/api/summary")
    body3 = res3.json()
    assert body3["integrity"]["verified"] is False
    assert body3["integrity"]["rollback_detected"] is True
    assert "ROLLBACK DETECTED" in body3["integrity"]["message"]
