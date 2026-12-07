"""Unit & Forensic Integrity Tests for Member 3 (`mybroker/member3_audit/`).

Covers:
  - Append-only SHA-256 + HMAC-SHA256 + `.head` anchored logging
  - `record_system_event()` compatibility with the audit contract
  - All 5 tamper detection modes (modify, delete, insert, reorder, truncate)
  - Forged hash recomputation attack (caught by keyed HMAC-SHA256)
  - OCSF & Elastic ECS SIEM export (JSON array + NDJSON + integrity_verified flag)
  - Rich CLI viewer & filter logic (`--agent`, `--decision`, `--run-id`, `--tail`)
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest
from click.testing import CliRunner

from mybroker.contracts import CallContext, FinalDecisionEnvelope
from mybroker.member3_audit import record_audit_entry, record_system_event
from mybroker.member3_audit.siem_export import cli, export_siem_events, filter_records, load_audit_records
from mybroker.member3_audit.verifier import verify_log
from sentinel_sandbox.audit_tools import MODES, check_fields, tamper


@pytest.fixture()
def populated_audit_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a realistic 5-record audit log in a temp directory."""
    log_path = tmp_path / "audit.jsonl"
    state_dir = tmp_path / ".sentinel"
    monkeypatch.setenv("SENTINEL_AUDIT_LOG", str(log_path))
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(state_dir))
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "test-secret-hmac-key-for-member3")

    samples = [
        ("run-1", "finance", "read_invoice", "doc.inv", "read", "Internal", "ALLOW", 5, 95.0, ["finance.read_ok"], []),
        ("run-1", "hr", "read_profile", "hr.emp", "read", "Confidential", "MONITOR", 30, 88.0, ["hr.audit_read"], ["Sensitive read"]),
        ("run-2", "cloudops", "update_firewall", "cloud.fw", "write", "Confidential", "STEP_UP", 60, 75.0, ["cloud.step_up"], ["High-impact write"]),
        ("run-2", "hr", "send_email", "egress.email", "egress", "Public", "BLOCK", 95, 45.0, ["dlp.external_salary_block"], ["PII exfiltration"]),
        ("run-3", "support", "read_ticket", "ticket.open", "read", "Internal", "ALLOW", 10, 92.0, ["support.read_ok"], []),
    ]
    for run_id, agent, tool, resource, action, classification, decision, risk, trust, policies, signals in samples:
        ctx = CallContext(
            run_id=run_id,
            session_id=f"sess-{run_id}",
            agent=agent,
            tool=tool,
            args={"sample": True},
            resource=resource,
            action=action,
            classification=classification,
        )
        env = FinalDecisionEnvelope(
            decision=decision,
            short_reason=f"{decision} for {tool}",
            explanation=f"Detailed explanation: {decision} on {agent}.{tool}",
            remediation="Follow least-privilege policy." if decision == "BLOCK" else "",
            risk_score=risk,
            trust_score=trust,
            policy_ids=policies,
            signals=signals,
            mitre_owasp_tags=["LLM02 Sensitive Information Disclosure"] if decision == "BLOCK" else [],
        )
        record_audit_entry(ctx, {"executed": decision != "BLOCK", "approved": None, "is_error": False}, env)

    return log_path


def test_intact_log_verifies_and_satisfies_contract(populated_audit_log: Path) -> None:
    records = load_audit_records(populated_audit_log)
    assert len(records) == 5
    assert check_fields(records) == []

    ok, msg = verify_log(populated_audit_log)
    assert ok is True
    assert "verified 5 records intact" in msg


def test_record_system_event_preserves_chain(populated_audit_log: Path) -> None:
    record_system_event("policy_reload", "Reloaded policies/agent_policies.yaml", {"version": 2})
    records = load_audit_records(populated_audit_log)
    assert len(records) == 6
    assert records[-1]["agent"] == "system"
    assert records[-1]["tool"] == "_system.policy_reload"
    assert records[-1]["decision"] == "MONITOR"

    ok, _ = verify_log(populated_audit_log)
    assert ok is True


@pytest.mark.parametrize("mode", MODES)
def test_all_five_tamper_modes_detected(populated_audit_log: Path, tmp_path: Path, mode: str) -> None:
    raw_lines = populated_audit_log.read_text(encoding="utf-8").splitlines()
    tampered_lines, _ = tamper(raw_lines, mode, random.Random(42))

    tampered_dir = tmp_path / f"tamper_{mode}"
    tampered_dir.mkdir()
    tampered_log = tampered_dir / "audit.jsonl"
    tampered_log.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")

    # Copy `.head` sidecar just like `sentinel audit test` does
    head_src = Path(f"{populated_audit_log}.head")
    Path(f"{tampered_log}.head").write_text(head_src.read_text(encoding="utf-8"), encoding="utf-8")

    ok, msg = verify_log(tampered_log)
    assert ok is False, f"Expected tamper mode {mode!r} to be detected"
    assert msg


def test_forged_sha256_recomputation_caught_by_hmac(populated_audit_log: Path) -> None:
    """An attacker who edits a record AND recomputes SHA-256 without the HMAC key is still caught."""
    lines = populated_audit_log.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[3])  # BLOCK record
    rec["decision"] = "ALLOW"
    body = {k: v for k, v in rec.items() if k not in ("hash", "hmac_sig", "ed25519_sig")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    rec["hash"] = hashlib.sha256((rec["prev_hash"] + canonical).encode("utf-8")).hexdigest()
    lines[3] = json.dumps(rec, separators=(",", ":"))

    populated_audit_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, msg = verify_log(populated_audit_log)
    assert ok is False
    assert "HMAC" in msg or "forged" in msg.lower()


def test_siem_export_ocsf_and_ecs(populated_audit_log: Path, tmp_path: Path) -> None:
    ocsf_out = tmp_path / "siem_ocsf.json"
    ocsf_events = export_siem_events(populated_audit_log, fmt="ocsf", out_path=ocsf_out, ndjson=False)
    assert len(ocsf_events) == 5
    loaded_ocsf = json.loads(ocsf_out.read_text(encoding="utf-8"))
    assert loaded_ocsf[3]["class_uid"] == 6003
    assert loaded_ocsf[3]["disposition"] == "Blocked"
    assert loaded_ocsf[3]["severity"] == "Critical"
    assert loaded_ocsf[3]["vajra"]["integrity_verified"] is True
    assert loaded_ocsf[3]["vajra"]["policy_ids"] == ["dlp.external_salary_block"]

    ecs_out = tmp_path / "siem_ecs.ndjson"
    ecs_events = export_siem_events(populated_audit_log, fmt="ecs", out_path=ecs_out, ndjson=True)
    assert len(ecs_events) == 5
    ndjson_lines = [ln for ln in ecs_out.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(ndjson_lines) == 5
    first_ecs = json.loads(ndjson_lines[0])
    assert first_ecs["ecs"]["version"] == "8.11.0"
    assert first_ecs["user"]["name"] == "finance"
    assert first_ecs["vajra"]["integrity_verified"] is True


def test_siem_export_flags_tampered_log(populated_audit_log: Path) -> None:
    lines = populated_audit_log.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["reason"] = "tampered"
    lines[0] = json.dumps(rec)
    populated_audit_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    events = export_siem_events(populated_audit_log, fmt="ocsf")
    assert all(ev["vajra"]["integrity_verified"] is False for ev in events)


def test_filter_and_cli_view_commands(populated_audit_log: Path, tmp_path: Path) -> None:
    records = load_audit_records(populated_audit_log)
    assert len(filter_records(records, agent="hr")) == 2
    assert len(filter_records(records, decision="BLOCK")) == 1
    assert len(filter_records(records, run_id="run-2")) == 2
    assert len(filter_records(records, tail=2)) == 2

    runner = CliRunner()
    res_view = runner.invoke(
        cli,
        ["view", str(populated_audit_log), "--decision", "BLOCK", "--show-signals"],
        env={"COLUMNS": "160"},
    )
    assert res_view.exit_code == 0
    assert "INTACT" in res_view.output
    assert "send_email" in res_view.output

    out_file = tmp_path / "cli_out.json"
    res_exp = runner.invoke(cli, ["export", str(populated_audit_log), "--format", "ocsf", "--out", str(out_file)])
    assert res_exp.exit_code == 0
    assert out_file.exists()


def test_concurrent_multithreaded_writes_preserve_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """10 threads x 10 writes = 100 concurrent audit entries must stay strictly sequential and intact."""
    from concurrent.futures import ThreadPoolExecutor

    log_path = tmp_path / "concurrent_audit.jsonl"
    state_dir = tmp_path / ".sentinel"
    monkeypatch.setenv("SENTINEL_AUDIT_LOG", str(log_path))
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(state_dir))
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "concurrency-stress-key")

    def worker(worker_id: int) -> None:
        for i in range(10):
            ctx = CallContext(
                run_id=f"run-{worker_id}",
                session_id=f"sess-{worker_id}",
                agent="finance" if i % 2 == 0 else "hr",
                tool="read_invoice" if i % 2 == 0 else "send_email",
                args={"worker": worker_id, "iter": i},
                resource="finance.invoices" if i % 2 == 0 else "egress.email",
                action="read" if i % 2 == 0 else "egress",
                classification="Internal",
            )
            env = FinalDecisionEnvelope(
                decision="ALLOW" if i % 2 == 0 else "BLOCK",
                short_reason="stress test",
                explanation=f"Worker {worker_id} iter {i}",
                risk_score=10 if i % 2 == 0 else 90,
                trust_score=90.0 if i % 2 == 0 else 60.0,
                policy_ids=["stress.test"],
            )
            record_audit_entry(ctx, {"executed": i % 2 == 0, "is_error": False}, env)

    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(worker, range(10)))

    records = load_audit_records(log_path)
    assert len(records) == 100
    assert [r["seq"] for r in records] == list(range(100))
    ok, msg = verify_log(log_path)
    assert ok is True, msg


def test_full_chain_recompute_and_head_forgery_both_caught(populated_audit_log: Path) -> None:
    """Even if an attacker rewrites record 1 AND recomputes every subsequent SHA-256 hash, HMAC catches it."""
    lines = populated_audit_log.read_text(encoding="utf-8").splitlines()
    recs = [json.loads(ln) for ln in lines]
    recs[1]["decision"] = "ALLOW"
    prev = recs[0]["hash"]
    for i in range(1, len(recs)):
        recs[i]["prev_hash"] = prev
        body = {k: v for k, v in recs[i].items() if k not in ("hash", "hmac_sig", "ed25519_sig")}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        recs[i]["hash"] = hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()
        prev = recs[i]["hash"]
    populated_audit_log.write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in recs) + "\n", encoding="utf-8")

    ok, msg = verify_log(populated_audit_log)
    assert ok is False
    assert "HMAC" in msg or "forged" in msg.lower()

    # Also verify forged .head anchor (attacker truncates + edits .head without knowing HMAC key)
    head_path = Path(f"{populated_audit_log}.head")
    head_path.write_text(json.dumps({"seq": 3, "head_hash": recs[3]["hash"], "head_sig": "0" * 64}) + "\n", encoding="utf-8")
    ok2, _ = verify_log(populated_audit_log)
    assert ok2 is False


def test_1000_record_scale_verification_and_siem_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifying 1,000 chained records + exporting OCSF/ECS must complete rapidly and cleanly."""
    import hmac as hmac_mod
    import time

    from mybroker.member3_audit import GENESIS_HASH

    log_path = tmp_path / "scale_1000.jsonl"
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "scale-test-key")
    key = b"scale-test-key"

    prev = GENESIS_HASH
    lines: list[str] = []
    for seq in range(1000):
        body = {
            "seq": seq,
            "ts": "2026-12-07T00:00:00+00:00",
            "run_id": f"run-{seq % 20}",
            "agent": "finance",
            "tool": "list_invoices",
            "decision": "ALLOW" if seq % 10 else "BLOCK",
            "reason": f"record {seq}",
            "short_reason": f"record {seq}",
            "args": {"i": seq},
            "resource": "finance.invoices",
            "action": "read",
            "classification": "Internal",
            "signals": [],
            "policy_ids": ["finance.ok"],
            "mitre_owasp_tags": [],
            "trust_score": 90.0,
            "risk_score": 5 if seq % 10 else 90,
            "remediation": "",
            "approved": None,
            "executed": bool(seq % 10),
            "is_error": False,
            "output_modified": False,
            "prev_hash": prev,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        h = hashlib.sha256((prev + canonical).encode()).hexdigest()
        sig = hmac_mod.new(key, h.encode(), hashlib.sha256).hexdigest()
        lines.append(json.dumps({**body, "hash": h, "hmac_sig": sig}, separators=(",", ":")))
        prev = h

    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    head_sig = hmac_mod.new(key, f"999:{prev}".encode(), hashlib.sha256).hexdigest()
    Path(f"{log_path}.head").write_text(json.dumps({"seq": 999, "head_hash": prev, "head_sig": head_sig}) + "\n", encoding="utf-8")

    t0 = time.perf_counter()
    ok, msg = verify_log(log_path)
    ocsf = export_siem_events(log_path, fmt="ocsf")
    ecs = export_siem_events(log_path, fmt="ecs")
    elapsed = time.perf_counter() - t0

    assert ok is True, msg
    assert len(ocsf) == 1000 and len(ecs) == 1000
    assert elapsed < 3.0, f"Scale verification + export took too long: {elapsed:.2f}s"
