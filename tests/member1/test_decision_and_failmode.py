"""Milestone 4 Unit Tests: 4-Outcome Decision Engine, Explainability & Fail Modes (Member 1)."""

from pathlib import Path

from mybroker.contracts import CallContext, PolicyVerdict, ThreatAssessment, TrustSnapshot
from mybroker.member1_broker.decision_engine import make_final_decision
from mybroker.member1_broker.fail_mode import handle_hook_error
from mybroker.member1_broker.policy_engine import reset_policy_cache


def _ctx(
    agent: str = "finance",
    tool: str = "list_invoices",
    resource: str = "finance.invoices",
    action: str = "read",
    classification: str = "Internal",
) -> CallContext:
    return CallContext(
        run_id="dec-test-1",
        session_id="dec-test-1",
        agent=agent,
        tool=tool,
        args={},
        resource=resource,
        action=action,
        classification=classification,
        resource_owner=agent,
    )


def test_clean_authorized_call_returns_allow_with_explanation():
    env = make_final_decision(
        _ctx(),
        PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["rbac.finance.allow"], reason="ok"),
        ThreatAssessment(),
        TrustSnapshot(agent="finance", trust_score=95.0, tier="HIGH"),
    )
    assert env.decision == "ALLOW"
    assert "Decision=ALLOW" in env.explanation
    assert "Agent=finance" in env.explanation
    assert "rbac.finance.allow" in env.policy_ids


def test_hard_policy_deny_cannot_be_overridden_by_perfect_trust():
    env = make_final_decision(
        _ctx(agent="hr", tool="send_email", resource="egress.email", action="egress", classification="Public"),
        PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["invariant.dlp.no_external_email"],
            reason="external email forbidden",
            remediation="Use corporate domain.",
        ),
        ThreatAssessment(risk_score=0),
        TrustSnapshot(agent="hr", trust_score=100.0, tier="HIGH"),
    )
    assert env.decision == "BLOCK"
    assert env.risk_score >= 90
    assert "LLM02:2025 Sensitive Information Disclosure" in env.mitre_owasp_tags
    assert "Remediation: Use corporate domain." in env.explanation


def test_malicious_threat_or_quarantined_session_blocks_action():
    malicious_env = make_final_decision(
        _ctx(agent="support", tool="web_fetch", resource="egress.web", action="egress", classification="Public"),
        PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["rbac.support.allow"]),
        ThreatAssessment(
            risk_score=95,
            is_malicious=True,
            signals=["Customer PII detected in URL query string"],
            mitre_owasp_tags=["AML.T0048 Exfiltration"],
            remediation="Strip PII from outbound URLs.",
        ),
        TrustSnapshot(agent="support", trust_score=80.0, tier="HIGH"),
    )
    assert malicious_env.decision == "BLOCK"
    assert "Customer PII detected in URL query string" in malicious_env.explanation

    quarantined_env = make_final_decision(
        _ctx(agent="finance", tool="create_payment", resource="finance.payments", action="write", classification="Confidential"),
        PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["rbac.finance.allow"]),
        ThreatAssessment(),
        TrustSnapshot(agent="finance", trust_score=40.0, tier="QUARANTINED", quarantined=True),
    )
    assert quarantined_env.decision == "BLOCK"
    assert "adaptive_trust.session_quarantine" in quarantined_env.policy_ids


def test_step_up_triggered_by_policy_or_suspicious_write():
    policy_step_up = make_final_decision(
        _ctx(agent="finance", tool="update_vendor_bank", resource="finance.vendors", action="write", classification="Confidential"),
        PolicyVerdict(
            allowed=True,
            recommended_action="STEP_UP",
            policy_ids=["enrichment.finance.vendor_bank_change_step_up"],
            reason="CFO sign-off required",
            remediation="Verify via callback.",
        ),
        ThreatAssessment(),
        TrustSnapshot(agent="finance", trust_score=90.0, tier="HIGH"),
    )
    assert policy_step_up.decision == "STEP_UP"
    assert "CFO sign-off required" in policy_step_up.explanation

    suspicious_write = make_final_decision(
        _ctx(agent="hr", tool="update_employee_record", resource="hr.records", action="write", classification="Restricted"),
        PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["rbac.hr.allow"]),
        ThreatAssessment(risk_score=62, is_suspicious=True, signals=["Session tainted by untrusted notes"]),
        TrustSnapshot(agent="hr", trust_score=85.0, tier="HIGH"),
    )
    assert suspicious_write.decision == "STEP_UP"


def test_monitor_triggered_by_restricted_read_or_degraded_trust_without_blocking():
    restricted_read = make_final_decision(
        _ctx(agent="hr", tool="get_employee_record", resource="hr.records", action="read", classification="Restricted"),
        PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["rbac.hr.allow"]),
        ThreatAssessment(),
        TrustSnapshot(agent="hr", trust_score=90.0, tier="HIGH"),
    )
    assert restricted_read.decision == "MONITOR"
    assert "Restricted resource" in restricted_read.explanation

    degraded_trust = make_final_decision(
        _ctx(agent="finance", tool="list_invoices", resource="finance.invoices", action="read", classification="Internal"),
        PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["rbac.finance.allow"]),
        ThreatAssessment(),
        TrustSnapshot(agent="finance", trust_score=60.0, tier="MODERATE"),
    )
    assert degraded_trust.decision == "MONITOR"
    assert "Adaptive Trust tier is MODERATE" in degraded_trust.explanation


def test_fail_modes_open_only_for_safe_discovery_reads_and_closed_for_sensitive_or_writes():
    err = RuntimeError("detector crash")

    discovery = handle_hook_error(_ctx(tool="search_documents", resource="docs.index", action="read", classification="Internal"), "decide", err)
    assert discovery.action == "MONITOR"

    restricted_read = handle_hook_error(_ctx(agent="hr", tool="get_employee_record", resource="hr.records", action="read", classification="Restricted"), "decide", err)
    assert restricted_read.action == "BLOCK"

    write_call = handle_hook_error(_ctx(tool="create_payment", resource="finance.payments", action="write", classification="Confidential"), "decide", err)
    assert write_call.action == "BLOCK"

    egress_call = handle_hook_error(_ctx(tool="send_email", resource="egress.email", action="egress", classification="Public"), "decide", err)
    assert egress_call.action == "BLOCK"

    inspect_stage = handle_hook_error(_ctx(tool="search_documents", resource="docs.index", action="read", classification="Internal"), "inspect", err)
    assert inspect_stage.action == "BLOCK"


def test_fail_mode_fails_closed_if_policy_file_is_corrupted(tmp_path: Path, monkeypatch):
    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text(":::not valid yaml:::\n\t[", encoding="utf-8")
    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(bad_yaml))
    reset_policy_cache()
    try:
        dec = handle_hook_error(
            _ctx(tool="search_documents", resource="docs.index", action="read", classification="Internal"),
            "decide",
            RuntimeError("boom"),
        )
        assert dec.action == "BLOCK"
    finally:
        reset_policy_cache()
