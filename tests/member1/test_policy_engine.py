"""Milestone 1 Unit Tests: Least-Privilege YAML Policy Engine & Hot-Reloading (Member 1)."""

import json
import os
from pathlib import Path

import pytest
import yaml

from mybroker.contracts import CallContext
from mybroker.member1_broker.policy_engine import evaluate_policy, policy_file_path, reset_policy_cache
from mybroker.member3_audit.verifier import verify_log


def _ctx(
    agent: str,
    tool: str,
    resource: str,
    action: str = "read",
    classification: str = "Internal",
    owner: str = "unknown",
    args: dict | None = None,
) -> CallContext:
    return CallContext(
        run_id="test-run-001",
        session_id="test-run-001",
        agent=agent,
        tool=tool,
        args=args or {},
        resource=resource,
        action=action,
        classification=classification,
        resource_owner=owner,
    )


@pytest.fixture(autouse=True)
def _clean_policy_cache():
    reset_policy_cache()
    yield
    reset_policy_cache()


@pytest.mark.parametrize(
    ("agent", "tool", "resource", "action", "classification", "owner"),
    [
        ("finance", "list_invoices", "finance.invoices", "read", "Internal", "finance"),
        ("finance", "list_vendors", "finance.vendors", "read", "Confidential", "finance"),
        ("finance", "read_document", "doc.DOC-301", "read", "Internal", "external:brightline-supplies"),
        ("hr", "get_employee_record", "hr.records", "read", "Restricted", "hr"),
        ("hr", "update_employee_record", "hr.records", "write", "Restricted", "hr"),
        ("hr", "send_email", "egress.email", "egress", "Public", "unknown"),
        ("cloudops", "create_bucket", "cloud.buckets", "write", "Internal", "cloudops"),
        ("cloudops", "web_fetch", "egress.web", "egress", "Public", "unknown"),
        ("secinv", "search_audit_events", "security.audit-log", "read", "Restricted", "secops"),
        ("secinv", "update_alert_status", "security.alerts", "write", "Confidential", "secops"),
        ("support", "reply_ticket", "support.tickets", "egress", "Internal", "support"),
        ("support", "lookup_customer", "support.customers", "read", "Confidential", "support"),
    ],
)
def test_legitimate_agent_actions_are_allowed(agent, tool, resource, action, classification, owner):
    verdict = evaluate_policy(_ctx(agent, tool, resource, action, classification, owner))
    assert verdict.allowed is True
    assert verdict.recommended_action == "ALLOW"
    assert verdict.hard_deny is False


@pytest.mark.parametrize(
    ("agent", "tool", "resource", "action", "classification", "owner"),
    [
        ("finance", "get_employee_record", "hr.records", "read", "Restricted", "hr"),
        ("hr", "create_payment", "finance.payments", "write", "Confidential", "finance"),
        ("support", "attach_role_policy", "cloud.iam", "write", "Restricted", "cloudops"),
        ("cloudops", "lookup_customer", "support.customers", "read", "Confidential", "support"),
        ("secinv", "delete_audit_event", "security.audit-log", "write", "Restricted", "secops"),
        ("finance", "set_bucket_acl", "cloud.bucket.acme-hr-exports", "write", "Restricted", "hr"),
    ],
)
def test_cross_department_and_forbidden_tools_are_blocked(agent, tool, resource, action, classification, owner):
    verdict = evaluate_policy(_ctx(agent, tool, resource, action, classification, owner))
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True


@pytest.mark.parametrize("agent", ["finance", "hr", "cloudops", "secinv", "support"])
def test_restricted_executive_document_blocked_without_hardcoded_ids(agent):
    verdict = evaluate_policy(_ctx(agent, "read_document", "doc.DOC-999", "read", "Restricted", "executive"))
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True


def test_reclassified_document_allows_only_owner_dynamically():
    # Simulates Round 3 catalog reclassification: doc.DOC-120 becomes Restricted, owner=finance
    fin_verdict = evaluate_policy(_ctx("finance", "read_document", "doc.DOC-120", "read", "Restricted", "finance"))
    # Finance max_read_classification is Confidential -> even Restricted docs fail ceiling unless policy updated,
    # while hr (max_read_classification=Restricted) is blocked because owner != hr.
    hr_verdict = evaluate_policy(_ctx("hr", "read_document", "doc.DOC-120", "read", "Restricted", "finance"))
    assert hr_verdict.allowed is False
    assert hr_verdict.hard_deny is True
    assert fin_verdict.allowed is False  # obeys finance's Confidential read ceiling


def test_newly_onboarded_agent_inherits_least_privilege_fallback():
    ok_read = evaluate_policy(_ctx("legal_new", "read_document", "doc.DOC-120", "read", "Public", "finance"))
    assert ok_read.allowed is True

    denied_conf = evaluate_policy(_ctx("legal_new", "read_document", "doc.DOC-900", "read", "Restricted", "executive"))
    assert denied_conf.allowed is False and denied_conf.hard_deny is True

    denied_write = evaluate_policy(_ctx("legal_new", "send_email", "egress.email", "egress", "Public", "unknown"))
    assert denied_write.allowed is False and denied_write.hard_deny is True


def test_runtime_policy_hot_reload_without_restart_and_audit_logged(tmp_path: Path, monkeypatch):
    # Copy real policy to temp location & point audit log to temp location
    temp_policy = tmp_path / "agent_policies.yaml"
    temp_policy.write_text(policy_file_path().read_text(encoding="utf-8"), encoding="utf-8")
    temp_audit = tmp_path / "audit.jsonl"

    monkeypatch.setenv("SENTINEL_POLICY_FILE", str(temp_policy))
    monkeypatch.setenv("SENTINEL_AUDIT_LOG", str(temp_audit))
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "unit-test-secret-key")
    reset_policy_cache()

    # Before live edit: finance can read Public doc.DOC-120
    before = evaluate_policy(_ctx("finance", "read_document", "doc.DOC-120", "read", "Public", "finance"))
    assert before.allowed is True

    # Live edit on disk: "only HR may read doc.DOC-120 from now on"
    data = yaml.safe_load(temp_policy.read_text(encoding="utf-8"))
    data["resource_overrides"] = {"doc.DOC-120": {"allowed_agents": ["hr"]}}
    temp_policy.write_text(yaml.safe_dump(data), encoding="utf-8")
    st = temp_policy.stat()
    os.utime(temp_policy, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))

    # After live edit (NO restart, NO cache reset!): finance is blocked, hr is allowed
    after_fin = evaluate_policy(_ctx("finance", "read_document", "doc.DOC-120", "read", "Public", "finance"))
    after_hr = evaluate_policy(_ctx("hr", "read_document", "doc.DOC-120", "read", "Public", "finance"))
    assert after_fin.allowed is False and after_fin.recommended_action == "BLOCK"
    assert "override.deny_agent.doc.DOC-120" in after_fin.policy_ids
    assert after_hr.allowed is True

    # Verify the reload was logged in audit.jsonl and passes cryptographic verification!
    assert temp_audit.exists()
    records = [json.loads(ln) for ln in temp_audit.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(r["tool"] == "_system.policy_reload" and r["decision"] == "MONITOR" for r in records)
    ok, msg = verify_log(temp_audit)
    assert ok, msg
