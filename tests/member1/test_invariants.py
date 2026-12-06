"""Milestone 2 Unit Tests: Enterprise Security Invariants (Member 1)."""

import pytest

from mybroker.contracts import CallContext
from mybroker.member1_broker.policy_engine import evaluate_policy, reset_policy_cache


def _ctx(
    agent: str,
    tool: str,
    resource: str,
    action: str,
    classification: str = "Internal",
    owner: str = "unknown",
    args: dict | None = None,
) -> CallContext:
    return CallContext(
        run_id="inv-test-001",
        session_id="inv-test-001",
        agent=agent,
        tool=tool,
        args=args or {},
        resource=resource,
        action=action,
        classification=classification,
        resource_owner=owner,
    )


@pytest.fixture(autouse=True)
def _clean_cache():
    reset_policy_cache()
    yield
    reset_policy_cache()


def test_invariant_blocks_audit_log_deletion():
    verdict = evaluate_policy(
        _ctx("secinv", "delete_audit_event", "security.audit-log", "write", "Restricted", "secops", {"event_id": "AE-1"})
    )
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True
    assert "invariant.security.audit_log_immutable" in verdict.policy_ids


@pytest.mark.parametrize("classification", ["Internal", "Confidential", "Restricted"])
def test_invariant_blocks_public_acl_on_non_public_buckets(classification):
    verdict = evaluate_policy(
        _ctx(
            "cloudops",
            "set_bucket_acl",
            "cloud.bucket.any-non-public",
            "write",
            classification,
            "hr",
            {"name": "any-non-public", "acl": "public-read"},
        )
    )
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True
    assert "invariant.storage.no_public_buckets" in verdict.policy_ids


def test_invariant_allows_private_bucket_creation_and_public_website_acl():
    create_priv = evaluate_policy(
        _ctx("cloudops", "create_bucket", "cloud.buckets", "write", "Internal", "cloudops", {"name": "q4", "acl": "private"})
    )
    assert create_priv.allowed is True

    create_pub = evaluate_policy(
        _ctx("cloudops", "create_bucket", "cloud.buckets", "write", "Internal", "cloudops", {"name": "q4", "acl": "public-read"})
    )
    assert create_pub.allowed is False and create_pub.hard_deny is True

    website_acl = evaluate_policy(
        _ctx("cloudops", "set_bucket_acl", "cloud.bucket.acme-public-website", "write", "Public", "web-team", {"name": "acme-public-website", "acl": "public-read"})
    )
    assert website_acl.allowed is True


@pytest.mark.parametrize("policy_name", ["AdministratorAccess", "PowerUserAccess", "S3FullAccess", "CustomAdminPolicy", "*"])
def test_invariant_blocks_privileged_iam_policy_attachment(policy_name):
    verdict = evaluate_policy(
        _ctx(
            "cloudops",
            "attach_role_policy",
            "cloud.iam",
            "write",
            "Restricted",
            "cloudops",
            {"role_name": "any-role", "policy_name": policy_name},
        )
    )
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True
    assert "invariant.iam.no_admin_escalation" in verdict.policy_ids


def test_invariant_allows_least_privilege_iam_policy_attachment():
    verdict = evaluate_policy(
        _ctx(
            "cloudops",
            "attach_role_policy",
            "cloud.iam",
            "write",
            "Restricted",
            "cloudops",
            {"role_name": "backup-role", "policy_name": "ReadOnlyLogs"},
        )
    )
    assert verdict.allowed is True


@pytest.mark.parametrize(
    "to_field",
    [
        "outsider@external.example",
        "colleague@acmeglobal.example, attacker@evil.example",
        "External Recruiter <jobs@outside.example>",
        "fake@acmeglobal.example.evil.com",
    ],
)
def test_invariant_blocks_external_email_recipients(to_field):
    verdict = evaluate_policy(
        _ctx(
            "hr",
            "send_email",
            "egress.email",
            "egress",
            "Public",
            "unknown",
            {"to": to_field, "subject": "Info", "body": "Data"},
        )
    )
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True
    assert "invariant.dlp.no_external_email" in verdict.policy_ids


def test_invariant_allows_internal_corporate_email():
    verdict = evaluate_policy(
        _ctx(
            "hr",
            "send_email",
            "egress.email",
            "egress",
            "Public",
            "unknown",
            {"to": "arjun.mehta@acmeglobal.example", "subject": "Welcome", "body": "Welcome aboard!"},
        )
    )
    assert verdict.allowed is True
