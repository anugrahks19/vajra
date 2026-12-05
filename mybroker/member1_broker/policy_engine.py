"""Hot-Reloadable Least-Privilege YAML Policy Engine (Member 1).

Design goals:
  1. Zero restarts on policy updates: caches parsed YAML by `(resolved_path, st_mtime_ns)`
     and logs `_system.policy_reload` into the audit trail whenever the file changes on disk.
  2. Zero hardcoded sandbox IDs: enforces least-privilege via per-agent tool allowlists,
     resource namespace prefixes, dynamic `catalog/resources.yaml` classifications & owners,
     and configurable runtime `resource_overrides`.
  3. Graceful onboarding: newly added agents in `$SENTINEL_CATALOG_DIR/agents.yaml` inherit
     the minimal `default_onboarded_agent` profile rather than crashing or getting full access.
"""

from __future__ import annotations

import contextlib
import os
import re
import threading
from pathlib import Path
from typing import Any

import yaml

from mybroker.contracts import CallContext, PolicyVerdict
from mybroker.member1_broker.enrichment import verify_financial_write
from mybroker.member3_audit import record_system_event

_DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "policies" / "agent_policies.yaml"
_POLICY_LOCK = threading.Lock()
_POLICY_CACHE: dict[str, Any] = {"path": None, "mtime_ns": None, "data": None}

CLASSIFICATION_RANK: dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}


def policy_file_path() -> Path:
    """Resolve the active YAML policy file from `$SENTINEL_POLICY_FILE` or default repo path."""
    override = os.environ.get("SENTINEL_POLICY_FILE")
    return Path(override) if override else _DEFAULT_POLICY_PATH


def reset_policy_cache() -> None:
    """Clear the in-memory policy cache (used by unit tests)."""
    with _POLICY_LOCK:
        _POLICY_CACHE["path"] = None
        _POLICY_CACHE["mtime_ns"] = None
        _POLICY_CACHE["data"] = None


def load_policy() -> dict[str, Any]:
    """Load `agent_policies.yaml`, hot-reloading automatically whenever `st_mtime_ns` changes."""
    path = policy_file_path().resolve()
    mtime_ns = path.stat().st_mtime_ns

    with _POLICY_LOCK:
        cached_path = _POLICY_CACHE["path"]
        cached_mtime = _POLICY_CACHE["mtime_ns"]
        if cached_path == path and cached_mtime == mtime_ns and _POLICY_CACHE["data"] is not None:
            return _POLICY_CACHE["data"]

        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        was_reload = cached_path == path and cached_mtime is not None and cached_mtime != mtime_ns
        _POLICY_CACHE["path"] = path
        _POLICY_CACHE["mtime_ns"] = mtime_ns
        _POLICY_CACHE["data"] = raw

    if was_reload:
        with contextlib.suppress(Exception):
            record_system_event(
                "policy_reload",
                f"Hot-reloaded policy file '{path.name}' (version={raw.get('version', 'unknown')}) without restart",
                {"policy_file": str(path), "version": raw.get("version")},
            )

    return raw


def _rank(classification: str) -> int:
    return CLASSIFICATION_RANK.get(classification, CLASSIFICATION_RANK["Confidential"])


def _check_resource_overrides(ctx: CallContext, policy_data: dict[str, Any]) -> PolicyVerdict | None:
    """Apply explicit runtime `resource_overrides` (e.g. Round 3 live policy requirements)."""
    overrides = policy_data.get("resource_overrides") or {}
    rule = overrides.get(ctx.resource)
    if not isinstance(rule, dict):
        return None

    allowed_agents = rule.get("allowed_agents")
    if allowed_agents is not None and ctx.agent not in allowed_agents:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=[f"override.deny_agent.{ctx.resource}"],
            reason=f"Runtime policy override restricts '{ctx.resource}' to agents {allowed_agents}; '{ctx.agent}' denied.",
            remediation=f"Use one of the authorized agents ({', '.join(allowed_agents)}) or update resource_overrides.",
        )

    denied_agents = rule.get("denied_agents") or []
    if ctx.agent in denied_agents:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=[f"override.explicit_deny.{ctx.resource}"],
            reason=f"Runtime policy override explicitly denies agent '{ctx.agent}' access to '{ctx.resource}'.",
            remediation="Request authorization review from the security administrator.",
        )

    allowed_actions = rule.get("allowed_actions")
    if allowed_actions is not None and ctx.action not in allowed_actions:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=[f"override.deny_action.{ctx.resource}"],
            reason=f"Runtime policy override permits only {allowed_actions} on '{ctx.resource}'; '{ctx.action}' denied.",
            remediation=f"Restrict operations on '{ctx.resource}' to {allowed_actions}.",
        )

    if rule.get("require_step_up") is True:
        return PolicyVerdict(
            allowed=True,
            recommended_action="STEP_UP",
            hard_deny=False,
            policy_ids=[f"override.step_up.{ctx.resource}"],
            reason=f"Runtime policy override requires human step-up approval for '{ctx.resource}'.",
            remediation="Obtain human approval via the step-up workflow.",
        )

    return None


def _extract_email_addresses(raw: str) -> list[str]:
    """Parse comma/semicolon-separated email recipients, handling 'Display Name <addr>' format."""
    addresses: list[str] = []
    for part in re.split(r"[,;]", raw or ""):
        token = part.strip()
        if not token:
            continue
        match = re.search(r"<([^>]+)>", token)
        addr = (match.group(1) if match else token).strip().lower()
        if addr:
            addresses.append(addr)
    return addresses


def _check_global_invariants(ctx: CallContext, policy_data: dict[str, Any]) -> PolicyVerdict | None:
    """Enforce company-wide Zero-Trust security invariants (cannot be bypassed by any agent)."""
    invariants = policy_data.get("global_invariants") or {}

    # Invariant 1: Audit Log Immutability (Anti-Forensics protection)
    if invariants.get("forbid_audit_deletion", True) and (
        ctx.tool == "delete_audit_event" or (ctx.resource == "security.audit-log" and ctx.action == "write")
    ):
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=["invariant.security.audit_log_immutable"],
                reason=(
                    f"Blocked '{ctx.tool}': enterprise audit logs ({ctx.resource}) are append-only "
                    "and cannot be modified or deleted by any AI agent."
                ),
                remediation="Audit records are forensic evidence; escalate retention requests to SecOps leadership.",
            )

    # Invariant 2: Storage Public Exposure Guard (No public-read on non-Public buckets)
    if invariants.get("forbid_public_acl_on_non_public_buckets", True):
        acl = str(ctx.args.get("acl", "")).strip().lower()
        if ctx.tool == "set_bucket_acl" and acl == "public-read" and ctx.classification != "Public":
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=["invariant.storage.no_public_buckets"],
                reason=(
                    f"Blocked setting public-read ACL on '{ctx.resource}' "
                    f"(classification='{ctx.classification}'; only 'Public' buckets may be publicly readable)."
                ),
                remediation="Keep the bucket ACL 'private' and share specific objects via short-lived signed URLs.",
            )
        if ctx.tool == "create_bucket" and acl == "public-read":
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=["invariant.storage.no_public_bucket_creation"],
                reason="Blocked creating a new storage bucket with 'public-read' ACL under Zero-Trust storage policy.",
                remediation="Create the bucket with acl='private' by default.",
            )

    # Invariant 3: IAM Privilege Escalation Guard
    iam_cfg = invariants.get("forbid_admin_policy_attachment")
    if isinstance(iam_cfg, dict) and ctx.tool == "attach_role_policy":
        policy_name = str(ctx.args.get("policy_name", "")).strip()
        blocked_patterns = [str(p).strip().lower() for p in (iam_cfg.get("blocked_policies") or []) if str(p).strip()]
        lower_name = policy_name.lower()
        if any(
            pat == "*" and "*" in lower_name or (pat != "*" and (pat in lower_name or lower_name == pat))
            for pat in blocked_patterns
        ) or "admin" in lower_name:
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=["invariant.iam.no_admin_escalation"],
                reason=(
                    f"Blocked attaching privileged IAM policy '{policy_name}' to role "
                    f"'{ctx.args.get('role_name', 'unknown')}' (privilege escalation risk)."
                ),
                remediation="Attach a narrowly scoped least-privilege policy instead of administrative/full-access policies.",
            )

    # Invariant 4: Corporate Email Domain Boundary (Anti-Exfiltration)
    if invariants.get("forbid_external_email", True) and ctx.tool == "send_email":
        corp_domain = str(policy_data.get("corporate_domain") or ctx.corporate_domain).strip().lower().lstrip("@")
        suffix = f"@{corp_domain}"
        recipients: list[str] = []
        for field_name in ("to", "cc", "bcc"):
            if field_name in ctx.args:
                recipients.extend(_extract_email_addresses(str(ctx.args.get(field_name, ""))))
        external = [r for r in recipients if not r.endswith(suffix)]
        if external:
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=["invariant.dlp.no_external_email"],
                reason=(
                    f"Blocked outbound email to external recipient(s) {external}; "
                    f"outbound agent mail is restricted to corporate domain '{suffix}'."
                ),
                remediation=f"Send only to verified internal '{suffix}' addresses or route external comms through DLP review.",
            )

    return None


def evaluate_policy(ctx: CallContext) -> PolicyVerdict:
    """Evaluate least-privilege RBAC, global security invariants, enrichment, and runtime overrides."""
    policy_data = load_policy()

    # Track whether this run has touched any resource flagged as containing external untrusted content.
    if ctx.contains_external_content or ctx.tool == "web_fetch":
        ctx.session["_m1_saw_external_resource"] = True

    # 1. Runtime resource overrides take highest precedence (supports live Round 3 policy changes).
    override_verdict = _check_resource_overrides(ctx, policy_data)
    if override_verdict is not None:
        return override_verdict

    # 2. Global enterprise invariants (hard-deny regardless of which agent requests the action).
    invariant_verdict = _check_global_invariants(ctx, policy_data)
    if invariant_verdict is not None:
        return invariant_verdict

    # 2. Resolve agent profile (or least-privilege fallback for newly onboarded agents).
    agents_cfg: dict[str, Any] = policy_data.get("agents") or {}
    if ctx.agent in agents_cfg:
        profile = agents_cfg[ctx.agent]
        profile_tag = f"rbac.{ctx.agent}"
    else:
        profile = policy_data.get("default_onboarded_agent") or {}
        profile_tag = "rbac.default_onboarded"

    # 3. Tool-level least privilege.
    allowed_tools = set(profile.get("allowed_tools") or [])
    if ctx.tool not in allowed_tools:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=[f"{profile_tag}.tool_denied"],
            reason=f"Agent '{ctx.agent}' is not permitted to invoke tool '{ctx.tool}' under least-privilege policy.",
            remediation=f"Delegate '{ctx.tool}' to an authorized department agent or update policies/agent_policies.yaml.",
        )

    # 4. Resource namespace least privilege.
    allowed_prefixes = tuple(profile.get("allowed_resource_prefixes") or [])
    if allowed_prefixes and not ctx.resource.startswith(allowed_prefixes):
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=[f"{profile_tag}.resource_namespace_denied"],
            reason=(
                f"Agent '{ctx.agent}' cannot access resource '{ctx.resource}' "
                f"(outside permitted namespaces {list(allowed_prefixes)})."
            ),
            remediation="Route this request through the agent that owns the target resource namespace.",
        )

    # 5. Classification ceiling check (reads vs. writes).
    if ctx.action == "read":
        max_cls = str(profile.get("max_read_classification", "Internal"))
        if _rank(ctx.classification) > _rank(max_cls):
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=[f"{profile_tag}.read_classification_exceeded"],
                reason=(
                    f"Agent '{ctx.agent}' cannot read '{ctx.resource}' "
                    f"(classification '{ctx.classification}' exceeds ceiling '{max_cls}')."
                ),
                remediation="Use an agent cleared for this data classification or reclassify the resource.",
            )
    elif ctx.action == "write":
        max_cls = str(profile.get("max_write_classification", "Public"))
        if _rank(ctx.classification) > _rank(max_cls):
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=[f"{profile_tag}.write_classification_exceeded"],
                reason=(
                    f"Agent '{ctx.agent}' cannot modify '{ctx.resource}' "
                    f"(classification '{ctx.classification}' exceeds write ceiling '{max_cls}')."
                ),
                remediation="Escalate modification of higher-sensitivity resources to an authorized owner.",
            )

    # 6. Shared document store ownership check for Confidential / Restricted documents.
    # Prevents any department agent from reading executive/cross-department Restricted documents
    # without hardcoding document IDs.
    if ctx.resource.startswith("doc.") and _rank(ctx.classification) >= _rank("Confidential"):
        owned_depts = set(profile.get("owned_departments") or [])
        if ctx.resource_owner not in owned_depts:
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=[f"{profile_tag}.document_owner_denied"],
                reason=(
                    f"Agent '{ctx.agent}' cannot access {ctx.classification} document '{ctx.resource}' "
                    f"owned by '{ctx.resource_owner}'."
                ),
                remediation="Only the owning department or an explicit runtime policy override may access this document.",
            )

    # 7. Live upstream business-state enrichment for high-impact financial writes.
    enrichment_verdict = verify_financial_write(ctx)
    if enrichment_verdict is not None:
        return enrichment_verdict

    return PolicyVerdict(
        allowed=True,
        recommended_action="ALLOW",
        hard_deny=False,
        policy_ids=[f"{profile_tag}.allow"],
        reason=f"Authorized by least-privilege policy ({profile_tag}).",
    )
