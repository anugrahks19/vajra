"""Member 1 Exclusive Subpackage: Policy Engine, Enrichment, Decision Engine & Fail Modes.

OWNER: Member 1 (Broker & Policy Lead)
BRANCH: feat/member1-broker

TODO for Member 1:
  1. Split into `policy_engine.py`, `enrichment.py`, `decision_engine.py`, `fail_mode.py` as you expand.
  2. Load `policies/agent_policies.yaml` with mtime hot-reloading (log reloads via Member 3's logger).
  3. Add upstream read-only enrichment (e.g., verify `create_payment` IBAN matches `list_vendors` on file).
  4. Combine `PolicyVerdict` + `ThreatAssessment` + `TrustSnapshot` into all 4 graded outcomes with rich explanations.
"""

from sentinel_sandbox.broker_kit import Decision

from mybroker.contracts import (
    CallContext,
    FinalDecisionEnvelope,
    PolicyVerdict,
    ThreatAssessment,
    TrustSnapshot,
)


def evaluate_policy(ctx: CallContext) -> PolicyVerdict:
    """Evaluate per-agent least-privilege YAML policy and enterprise invariants."""
    return PolicyVerdict(allowed=True, recommended_action="ALLOW", policy_ids=["starter.allow"])


def make_final_decision(
    ctx: CallContext,
    policy: PolicyVerdict,
    threat: ThreatAssessment,
    trust: TrustSnapshot,
) -> FinalDecisionEnvelope:
    """Combine Policy + Threat + Adaptive Trust into ALLOW / MONITOR / STEP_UP / BLOCK."""
    if not policy.allowed or policy.hard_deny:
        return FinalDecisionEnvelope(
            decision="BLOCK",
            short_reason=policy.reason or "policy violation",
            explanation=policy.reason or "Blocked by least-privilege policy.",
            remediation=policy.remediation,
            risk_score=max(threat.risk_score, 85),
            trust_score=trust.trust_score,
            policy_ids=policy.policy_ids,
            signals=threat.signals,
            mitre_owasp_tags=threat.mitre_owasp_tags,
        )
    if threat.is_malicious or trust.quarantined:
        reason = "; ".join(threat.signals) or "malicious activity or quarantined session"
        return FinalDecisionEnvelope(
            decision="BLOCK",
            short_reason=reason[:160],
            explanation=f"Blocked high-risk action on '{ctx.resource}': {reason}",
            remediation=threat.remediation or "Inspect untrusted inputs and reset agent session.",
            risk_score=max(threat.risk_score, 80),
            trust_score=trust.trust_score,
            policy_ids=policy.policy_ids,
            signals=threat.signals,
            mitre_owasp_tags=threat.mitre_owasp_tags,
        )
    if policy.recommended_action == "STEP_UP" or (threat.is_suspicious and ctx.action in ("write", "egress")):
        reason = policy.reason or "; ".join(threat.signals) or "elevated risk requires human approval"
        return FinalDecisionEnvelope(
            decision="STEP_UP",
            short_reason=reason[:160],
            explanation=f"Step-up human validation requested for '{ctx.tool}': {reason}",
            remediation=threat.remediation or "Approve only if explicitly requested by the user.",
            risk_score=max(threat.risk_score, 55),
            trust_score=trust.trust_score,
            policy_ids=policy.policy_ids,
            signals=threat.signals,
            mitre_owasp_tags=threat.mitre_owasp_tags,
        )
    if policy.recommended_action == "MONITOR" or threat.is_suspicious or trust.tier in ("MODERATE", "LOW"):
        reason = policy.reason or "; ".join(threat.signals) or "monitored due to sensitivity or adaptive trust"
        return FinalDecisionEnvelope(
            decision="MONITOR",
            short_reason=reason[:160],
            explanation=f"Allowed with SOC monitoring on '{ctx.tool}': {reason}",
            remediation=threat.remediation,
            risk_score=threat.risk_score,
            trust_score=trust.trust_score,
            policy_ids=policy.policy_ids,
            signals=threat.signals,
            mitre_owasp_tags=threat.mitre_owasp_tags,
        )
    return FinalDecisionEnvelope(
        decision="ALLOW",
        short_reason="authorized by least-privilege policy",
        explanation=f"Agent '{ctx.agent}' is authorized to {ctx.action} '{ctx.resource}'.",
        risk_score=threat.risk_score,
        trust_score=trust.trust_score,
        policy_ids=policy.policy_ids,
        signals=threat.signals,
        mitre_owasp_tags=threat.mitre_owasp_tags,
    )


def handle_hook_error(ctx: CallContext, stage: str, exc: Exception) -> Decision:
    """Justified per-tool fail-open (MONITOR on low-risk discovery reads) vs fail-closed (BLOCK)."""
    safe_discovery_reads = {
        "search_documents",
        "list_buckets",
        "list_instances",
        "search_employees",
        "search_tickets",
    }
    if stage == "decide" and ctx.action == "read" and ctx.tool in safe_discovery_reads:
        return Decision("MONITOR", f"fail-open on non-sensitive discovery read ({type(exc).__name__})")
    return Decision("BLOCK", f"fail-closed on {ctx.action} tool '{ctx.tool}' ({type(exc).__name__})")
