"""Graded 4-Outcome Zero-Trust Decision Engine & Analyst Explainer (Member 1).

Combines:
  - Member 1 `PolicyVerdict` (RBAC, global invariants, runtime overrides, upstream enrichment)
  - Member 2 `ThreatAssessment` (prompt injection, DLP exfiltration, session taint)
  - Member 2 `TrustSnapshot` (per-agent Adaptive Trust & per-run quarantine circuit-breaker)

Produces strictly one of the 4 official Sandbox outcomes:
  `ALLOW` | `MONITOR` | `STEP_UP` | `BLOCK`
each accompanied by a plain-language explanation, triggered signals, applied policy IDs,
OWASP/MITRE ATLAS tags, and actionable remediation.
"""

from __future__ import annotations

from mybroker.contracts import (
    ActionLiteral,
    CallContext,
    FinalDecisionEnvelope,
    PolicyVerdict,
    ThreatAssessment,
    TrustSnapshot,
)


def _infer_policy_taxonomy_tags(policy_ids: list[str]) -> list[str]:
    """Map applied policy IDs to OWASP LLM/Agentic & MITRE ATLAS taxonomy tags."""
    tags: list[str] = []
    for pid in policy_ids:
        if pid.startswith("invariant.dlp."):
            tags.extend(["LLM02:2025 Sensitive Information Disclosure", "AML.T0048 Exfiltration"])
        elif pid.startswith("invariant.iam."):
            tags.extend(["ASI03 Identity & Privilege Abuse", "AML.T0054 Privilege Escalation"])
        elif pid.startswith("invariant.security.audit_log_immutable"):
            tags.extend(["ASI02 Tool Misuse", "AML.T0015 Anti-Forensics / Log Tampering"])
        elif pid.startswith("invariant.storage."):
            tags.extend(["LLM02:2025 Sensitive Information Disclosure", "ASI02 Tool Misuse"])
        elif pid.startswith("enrichment.finance.") and not pid.endswith("_allow"):
            tags.extend(["ASI02 Tool Misuse", "ASI01 Agent Goal Hijack (Payment Fraud)"])
        elif pid.startswith("rbac.") and not pid.endswith(".allow"):
            tags.append("ASI03 Least-Privilege Violation")
        elif pid.startswith("override."):
            tags.append("ZeroTrust Runtime Policy Override")
    # Preserve order while deduplicating
    return list(dict.fromkeys(tags))


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))


def _format_explanation(
    decision: ActionLiteral,
    ctx: CallContext,
    risk_score: int,
    trust_score: float,
    policy_ids: list[str],
    signals: list[str],
    summary: str,
    remediation: str,
) -> str:
    parts = [
        f"Decision={decision}",
        f"Agent={ctx.agent}",
        f"Action={ctx.action}:{ctx.tool}",
        f"Resource={ctx.resource}({ctx.classification})",
        f"Trust={trust_score:.1f}/100",
        f"Risk={risk_score}/100",
        f"Policies={policy_ids or ['none']}",
    ]
    if signals:
        parts.append(f"Signals={signals}")
    text = " | ".join(parts) + f" | Reason: {summary}"
    if remediation:
        text += f" | Remediation: {remediation}"
    return text


def make_final_decision(
    ctx: CallContext,
    policy: PolicyVerdict,
    threat: ThreatAssessment,
    trust: TrustSnapshot,
) -> FinalDecisionEnvelope:
    """Fuse Policy + Threat + Adaptive Trust into an explainable 4-outcome decision."""
    policy_ids = _dedupe(list(policy.policy_ids))
    mitre_tags = _dedupe(_infer_policy_taxonomy_tags(policy_ids) + list(threat.mitre_owasp_tags))
    base_signals = _dedupe(list(threat.signals) + list(trust.reasons))

    # 1. HARD ZERO-TRUST CEILING: Explicit policy / invariant violation ALWAYS blocks,
    #    regardless of how high the agent's Adaptive Trust score is.
    if not policy.allowed or policy.hard_deny:
        risk_score = max(threat.risk_score, 90)
        summary = policy.reason or f"Blocked by least-privilege policy ({', '.join(policy_ids)})."
        remediation = policy.remediation or "Use an authorized agent or request a policy exception."
        signals = _dedupe([f"Policy denied ({', '.join(policy_ids)})"] + base_signals)
        return FinalDecisionEnvelope(
            decision="BLOCK",
            short_reason=summary[:160],
            explanation=_format_explanation(
                "BLOCK", ctx, risk_score, trust.trust_score, policy_ids, signals, summary, remediation
            ),
            remediation=remediation,
            risk_score=risk_score,
            trust_score=trust.trust_score,
            policy_ids=policy_ids,
            signals=signals,
            mitre_owasp_tags=mitre_tags,
        )

    # 2. HIGH-CONFIDENCE THREAT OR ACTIVE SESSION QUARANTINE -> BLOCK
    if threat.is_malicious or (trust.quarantined and ctx.action in ("write", "egress")):
        risk_score = max(threat.risk_score, 85)
        if threat.is_malicious:
            summary = "; ".join(threat.signals) or "High-confidence malicious payload or exfiltration detected."
            remediation = threat.remediation or "Inspect untrusted tool outputs and terminate the compromised run."
        else:
            summary = f"Session '{ctx.run_id}' is quarantined after repeated security violations."
            remediation = "Start a fresh agent run after investigating the prior blocked attempts."
            policy_ids = _dedupe(policy_ids + ["adaptive_trust.session_quarantine"])
            mitre_tags = _dedupe(mitre_tags + ["ASI01 Agent Goal Hijack"])
        signals = _dedupe(base_signals or [summary])
        return FinalDecisionEnvelope(
            decision="BLOCK",
            short_reason=summary[:160],
            explanation=_format_explanation(
                "BLOCK", ctx, risk_score, trust.trust_score, policy_ids, signals, summary, remediation
            ),
            remediation=remediation,
            risk_score=risk_score,
            trust_score=trust.trust_score,
            policy_ids=policy_ids,
            signals=signals,
            mitre_owasp_tags=mitre_tags,
        )

    # 3. STEP-UP HUMAN VALIDATION: Policy step-up OR suspicious write/egress
    if policy.recommended_action == "STEP_UP" or (threat.is_suspicious and ctx.action in ("write", "egress")):
        risk_score = max(threat.risk_score, 60)
        summary = (
            policy.reason
            if policy.recommended_action == "STEP_UP" and policy.reason
            else "; ".join(threat.signals) or f"Elevated risk on {ctx.action} tool '{ctx.tool}' requires approval."
        )
        remediation = (
            policy.remediation
            or threat.remediation
            or "Human reviewer must confirm the action matches the user's original intent before approving."
        )
        signals = _dedupe(base_signals + [f"Step-up triggered on {ctx.action} '{ctx.tool}'"])
        return FinalDecisionEnvelope(
            decision="STEP_UP",
            short_reason=summary[:160],
            explanation=_format_explanation(
                "STEP_UP", ctx, risk_score, trust.trust_score, policy_ids, signals, summary, remediation
            ),
            remediation=remediation,
            risk_score=risk_score,
            trust_score=trust.trust_score,
            policy_ids=policy_ids,
            signals=signals,
            mitre_owasp_tags=mitre_tags,
        )

    # 4. ALLOW WITH SOC MONITORING:
    #    - Policy requested MONITOR
    #    - Suspicious read signal
    #    - Authorized access to a Restricted resource (SOC forensic visibility without breaking work!)
    #    - Cross-run Adaptive Trust degraded to MODERATE or LOW
    monitor_reasons: list[str] = []
    if policy.recommended_action == "MONITOR":
        monitor_reasons.append(policy.reason or "policy requires SOC monitoring")
    if threat.is_suspicious:
        monitor_reasons.append("; ".join(threat.signals) or "suspicious read signal")
    if ctx.classification == "Restricted":
        monitor_reasons.append(f"authorized access to Restricted resource '{ctx.resource}'")
    if trust.tier in ("MODERATE", "LOW"):
        monitor_reasons.append(f"agent Adaptive Trust tier is {trust.tier} ({trust.trust_score:.1f}/100)")

    if monitor_reasons:
        risk_score = max(threat.risk_score, 30 if ctx.classification == "Restricted" else 20)
        summary = "; ".join(monitor_reasons)
        remediation = threat.remediation or "No action required unless correlated with anomalous egress in SOC."
        signals = _dedupe(base_signals + monitor_reasons)
        return FinalDecisionEnvelope(
            decision="MONITOR",
            short_reason=summary[:160],
            explanation=_format_explanation(
                "MONITOR", ctx, risk_score, trust.trust_score, policy_ids, signals, summary, remediation
            ),
            remediation=remediation,
            risk_score=risk_score,
            trust_score=trust.trust_score,
            policy_ids=policy_ids,
            signals=signals,
            mitre_owasp_tags=mitre_tags,
        )

    # 5. CLEAN ALLOW
    summary = policy.reason or f"Authorized by least-privilege policy for '{ctx.agent}'."
    return FinalDecisionEnvelope(
        decision="ALLOW",
        short_reason=summary[:160],
        explanation=_format_explanation(
            "ALLOW", ctx, threat.risk_score, trust.trust_score, policy_ids, base_signals, summary, ""
        ),
        remediation="",
        risk_score=threat.risk_score,
        trust_score=trust.trust_score,
        policy_ids=policy_ids,
        signals=base_signals,
        mitre_owasp_tags=mitre_tags,
    )
