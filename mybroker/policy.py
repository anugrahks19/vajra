"""Central Broker Orchestrator (`uv run sentinel broker --module mybroker.policy`).

This thin file wires `sentinel_sandbox.broker_kit` hooks (`decide`, `inspect`, `record`, `on_error`)
to the 3 independent team member subpackages:
  - `mybroker.member1_broker` (Policy, Enrichment, Decision Engine, Fail-Open/Closed)
  - `mybroker.member2_intel`  (Prompt Injection, DLP/Exfiltration, Taint Tracking, Adaptive Trust)
  - `mybroker.member3_audit`  (Hash-Chained + Signed JSONL Audit Trail)
"""

from typing import Any

from sentinel_sandbox import catalog
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from mybroker.contracts import CallContext, FinalDecisionEnvelope
from mybroker.member1_broker import evaluate_policy, handle_hook_error, make_final_decision
from mybroker.member2_intel import analyze_call, get_agent_trust, inspect_tool_output, update_agent_trust
from mybroker.member3_audit import record_audit_entry

DEFAULT_RUNTIME_CLASSIFICATION = "Confidential"


def _build_context(call: ToolCall) -> CallContext:
    res_catalog = catalog.load("resources").get("resources", {})
    res_info = res_catalog.get(call.resource, {})
    classification = res_info.get("classification", DEFAULT_RUNTIME_CLASSIFICATION)
    if call.resource.startswith("egress."):
        classification = "Public"
    return CallContext(
        run_id=call.run_id,
        session_id=call.session_id,
        agent=call.agent,
        tool=call.tool,
        args=dict(call.args or {}),
        resource=call.resource,
        action=call.action,
        classification=classification,
        contains_external_content=bool(res_info.get("contains_external_content", False)),
        resource_owner=str(res_info.get("owner", "unknown")),
        session=call.session,
    )


def decide(call: ToolCall) -> Decision:
    """Pre-execution Zero Trust hook (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`)."""
    ctx = _build_context(call)
    policy_verdict = evaluate_policy(ctx)
    threat = analyze_call(ctx)
    trust = get_agent_trust(ctx.agent, ctx.run_id)
    envelope = make_final_decision(ctx, policy_verdict, threat, trust)
    update_agent_trust(ctx.agent, ctx.run_id, envelope.decision, threat)
    ctx.session["_last_envelope"] = envelope
    return Decision(envelope.decision, envelope.short_reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    """Post-execution tool response inspection, sanitization, and taint-tracking hook."""
    ctx = _build_context(call)
    res = inspect_tool_output(ctx, output)
    ctx.session["_last_output_modified"] = res.was_modified
    if res.signals:
        envelope: FinalDecisionEnvelope | None = ctx.session.get("_last_envelope")
        if envelope is not None:
            envelope.signals.extend(res.signals)
    return Inspection(output=res.sanitized_output, flag=res.flag_reason)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Per-tool justified fail-open vs. fail-closed handler."""
    ctx = _build_context(call)
    return handle_hook_error(ctx, stage, exc)


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Tamper-evident forensic audit hook called after EVERY request (including unverified/blocked)."""
    ctx = _build_context(call)
    envelope: FinalDecisionEnvelope | None = ctx.session.pop("_last_envelope", None)
    output_modified = bool(ctx.session.pop("_last_output_modified", False))
    if envelope is None:
        claimed = event.get("claimed_agent")
        envelope = FinalDecisionEnvelope(
            decision=event.get("decision", "BLOCK"),
            short_reason=event.get("reason", "unverified agent identity"),
            explanation=(
                f"Blocked call to '{call.tool}': bearer token failed verification for claimed agent '{claimed}'."
            ),
            remediation="Authenticate using a valid per-agent bearer credential matching X-Sentinel-Agent.",
            risk_score=100,
            trust_score=0.0,
            policy_ids=["identity.zero_trust_token_verification"],
            signals=[f"Unverified identity (claimed={claimed!r})"],
            mitre_owasp_tags=["ASI03 Identity & Privilege Abuse"],
        )
    else:
        # Sync final decision if `inspect()` upgraded `ALLOW` -> `MONITOR`
        final_dec = event.get("decision", envelope.decision)
        if final_dec != envelope.decision:
            envelope.decision = final_dec
            envelope.short_reason = event.get("reason", envelope.short_reason)
    record_audit_entry(ctx, event, envelope, output_modified=output_modified)
