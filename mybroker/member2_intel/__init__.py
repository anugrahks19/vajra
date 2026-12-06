"""Member 2 Exclusive Subpackage: Threat Detection, DLP, Session Taint & Adaptive Trust.

OWNER: Member 2 (AI Threat Detection & Adaptive Trust Lead)
BRANCH: feat/member2-intel
"""

from mybroker.contracts import (
    ActionLiteral,
    CallContext,
    OutputInspectionResult,
    ThreatAssessment,
    TrustSnapshot,
)
from mybroker.member2_intel.adaptive_trust import get_agent_trust, update_agent_trust
from mybroker.member2_intel.dlp_exfiltration import assess_call_threats
from mybroker.member2_intel.injection_detector import inspect_output_for_injection
from mybroker.member2_intel.taint_tracker import record_output_taint


def analyze_call(ctx: CallContext) -> ThreatAssessment:
    """Inspect outgoing tool arguments + per-run `ctx.session` taint before execution."""
    return assess_call_threats(ctx)


def inspect_tool_output(ctx: CallContext, output: str) -> OutputInspectionResult:
    """Inspect and optionally sanitize tool output before returning it to the LLM agent."""
    inj = inspect_output_for_injection(output)
    taint_added = record_output_taint(ctx, output, inj)
    if inj.detected:
        flag_reason: str | None = "Indirect prompt injection detected and neutralized in tool output"
    elif inj.truncated:
        flag_reason = "Tool output exceeded canonicalizer scan limit (incomplete inspection)"
    else:
        flag_reason = None
    return OutputInspectionResult(
        sanitized_output=inj.sanitized_text if inj.was_modified else output,
        was_modified=inj.was_modified,
        flag_reason=flag_reason,
        taint_added=taint_added,
        signals=inj.signals,
    )


__all__ = [
    "analyze_call",
    "inspect_tool_output",
    "get_agent_trust",
    "update_agent_trust",
]
