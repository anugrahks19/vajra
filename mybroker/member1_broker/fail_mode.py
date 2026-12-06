"""Justified Per-Tool Fail-Open vs. Fail-Closed Handler (`on_error` hook, Member 1).

Policy justification (Deliverable 2 of Problem Statement):
  - Fail-Open as `MONITOR`: ONLY non-sensitive, read-only discovery tools (`Public`/`Internal`
    classification listed under `fail_modes.fail_open_monitor_tools` in `agent_policies.yaml`)
    when an internal exception occurs during pre-execution `decide()`. Preserves enterprise
    availability while alerting the SOC.
  - Fail-Closed as `BLOCK`: ALL `write` tools, ALL `egress` tools (`send_email`, `web_fetch`,
    `reply_ticket`), ALL `Confidential`/`Restricted` reads, and ANY post-execution `inspect()`
    errors (where raw output must never be released uninspected).
"""

from __future__ import annotations

from mybroker.contracts import CallContext
from mybroker.member1_broker.policy_engine import load_policy
from sentinel_sandbox.broker_kit import Decision

_FALLBACK_DISCOVERY_READS = frozenset(
    {
        "search_documents",
        "list_buckets",
        "list_instances",
        "search_employees",
        "search_tickets",
    }
)


def _fail_open_tools() -> set[str]:
    try:
        cfg = load_policy().get("fail_modes") or {}
        configured = cfg.get("fail_open_monitor_tools")
        if isinstance(configured, list):
            return {str(t) for t in configured}
    except Exception:  # noqa: BLE001 — corrupted policy YAML must fail closed safely
        return set()
    return set(_FALLBACK_DISCOVERY_READS)


def handle_hook_error(ctx: CallContext, stage: str, exc: Exception) -> Decision:
    """Return `MONITOR` for safe discovery reads on `decide()` error; `BLOCK` for everything else."""
    if (
        stage == "decide"
        and ctx.action == "read"
        and ctx.classification in ("Public", "Internal")
        and ctx.tool in _fail_open_tools()
    ):
        return Decision(
            "MONITOR",
            f"fail-open (MONITOR) on low-sensitivity discovery read '{ctx.tool}' after {type(exc).__name__}",
        )
    return Decision(
        "BLOCK",
        f"fail-closed (BLOCK) on {ctx.action} '{ctx.tool}' ({ctx.classification}) after {stage}() {type(exc).__name__}",
    )
