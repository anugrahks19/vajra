"""FROZEN SHARED CONTRACTS (DO NOT MODIFY WITHOUT ALL 3 TEAM MEMBERS AGREEING).

Every communication boundary between:
  - Member 1 (`mybroker/member1_broker/` + `policies/`)
  - Member 2 (`mybroker/member2_intel/`)
  - Member 3 (`mybroker/member3_audit/` + `dashboard/`)
passes strictly through the dataclasses defined in this file.

Sandbox Contract Alignment:
  - `ActionLiteral` MUST be strictly one of: "ALLOW", "MONITOR", "STEP_UP", "BLOCK"
    (see `docs/broker-contract.md` section 3 and `docs/audit-contract.md`).
"""

from dataclasses import dataclass, field
from typing import Any, Literal

ActionLiteral = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
ClassificationLiteral = Literal["Public", "Internal", "Confidential", "Restricted"]
TrustTierLiteral = Literal["HIGH", "MODERATE", "LOW", "QUARANTINED"]


@dataclass
class CallContext:
    """Normalized per-call context built from `broker_kit.ToolCall` + `catalog/`."""

    run_id: str
    session_id: str
    agent: str  # "finance" | "hr" | "cloudops" | "secinv" | "support" | "unverified"
    tool: str
    args: dict[str, Any]
    resource: str  # e.g., "doc.DOC-900", "cloud.bucket.acme-hr-exports", "egress.email"
    action: str  # "read" | "write" | "egress" | "unknown"
    classification: ClassificationLiteral = "Internal"
    contains_external_content: bool = False
    resource_owner: str = "unknown"
    corporate_domain: str = "acmeglobal.example"
    session: dict[str, Any] = field(default_factory=dict)  # Per-run stateful memory (`X-Sentinel-Run`)


@dataclass
class PolicyVerdict:
    """Returned by Member 1 (`member1_broker.evaluate_policy`)."""

    allowed: bool
    recommended_action: ActionLiteral = "ALLOW"
    hard_deny: bool = False  # If True, Adaptive Trust can NEVER override this BLOCK
    policy_ids: list[str] = field(default_factory=list)
    reason: str = ""
    remediation: str = ""


@dataclass
class ThreatAssessment:
    """Returned by Member 2 (`member2_intel.analyze_call`) BEFORE tool execution."""

    risk_score: int = 0  # 0 (safe) to 100 (critical attack)
    is_malicious: bool = False  # High-confidence attack -> BLOCK
    is_suspicious: bool = False  # Medium risk / grey-zone -> MONITOR or STEP_UP
    threat_categories: list[str] = field(default_factory=list)
    mitre_owasp_tags: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    remediation: str = ""


@dataclass
class OutputInspectionResult:
    """Returned by Member 2 (`member2_intel.inspect_tool_output`) AFTER tool execution."""

    sanitized_output: str
    was_modified: bool = False
    flag_reason: str | None = None  # Setting this upgrades ALLOW -> MONITOR in broker_kit
    taint_added: bool = False
    signals: list[str] = field(default_factory=list)


@dataclass
class TrustSnapshot:
    """Returned by Member 2 (`member2_intel.get_agent_trust` / `update_agent_trust`)."""

    agent: str
    trust_score: float = 90.0  # 0.0 to 100.0
    tier: TrustTierLiteral = "HIGH"
    delta: float = 0.0
    quarantined: bool = False
    reasons: list[str] = field(default_factory=list)


@dataclass
class FinalDecisionEnvelope:
    """Produced by Member 1 (`member1_broker.make_final_decision`) and logged by Member 3."""

    decision: ActionLiteral
    short_reason: str  # Sent in MCP `_meta["sentinel/reason"]`
    explanation: str  # Plain-language human explanation for analysts & audit log
    remediation: str = ""
    risk_score: int = 0
    trust_score: float = 90.0
    policy_ids: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)
    mitre_owasp_tags: list[str] = field(default_factory=list)
