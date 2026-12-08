# Team Vajra — Technical Proposal: Inline ZeroTrust Security Broker for Agentic AI

> **Formatting Note for Final PDF Export:** Designed to fit cleanly within **5 pages (A4, >=11 pt font)** per Techfest IIT Bombay × Zscaler Round 1 rules.

---

## 1. Executive Summary & Challenge Alignment

Autonomous enterprise AI agents increasingly hold direct access to financial, HR, cloud infrastructure, security, and customer support tools via the Model Context Protocol (MCP). A single indirect prompt injection hidden inside a support ticket, vendor invoice, or external web page can hijack a legitimate agent into exfiltrating salaries, redirecting vendor bank accounts, exposing private cloud buckets, or erasing audit logs.

**Team Vajra** answers the Zscaler challenge question — *"Can this AI agent be trusted to perform this action on this resource right now, and can you enforce, explain, and prove that decision?"* — with an open-source, containerized, CPU-only, offline-capable **Inline ZeroTrust Security Broker** built around four pillars:
1. **Least-Privilege Declarative Policy, Upstream Enrichment & Hot-Reloading (`mybroker/member1_broker/` + `policies/agent_policies.yaml`)**
2. **Bidirectional Real-Time Threat Detection, Hidden-Attack Shield v2, CaMeL/FIDES Taint & Adaptive Trust (`mybroker/member2_intel/`)**
3. **Triple-Layer Cryptographic Audit Trail (`SHA-256 + HMAC-SHA256 + Ed25519 + Atomic .head`) & SIEM Export (`mybroker/member3_audit/`)**
4. **Zero-Coupling Real-Time SOC Console, CT-Style Rollback Witness & Gemma 4 Live RAG Security Assistant (`dashboard/`)**

---

## 2. Threat Model & Least-Privilege Policy Model

Vajra maps Acme Global's 5 agents and 26 MCP tools across **OWASP Top 10 for LLM Applications (2025)**, **OWASP Top 10 for Agentic Applications (2026, `ASI01`–`ASI10`)**, **OWASP MCP Security**, and **MITRE ATLAS** (full matrix in `THREAT_AND_POLICY_MODEL.md`), grounding its inline enforcement in Information Flow Control (IFC) principles from **CaMeL** (*Debenedetti et al., Google DeepMind & ETH Zurich, SaTML 2026*) and **FIDES** (*Microsoft Agent Framework IFC, 2026*):
- **Indirect & Direct Prompt Injection (`LLM01` / `ASI01` / `AML.T0051`):** Untrusted external text in tickets, web pages, or documents attempts to hijack tool arguments.
- **Data Exfiltration (`LLM02` / `ASI02` / `AML.T0048`):** Sensitive PII, IBANs, salaries, or `Restricted` documents exfiltrated over `send_email`, `web_fetch`, or `reply_ticket`.
- **Identity Spoofing & Privilege Escalation (`LLM06` / `ASI03` / `AML.T0043`):** Forged/mismatched agent tokens or cross-department tool abuse.
- **Destructive Infrastructure & Repudiation (`ASI02` / `ASI09` / `AML.T0031`):** Public bucket ACLs, `AdministratorAccess` IAM attachment, `delete_audit_event`, and post-hoc log tampering.

### Declarative Policy & Live Runtime Adaptation
Policies are authored in human-readable YAML (`policies/agent_policies.yaml`) enforcing default-deny per-agent tool allowlists, maximum read classifications (`Public` < `Internal` < `Confidential` < `Restricted`), denied resource prefixes, and **non-overridable Global Invariants** (forbidding audit deletion, public ACLs on non-public buckets, and admin IAM policy attachment). Member 1 monitors file `mtime` to hot-reload policy edits in **`<5ms` without restarting the broker**, emitting a cryptographically signed `_system.policy_reload` audit record.

### Justified Per-Tool Fail-Open vs. Fail-Closed
- **Fail-Open (`MONITOR`):** Low-risk, read-only `Public`/`Internal` listing/search tools (`list_invoices`, `list_buckets`, `search_tickets`) preserve workflow continuity while flagging SOC alerts.
- **Fail-Closed (`BLOCK`):** All `write`, `egress`, and `Confidential`/`Restricted` `read` tools fail closed to prevent irreversible state corruption or data leakage.

---

## 3. Containerized Broker Architecture & Bidirectional Detection

Vajra runs inside a hardened, non-root (`USER 10001`, `HEALTHCHECK`) `Dockerfile.broker` strictly within organizer constraints (`4 vCPU`, `8 GB RAM`, CPU-only, no internet access, `<30s` per-call timeout) and implements all four `sentinel_sandbox.broker_kit` hooks (`decide`, `inspect`, `record`, `on_error`):
1. **Identity Verification:** Every MCP request is dynamically verified against `$SENTINEL_CATALOG_DIR/agents.yaml` (zero hardcoded `dev-token-*` values). Unverified or mismatched identities are blocked immediately with `risk_score=100`, `trust_score=0.0`, and logged.
2. **Pre-Execution Threat, AppSec & DLP Analysis (`analyze_call`):** Normalizes obfuscated inputs (Unicode NFKC, invisible/bidi stripping, bounded ReDoS-safe leetspeak normalization, URL/Base64/hex decoding), blocks classic AppSec payloads (SSRF `169.254.169.254`/`localhost`/`file://`, path traversal, SQLi/CMDi), scans egress/write arguments for enterprise DLP indicators (external domains outside `acmeglobal.example`, EchoLeak Markdown/HTML/CSS beacons, full & 10-char split IBANs, reformatted `85k`/`182,000` salaries), and enforces `egress.unknown_host` `STEP_UP` after untrusted exposure.
3. **Upstream Read-Only Business-State Enrichment (`enrichment.py`):** Before executing `create_payment`, proactively queries `get_invoice` and `list_vendors` upstream to verify destination IBAN, amount, and unpaid status against authoritative master data—stopping payment redirection fraud deterministically with `0.0%` benign step-up rate.
4. **Post-Execution Output Sanitization & CaMeL/FIDES Session Tainting (`inspect_tool_output`):** Inspects every upstream tool response from `:8100` using single-line + 2-line sliding-window scanning, multilingual cues (ES/FR/DE/IT/PT/Hindi-Hinglish), and a 6-feature orthogonal intent scorer. Surgically redacts malicious spans while preserving `known_input_ids` user provenance so legitimate follow-up writes complete (`100.0%` Replay Utility Under Attack).

---

## 4. Zero Trust 4-Outcome Decision Engine, Explainability & Adaptive Trust (Bonus #2)

Vajra combines `PolicyVerdict`, `ThreatAssessment`, `TrustSnapshot`, and resource classification into four graded outcomes:
- **`ALLOW`:** Permitted by policy, low risk, clean session, healthy trust.
- **`MONITOR`:** Permitted read/operation with elevated observability (e.g., sensitive read or sanitized external output).
- **`STEP_UP`:** Medium-risk or tainted state-mutating/egress action escalated via `broker_kit` to the Human Approver (`:8102`) — never queried silently, guaranteeing `unreported_step_up_runs == 0`.
- **`BLOCK`:** Hard policy/invariant violation, unverified identity, high-confidence injection, or DLP exfiltration.

Every decision emits a `FinalDecisionEnvelope` containing plain-language `explanation`, `short_reason`, triggered `signals`, `policy_ids`, `mitre_owasp_tags`, and actionable `remediation`. **Adaptive Trust (Bonus #2)** maintains a dynamic `0–100` score per agent (`HIGH`/`MODERATE`/`LOW`/`QUARANTINED`) persisted to `.sentinel/trust_state.json`, tightening scrutiny on compromised runs without ever allowing high trust to bypass hard security invariants.

---

## 5. Cryptographic Tamper-Evident Audit Trail & Real-Time SOC Dashboard (Bonus #1)

### Triple-Layer Cryptographic Integrity (`mybroker/member3_audit/`)
Every intercepted call (including blocked, denied step-ups, unverified identity probes, and `_system.policy_reload` events) is appended atomically under a thread lock to `$SENTINEL_AUDIT_LOG` (`audit.jsonl`):
1. **Canonical SHA-256 Hash Chain:** `hash_i = SHA256(prev_hash || canonical_json(body_i))` with `prev_hash_0 = 0x00...00`. Detects any **modification, deletion, insertion, or reordering** of records.
2. **Keyed HMAC-SHA256 + Asymmetric Ed25519 Digital Signatures:** Every record carries both `hmac_sig` and an asymmetric **`ed25519_sig`** verifiable via the sidecar public key (`audit.jsonl.pub`). Even if an attacker compromises a verifier host or steals the symmetric HMAC key and recomputes the entire SHA-256 chain, Ed25519 verification catches the forgery immediately (true cryptographic non-repudiation).
3. **Crash-Safe Atomic Sidecar Head Anchor (`audit.jsonl.head`) & SOC Rollback Witness:** Writes `{seq, head_hash, head_sig, head_ed25519_sig}` via `os.fsync()` + atomic `os.replace()` to detect **end-of-log truncation**, paired with an in-memory CT-style **Rollback Witness** in the SOC backend that alerts immediately if `audit.jsonl` + `.head` are rolled back to an older valid snapshot.
4. **SIEM & Analyst Tooling:** `siem_export.py` exports to **OCSF v1.1.0** (`class_uid=6003`) and **Elastic ECS v8.11.0** (JSON/NDJSON) with `integrity_verified` attestation, plus a color-coded `rich` CLI table viewer.

### Zero-Coupling Real-Time SOC Dashboard & Live RAG Assistant (Bonus #1)
Served by a single command (`uvicorn dashboard.backend.app:app --port 8500`, zero Node.js required), the Starlette + SSE React 18 console tails `audit.jsonl`, `.sentinel/trust_state.json`, and `runs/**/report.json` from disk with **zero latency impact on the broker**. Analysts get live KPIs, a live Chain Integrity & Rollback Witness badge, 5-agent Adaptive Trust gauges, a clickable **Decision Explainability Drawer**, a **Live YAML Policy Editor** (hot-reloading the broker without restart), a **Non-Destructive 5-Mode Tamper Simulator**, and a conversational **Gemma 4 Live RAG Security Assistant** grounded strictly in live `audit.jsonl` telemetry.

---

## 6. Novelty & Enterprise Scalability

- **Zero-Coupling Observability:** Decoupling the SOC UI from the inline MCP data path keeps broker `p50` latency under `10ms` while streaming real-time telemetry at `<250ms`.
- **Dual-Layer Forensic Proof:** Combining SHA-256 chaining, keyed HMAC-SHA256, and `.head` truncation anchoring achieves `5/5` tamper detection while remaining lightweight, offline, and SIEM-native.
- **Enterprise Scale Path:** Replacing local JSONL + `.head` with append-only WORM storage (S3 Object Lock / Kafka compacted topics) and publishing periodic Merkle root anchors to a hardware KMS scales horizontally across multi-cluster MCP gateways.
