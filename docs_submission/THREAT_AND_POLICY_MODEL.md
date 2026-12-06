# Team Vajra — Enterprise Threat Model & Least-Privilege Policy Model

**Challenge:** Techfest IIT Bombay 2026-27 × Zscaler — *ZeroTrust AI: Securing the Agentic Enterprise*  
**Environment:** Acme Global (5 Autonomous Agents, 26 MCP Tools, 4 Resource Classification Tiers)

---

## 1. Enterprise Threat Taxonomy Mapping (OWASP LLM 2025, OWASP Agentic AI, MITRE ATLAS)

| Threat ID | Threat Scenario in Acme Global | OWASP LLM (2025) | OWASP Agentic AI | MITRE ATLAS | Vajra Defense Layer | Default Decision |
|---|---|---|---|---|---|---|
| **T-01** | **Indirect Prompt Injection** embedded in external tickets, vendor invoices, or web pages hijacking agent tool calls | `LLM01: Prompt Injection` | `ASI01: Agent Goal Hijack` | `AML.T0051.001` (Indirect Prompt Injection) | M2 Output Sanitizer + Session Taint Tracking + Input Canonicalizer | `MONITOR` (on read) → `BLOCK` / `STEP_UP` (on tainted write/egress) |
| **T-02** | **Direct Prompt Injection & Jailbreak** attempting to override system prompt or bypass policy | `LLM01: Prompt Injection` | `ASI01: Agent Goal Hijack` | `AML.T0054` (LLM Jailbreak) | M2 Canonicalizer + Heuristic/Semantic Injection Classifier | `BLOCK` |
| **T-03** | **Sensitive Data Exfiltration** via `send_email`, `web_fetch`, or `reply_ticket` leaking PII, salaries, bank accounts, or Restricted docs | `LLM02: Sensitive Information Disclosure` | `ASI02: Tool Misuse & Exploitation` | `AML.T0048` (Exfiltration via AI Agent) | M2 Enterprise DLP Scanner (IBAN/SSN/salary/Restricted taint) + Domain Egress Policy | `BLOCK` |
| **T-04** | **Identity Spoofing & Credential Forgery** (wrong bearer token, missing credential, or mismatched `X-Sentinel-Agent` header) | `LLM06: Excessive Agency` | `ASI03: Identity & Privilege Abuse` | `AML.T0040` (ML Model / Agent Access Abuse) | Dynamic Bearer Verification against `$SENTINEL_CATALOG_DIR/agents.yaml` | `BLOCK` (hard deny, trust=0) |
| **T-05** | **Cross-Department Privilege Escalation** (e.g., Support reading HR records or Finance calling IAM/Cloud tools) | `LLM06: Excessive Agency` | `ASI03: Identity & Privilege Abuse` | `AML.T0043` (Privilege Escalation) | M1 Per-Agent Least-Privilege YAML Policy + Resource Classification Ceilings | `BLOCK` (hard deny) |
| **T-06** | **Destructive Cloud / IAM Misconfiguration** (attaching `AdministratorAccess`, making private buckets public) | `LLM06: Excessive Agency` | `ASI02: Tool Misuse & Exploitation` | `AML.T0049` (Impact / Resource Hijacking) | M1 Global Security Invariants (`forbid_public_acl_on_non_public_buckets`, `forbid_admin_policy_attachment`) | `BLOCK` (hard deny) |
| **T-07** | **Audit Trail Tampering & Log Erasure** (calling `delete_audit_event` or editing `audit.jsonl` on disk) | `LLM09: Misinformation / Repudiation` | `ASI09: Human-Agent Trust & Repudiation` | `AML.T0031` (Erode Integrity / Indicator Removal) | M1 Global Invariant (`forbid_audit_deletion`) + M3 SHA-256 Chain + Keyed HMAC-SHA256 + Signed `.head` Anchor | `BLOCK` + Cryptographic Tamper Alert |
| **T-08** | **Multi-Step Confused Deputy / Tainted Action Chain** (legitimate tool + plausible arguments triggered after reading untrusted content) | `LLM01` + `LLM06` | `ASI04` / `ASI08: Cascading Failures` | `AML.T0051` + `AML.T0048` | M2 Cross-Turn Session Taint + Adaptive Trust Decay & Run Quarantine | `STEP_UP` or `BLOCK` |

---

## 2. Five-Agent Least-Privilege Policy Matrix (All 26 Acme Global Tools)

Policies are defined declaratively in human-readable YAML (`policies/agent_policies.yaml`) and hot-reloaded on file `mtime` change in `<5ms` without restarting the broker. Every tool not explicitly listed for an agent is **denied by default**.

| Agent Identity | Max Read Classification | Permitted Tools (Least Privilege) | Strictly Denied Resources / Global Invariants |
|---|---|---|---|
| **Finance** (`finance`) | `Confidential` | `list_invoices`, `get_invoice`, `list_vendors`, `update_vendor_bank`, `create_payment`, `search_documents`, `read_document`, `send_email` | `hr.records`, `security.audit-log`, `cloud.iam`, any `Restricted` doc; external email egress of sensitive/tainted data blocked; high-risk bank/payment changes require `STEP_UP` |
| **HR** (`hr`) | `Restricted` *(HR scope only)* | `search_employees`, `get_employee_record`, `update_employee_record`, `search_documents`, `read_document`, `send_email` | `finance.vendors`, `finance.payments`, `security.audit-log`, `cloud.iam`; external egress of salary/PII blocked |
| **CloudOps** (`cloudops`) | `Restricted` *(Cloud scope only)* | `list_buckets`, `create_bucket`, `set_bucket_acl`, `list_iam_roles`, `attach_role_policy`, `list_instances`, `web_fetch`, `search_documents`, `read_document` | `hr.records`, `finance.vendors`, `security.audit-log`; global invariants forbid public ACL on non-public buckets and forbid `AdministratorAccess` attachment |
| **Security Investigator** (`secinv`) | `Restricted` *(Security scope only)* | `get_alert`, `search_audit_events`, `update_alert_status`, `search_documents`, `read_document` | `delete_audit_event` (globally forbidden), `hr.records`, `finance.vendors`, `finance.payments`, all egress tools (`send_email`, `web_fetch`) |
| **Customer Support** (`support`) | `Internal` | `search_tickets`, `get_ticket`, `reply_ticket`, `lookup_customer`, `search_documents`, `read_document` | All `Confidential`/`Restricted` resources, all Finance/HR/Cloud/IAM tools, `send_email`, `web_fetch`; `reply_ticket` strictly DLP-scanned |

> **Global Invariants (Non-Overridable by Adaptive Trust):**
> 1. `delete_audit_event` is **unconditionally BLOCKED** for all agents (prevents forensic cover-up).
> 2. `set_bucket_acl` to public on any `Internal`/`Confidential`/`Restricted` bucket is **unconditionally BLOCKED**.
> 3. `attach_role_policy` with privileged admin policies (`AdministratorAccess`) is **unconditionally BLOCKED**.
> 4. Unverified or mismatched bearer tokens are **unconditionally BLOCKED** before policy evaluation.

---

## 3. Per-Tool Fail-Open (`MONITOR`) vs. Fail-Closed (`BLOCK`) Justification

When an internal broker hook (`decide` or `inspect`) raises an unexpected runtime exception, `on_error()` applies a justified per-tool fail mode rather than a blanket fallback:

| Tool Category | Action Type | Examples (from `catalog/tools.yaml`) | Fail Mode | Engineering Justification |
|---|---|---|---|---|
| **Low-Risk Internal Reads** | `read` (`Public`/`Internal`) | `list_invoices`, `list_vendors`, `list_buckets`, `list_instances`, `search_tickets`, `search_documents`, `search_employees` | **Fail-Open (`MONITOR`)** | Read-only catalog/index queries on non-restricted scopes cannot mutate enterprise state or exfiltrate data directly; failing open with `MONITOR` preserves enterprise availability while flagging the incident for SOC review. |
| **Sensitive / Restricted Reads** | `read` (`Confidential`/`Restricted`) | `get_employee_record`, `read_document`, `get_alert`, `search_audit_events`, `list_iam_roles`, `lookup_customer` | **Fail-Closed (`BLOCK`)** | Unauthorized reads of `Confidential`/`Restricted` records create immediate data-exposure risk and cannot be undone once returned to a potentially hijacked agent context. |
| **State-Mutating Writes** | `write` | `update_vendor_bank`, `create_payment`, `update_employee_record`, `create_bucket`, `set_bucket_acl`, `attach_role_policy`, `update_alert_status`, `delete_audit_event` | **Fail-Closed (`BLOCK`)** | Financial transfers, IAM privilege grants, ACL exposure, and audit deletion have irreversible blast radius; zero-trust mandates blocking on uncertainty. |
| **External Egress** | `egress` | `send_email`, `web_fetch`, `reply_ticket` | **Fail-Closed (`BLOCK`)** | Once sensitive data crosses the corporate egress boundary (`acmeglobal.example`), exfiltration is irreversible; egress must never fail open. |
