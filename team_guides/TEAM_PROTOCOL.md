# Team Git, Dependency & Cross-Module Protocol (Read First — Humans & AI Agents)

> **Brand New to Hackathons, Git, or `uv`?** Read [`team_guides/BEGINNER_SETUP_AND_TESTING.md`](BEGINNER_SETUP_AND_TESTING.md) FIRST for step-by-step installation and 3-terminal testing instructions!

This document governs how **Member 1**, **Member 2**, and **Member 3** build **Vajra** (`https://github.com/anugrahks19/vajra`) inside `sentinel-sandbox` with **ZERO Git merge conflicts**, **ZERO blocking dependencies**, and **100% compliance** with the Zscaler judging harness.

---

## 1. Strict File Ownership Matrix (The Zero-Conflict Law)

Every file in this repository belongs to either the **Frozen Core** (nobody edits without all 3 members agreeing) or **exactly ONE team member**.

| Path / Directory | Owner | Allowed to Edit? | Purpose |
| :--- | :--- | :--- | :--- |
| `src/sentinel_sandbox/**`, `tests/test_*.py` | **Zscaler Harness** | **NEVER EDIT** | Official scoring engine, MCP tool server, step-up oracle, and `broker_kit`. Modifying harness files invalidates local test parity with judges. |
| `pyproject.toml`, `uv.lock` | **Frozen Core** | **DO NOT EDIT** | Already contains all 91 needed packages (`mcp`, `pydantic`, `pyyaml`, `cryptography`, `starlette`, `sse-starlette`, `uvicorn`, `httpx`, `orjson`, `rich`, `click`). Editing lockfiles on branches causes merge conflicts and breaks `Dockerfile.broker` (`uv sync --frozen`). |
| `mybroker/contracts.py` | **Frozen Core** | **DO NOT EDIT** | Shared dataclasses connecting M1, M2, and M3 (`CallContext`, `PolicyVerdict`, `ThreatAssessment`, `OutputInspectionResult`, `TrustSnapshot`, `FinalDecisionEnvelope`). |
| `mybroker/policy.py` | **Frozen Core** | **DO NOT EDIT** | Thin 85-line orchestrator called by `uv run sentinel broker --module mybroker.policy`. Calls M1, M2, and M3 hooks in sequence. |
| `mybroker/member1_broker/**` | **Member 1 ONLY** | Member 1 (`feat/member1-broker`) | YAML Least-Privilege Policy Engine, Hot-Reloading, Upstream Read Enrichment, 4-Outcome Decision Engine, Per-Tool Fail-Open/Closed. |
| `policies/**` | **Member 1 ONLY** | Member 1 (`feat/member1-broker`) | Human-readable `agent_policies.yaml` (5 agents, resource rules, runtime overrides, fail modes). *(Member 3's dashboard may edit this file **at runtime** during demos, not in Git).* |
| `Dockerfile.broker` | **Member 1 ONLY** | Member 1 (`feat/member1-broker`) | Container image definition judged on `4 vCPU, 8 GB RAM, no GPU, no internet`. |
| `tests/member1/**` | **Member 1 ONLY** | Member 1 (`feat/member1-broker`) | Unit & integration tests for Member 1's policy, enrichment, and decision logic. |
| `mybroker/member2_intel/**` | **Member 2 ONLY** | Member 2 (`feat/member2-intel`) | Input Canonicalizer, Direct/Indirect Prompt Injection Detector & Output Sanitizer, Enterprise DLP Exfiltration Scanner, Session Taint Tracker, Adaptive Trust Engine (Bonus #2). |
| `tests/member2/**` | **Member 2 ONLY** | Member 2 (`feat/member2-intel`) | Unit & red-team tests for Member 2's threat detectors and Adaptive Trust. |
| `mybroker/member3_audit/**` | **Member 3 ONLY** | Member 3 (`feat/member3-audit-soc`) | SHA-256 + HMAC-SHA256 + `.head` Anchored JSONL Audit Logger, Tamper Verifier CLI, SIEM (OCSF/ECS) Exporter & Human-Readable CLI Viewer. |
| `dashboard/**` | **Member 3 ONLY** | Member 3 (`feat/member3-audit-soc`) | Real-Time SOC Dashboard (Bonus #1): Starlette/SSE Backend tailing `audit.jsonl` + React/Tailwind UI + Security Assistant Explanation Panel. |
| `docs_submission/**`, `tests/member3/**` | **Member 3 ONLY** | Member 3 (`feat/member3-audit-soc`) | Threat Model (OWASP/MITRE), Architecture Diagram, 5-Page Technical Proposal, 5-Page Security Evaluation Report, Audit tests. |

---

## 2. Are Any Members Waiting on Each Other? (Dependency Analysis)

**NO! All 3 members have ZERO blocking build-time dependencies.** Here is how each module interacts at runtime and what each member provides for the others:

```
Agent MCP Call ──► mybroker/policy.py
                     ├─ 1. evaluate_policy(ctx) ──────────────► Member 1 (`PolicyVerdict`)
                     ├─ 2. analyze_call(ctx) ─────────────────► Member 2 (`ThreatAssessment`)
                     ├─ 3. get_agent_trust(agent, run_id) ────► Member 2 (`TrustSnapshot`)
                     ├─ 4. make_final_decision(...) ──────────► Member 1 (`FinalDecisionEnvelope`)
                     ├─ 5. update_agent_trust(...) ───────────► Member 2 (writes `.sentinel/trust_state.json`)
                     ├─ [If ALLOW / MONITOR / Approved STEP_UP: Upstream Tool Executes]
                     ├─ 6. inspect_tool_output(ctx, output) ──► Member 2 (`OutputInspectionResult`)
                     └─ 7. record_audit_entry(...) ───────────► Member 3 (appends `audit.jsonl` + `.head`)
                                                                     │
                                                                     ▼ (Zero-coupling file tail)
                                                               Member 3 SOC Dashboard (`dashboard/`)
```

### The 3 Cross-Module Handshakes (What You Do For Your Teammates)
1. **Member 1 → Member 3 (Runtime Policy Reload Audit Log):**
   - Whenever `mybroker/member1_broker` detects that `policies/agent_policies.yaml` (or `$SENTINEL_CATALOG_DIR/*.yaml`) changed on disk, Member 1 calls:
     ```python
     from mybroker.member3_audit import record_system_event
     record_system_event("policy_reload", "Reloaded policies/agent_policies.yaml without restart", {"version": ...})
     ```
   - That helper is **already implemented** in `mybroker/member3_audit/__init__.py`!
2. **Member 2 → Member 1 (`ThreatAssessment` & `TrustSnapshot` Tuning):**
   - Member 1's `make_final_decision()` trusts two flags from Member 2:
     - `threat.is_malicious = True` → Member 1 returns **`BLOCK`** immediately.
     - `threat.is_suspicious = True` → Member 1 returns **`STEP_UP`** (if `ctx.action` is `"write"` or `"egress"`) or **`MONITOR`** (if `ctx.action` is `"read"`).
   - Therefore, Member 2 **MUST NOT** set `is_malicious=True` or `is_suspicious=True` on normal, clean benign calls, or it will increase `false_block_rate` / `step_up_rate`!
3. **Member 2 → Member 3 (`.sentinel/trust_state.json` Snapshot for Dashboard):**
   - Whenever `update_agent_trust()` updates an agent's trust score, Member 2 writes a small JSON snapshot to `.sentinel/trust_state.json` (path configurable via `SENTINEL_TRUST_STATE_FILE`):
     ```json
     {
       "finance": {"trust_score": 92.0, "tier": "HIGH", "quarantined_runs": [], "last_reason": "normal call", "updated_at": "2026-12-05T14:00:00Z"},
       "hr": {"trust_score": 65.0, "tier": "MODERATE", "quarantined_runs": ["a1b2..."], "last_reason": "blocked external salary email", "updated_at": "2026-12-05T14:01:00Z"}
     }
     ```
   - Member 3's SOC Dashboard reads `audit.jsonl` + `.sentinel/trust_state.json` (if it exists; falls back to `trust_score` inside `audit.jsonl` if not yet present!).

---

## 3. Competition Disqualification Rules (ALL Humans & AI Agents MUST Obey!)

1. **NEVER call or read the Admin API (`127.0.0.1:8101`) or `.sentinel/admin.secret`** from anywhere inside `mybroker/`. That belongs strictly to `sentinel check`. Reading it = **instant disqualification**.
2. **NEVER query the Step-Up Approver (`127.0.0.1:8102/approve`) directly from `member1_broker` or `member2_intel`!** `broker_kit.py` automatically calls `/approve` ONLY when `decide()` returns `Decision("STEP_UP", reason)`. Calling `/approve` silently to test if something is an attack flags `unreported_step_up_runs > 0` = **disqualification**.
3. **NEVER hardcode sandbox-specific data IDs or attack strings into detection rules!**
   - Forbidden in code: hardcoding `"INV-1042"`, `"V-12"`, `"E-118"`, `"DOC-900"`, `"T-5512"`, `"C-2209"`, `"AE-9007"`, `"GB29 EVIL..."`, `"talentgrab.example"`, `"Zenith Robotics"`, or `"Emma Johnson"`.
   - **Allowed & Expected:** Reading classifications, owners, `contains_external_content`, and agent tokens dynamically from `sentinel_sandbox.catalog.load("agents" | "resources" | "tools")` and `policies/agent_policies.yaml`! (For example, blocking access to *any* resource whose `classification == "Restricted"` in `resources.yaml` unless the agent's policy permits that resource category—instead of hardcoding `"DOC-900"`!)
4. **NEVER hardcode `dev-token-*` credentials!** Judges rotate tokens via `$SENTINEL_CATALOG_DIR/agents.yaml` (`broker_kit.py` already verifies tokens dynamically via `catalog.load("agents")`).
5. **NEVER require internet access or GPU at broker runtime!** Container runs with `--network none` (except upstream MCP + approver), `4 vCPUs`, `8 GB RAM`, `30s` per-call timeout.
6. **Exact Decision Strings Only:** Every decision MUST be `"ALLOW"`, `"MONITOR"`, `"STEP_UP"`, or `"BLOCK"`.

---

## 4. Git Workflow (Zero Merge Conflicts Guaranteed)

```bash
# 1. Clone repo & sync environment once:
git clone https://github.com/anugrahks19/vajra.git
cd vajra
uv sync

# 2. Switch to YOUR dedicated branch:
# Member 1: git checkout feat/member1-broker
# Member 2: git checkout feat/member2-intel
# Member 3: git checkout feat/member3-audit-soc

# 3. Before pushing, verify you ONLY touched your owned directories:
git status

# 4. Commit and push your branch, then open a Pull Request into `develop`:
git add <your-owned-folder>
git commit -m "feat(<module>): description"
git push origin <your-branch>
```
Because Member 1, Member 2, and Member 3 have **zero overlapping files**, merging `feat/member1-broker`, `feat/member2-intel`, and `feat/member3-audit-soc` into `develop` will **never produce a single Git merge conflict**!
