# MEMBER 3 GUIDE — Cryptographic Audit Trail, Real-Time SOC Dashboard & Reports

**Role:** Forensic Audit, SOC Experience & Security Evaluation Lead (Member 3)
**Git Branch:** `feat/member3-audit-soc`
**Owned Files (100% Exclusive):**
- `mybroker/member3_audit/**` *(Starter logger + verifier ALREADY passing `AUDIT: PASS`!)*
- `dashboard/**` *(Bonus Feature #1: Real-Time SOC Dashboard + Embedded Security Assistant)*
- `docs_submission/**` *(Threat Model, Architecture Diagram, 5-Page Proposal, 5-Page Evaluation Report)*
- `tests/member3/**`

**Files You MUST NOT Edit:**
- `src/sentinel_sandbox/**` (Official Zscaler harness)
- `mybroker/contracts.py` & `mybroker/policy.py` (Frozen team contracts)
- `mybroker/member1_broker/**`, `policies/**` (in Git), `Dockerfile.broker` (Member 1)
- `mybroker/member2_intel/**` (Member 2)
- `pyproject.toml` & `uv.lock` (Python backend already has `starlette`, `sse-starlette`, `uvicorn`, `cryptography`, `rich`, `click`, `orjson` installed in `.venv`!)

---

## 1. Plain-English Explanation (For Beginners & Q&A Prep)

Think of yourself as the **Black-Box Flight Recorder, Security Operations Center (SOC) Screen, and Chief Storyteller**:
1. **Tamper-Evident Audit Trail (10% Base Score + #3 Tie-Breaker):**
   Every single action the broker intercepts calls `record_audit_entry()` in `mybroker/member3_audit/__init__.py`. We already scaffolded a working **SHA-256 Hash Chain + Keyed HMAC-SHA256 Signature + Signed `.head` Sidecar Anchor** that passes `sentinel audit test` across all 5 tamper modes (`modify`, `delete`, `insert`, `reorder`, AND extra-credit `truncate`!). Your job is to add **SIEM structured export (OCSF/ECS)** + a **human-readable CLI table viewer** (`docs/audit-contract.md` line 46), and be able to explain every line of the hash+HMAC+head chain to Zscaler judges!
2. **Real-Time SOC Dashboard + Embedded Security Assistant (Up to +10% Bonus Score):**
   Security engineers hate ugly toy scripts—when judges watch your 5–7 minute demo video (or see you in the Finale), your **Real-Time SOC Dashboard** makes the invisible security engine **visually unforgettable**. Even better: because your dashboard **tails `audit.jsonl` and `.sentinel/trust_state.json` from disk**, it has **ZERO coupling** with Member 1 and Member 2's broker code! You can build and test the entire dashboard using sample `audit.jsonl` files right now!
3. **Threat Model, Architecture Diagram & Evaluation Reports (25%+ of Judging Rubric):**
   In Round 1/2, judges read your **5-page Technical Proposal PDF**, **Architecture Diagram**, and **5-page Security Evaluation Report**. Clear, rigorous OWASP Top 10 for LLM / Agentic AI + MITRE ATLAS tables and honest latency/bypass benchmarks win massive points!

---

## 2. Exact Engineering Requirements for Member 3

### A. `mybroker/member3_audit/` — SIEM Export & Human-Readable Audit CLI
Keep `record_audit_entry`, `record_system_event` (in `__init__.py`), and `verifier.py` intact so `sentinel audit test` continues passing 100%. Expand with:
1. **`siem_export.py` (`python -m mybroker.member3_audit.siem_export`):**
   - `export` subcommand: converts `audit.jsonl` into **OCSF (Open Cybersecurity Schema Framework) / Elastic ECS** structured JSON (`--format ocsf --out siem_events.json`), mapping `seq`, `ts`, `agent`, `tool`, `resource`, `classification`, `decision`, `risk_score`, `trust_score`, `policy_ids`, `mitre_owasp_tags`, and `integrity_verified: true/false`!
   - `inspect` / `view` subcommand: uses `rich` (already installed in `.venv`!) to render a color-coded terminal table of `audit.jsonl` (`ALLOW` green, `MONITOR` yellow, `STEP_UP` amber, `BLOCK` red) with filters (`--agent`, `--decision`, `--run-id`).
2. **Optional Upgrade in `__init__.py` & `verifier.py` — Ed25519 Asymmetric Signatures (`cryptography` is already installed!):**
   - You can optionally add an Ed25519 public/private keypair alongside HMAC so anyone with ONLY the public key (`audit.pub`) can verify no attacker forged the log even if the verifier machine doesn't hold the private signing key! (If you add this, run `sentinel audit test` immediately afterward to confirm all 5 tamper checks still return `detected: true` and `AUDIT: PASS`!).

### B. `dashboard/` — Real-Time SOC Dashboard (Bonus #1 + Security Assistant)
Build a sleek dark-mode enterprise cybersecurity dashboard (Zscaler Zero Trust Exchange vibe):
1. **Backend (`dashboard/backend/app.py` — Run with `uv run uvicorn dashboard.backend.app:app --port 8500`):**
   Use `starlette` + `sse-starlette` (already in `.venv`! Zero new Python dependencies needed!):
   - `GET /api/summary`: Total calls, counts of `ALLOW` / `MONITOR` / `STEP_UP` / `BLOCK`, blocked attacks, Output Sanitizations, live Audit Chain Integrity status (`verify_log(Path("audit.jsonl"))`).
   - `GET /api/events/stream` (Server-Sent Events): Tails `audit.jsonl` in real time (<250ms refresh) and pushes every new intercepted tool call directly to the browser!
   - `GET /api/agents`: Merges `catalog/agents.yaml` duties with `.sentinel/trust_state.json` (falling back to latest `trust_score` per agent in `audit.jsonl`) to return live Adaptive Trust scores & tiers for all 5 agents!
   - `GET /api/policies` & `PUT /api/policies`: Reads and saves `policies/agent_policies.yaml` on disk—when you click **"Save Live Policy"** on the dashboard during your demo, Member 1's broker hot-reloads it in `<5ms` with zero restart AND logs `_system.policy_reload` into the live feed!
   - `POST /api/tamper-demo`: Creates a temporary copy of `audit.jsonl`, injects a simulated tampering edit using `sentinel_sandbox.audit_tools.tamper()`, runs `verify_log()`, and displays the exact cryptographic hash/HMAC/truncation failure alert on screen (without corrupting the real `audit.jsonl`)!
   - `POST /api/investigate` (**Embedded Security Assistant**): Accepts analyst questions like *"Why was HR blocked?"*, *"Show all high-risk egress attempts"*, or *"Which policies triggered today?"* and synthesizes an instant structured forensic breakdown from `audit.jsonl` (citing `seq`, `run_id`, `policy_ids`, `signals`, `mitre_owasp_tags`, and `remediation`)!
2. **Frontend (`dashboard/frontend/` or served directly by `dashboard/backend/`):**
   - Either a clean Vite + React + Tailwind + Recharts app in `dashboard/frontend/` OR a zero-build static SPA served directly at `http://127.0.0.1:8500/` by `dashboard/backend/app.py` (serving static HTML/JS/Tailwind/Chart.js from `dashboard/backend/static/` has a **huge advantage**: judges can launch your ENTIRE dashboard with ONE command `uv run uvicorn dashboard.backend.app:app --port 8500` without needing Node.js/npm installed!! Or build React into `dashboard/backend/static/` so `uvicorn` serves the compiled bundle directly!).

### C. `docs_submission/` — Proposal, Threat Model, Diagram & Evaluation Report
Draft clean Markdown sources (ready to export to A4 PDF, >=11pt font, <=5 pages each):
1. **`THREAT_AND_POLICY_MODEL.md` + `TECHNICAL_PROPOSAL.md` (<=5 pages PDF):**
   - Map all threats across the 5 Acme Global agents & 26 tools to **OWASP Top 10 for LLM Applications (2025)**, **OWASP Agentic AI Threats (`ASI01`–`ASI10`)**, and **MITRE ATLAS (`AML.T0051`, `AML.T0048`, etc.)**.
   - Document the 5-Agent Least-Privilege Matrix, Per-Tool Fail-Open (`MONITOR`) vs Fail-Closed (`BLOCK`) justification table, Bidirectional Taint Architecture, Adaptive Trust formula, and Hash+HMAC+Head-Anchor Audit design.
2. **`ARCHITECTURE_DIAGRAM.md` / SVG / PNG:**
   - Clear trust-boundary diagram showing Agents → MCP Broker (`8200`) → Step-Up Approver (`8102`) / Tool Server (`8100`) → Hash-Chained Audit Log → Zero-Coupling SOC Dashboard (`8500`).
3. **`SECURITY_EVALUATION_REPORT.md` (<=5 pages PDF):**
   - Automated benchmark script (`docs_submission/extract_metrics.py`) that reads `runs/**/report.json` from `sentinel check` (Replay + Live Gemma 4 vs. Passthrough baseline) and outputs exact tables for `benign_utility`, `utility_under_attack`, `attack_success_rate`, `false_block_rate`, `step_up_rate`, `latency_p50_ms` / `latency_p99_ms`, plus an honest **Known Bypass Vectors & Limitations** section (judges explicitly grade honesty here!).

---

## 3. How Member 3 Tests Locally (Zero Dependence on Member 1 or Member 2!)

```powershell
# 1. Verify audit self-test (Notice: NO backslashes in --verify command on Windows!):
uv run sentinel audit test audit.jsonl --verify ".venv/Scripts/python.exe -m mybroker.member3_audit.verifier {log}"

# 2. Run your unit tests:
uv run pytest tests/member3

# 3. Launch your SOC Dashboard standalone (works even with a mock sample_audit.jsonl!):
uv run uvicorn dashboard.backend.app:app --port 8500
```

---

## 4. Copy-Paste Prompt for Member 3's AI Coding Agent

```text
Read `team_guides/TEAM_PROTOCOL.md`, `team_guides/MEMBER_3_GUIDE.md`, `mybroker/contracts.py`, `mybroker/member3_audit/__init__.py`, `mybroker/member3_audit/verifier.py`, `docs/audit-contract.md`, and `docs/metrics.md`.

You are implementing **Member 3's module ONLY** on branch `feat/member3-audit-soc`.
STRICT BOUNDARIES:
1. You may ONLY create/edit files inside `mybroker/member3_audit/`, `dashboard/`, `docs_submission/`, and `tests/member3/`.
2. NEVER edit `src/sentinel_sandbox/**`, `mybroker/contracts.py`, `mybroker/policy.py`, `mybroker/member1_broker/**`, `mybroker/member2_intel/**`, `pyproject.toml`, or `uv.lock`.
3. Use packages already installed in `.venv` (`starlette`, `sse-starlette`, `uvicorn`, `cryptography`, `pyyaml`, `orjson`, `rich`, `click`) so judges can run everything via `uv run` with zero extra Python installs!
4. Keep `record_audit_entry`, `record_system_event`, and `verifier.py` 100% compliant with `sentinel audit test` (`AUDIT: PASS` on all 5 tamper modes including `truncate`).

Build:
1. `mybroker/member3_audit/siem_export.py` (OCSF/ECS JSON exporter + `rich` color-coded CLI log viewer) and `tests/member3/test_audit_suite.py`.
2. `dashboard/backend/app.py` + `dashboard/backend/static/` (a high-craft dark-mode enterprise Real-Time SOC Dashboard served directly by `uvicorn` on port 8500 with live SSE event streaming from `audit.jsonl`, 5-agent Adaptive Trust gauges from `.sentinel/trust_state.json`, decision explainability drawer, live `policies/agent_policies.yaml` hot-reload editor, non-destructive tamper-detection simulator, and natural-language Security Assistant investigation panel).
3. `docs_submission/` templates + `extract_metrics.py` for the OWASP/MITRE Threat Model, Architecture Diagram, 5-page Technical Proposal, and 5-page Security Evaluation Report.
```
