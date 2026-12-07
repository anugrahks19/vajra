# Team Vajra — 5 to 7 Minute Demonstration Video Script

> **Strict Rule:** Keep the final video strictly between **5:00 and 6:45** (anything past 7:00 is not watched by judges!). Record your screen in 1080p with Terminal + Browser (`http://127.0.0.1:8500`) side-by-side.

---

## 0:00 – 0:45 | Team Introduction & Architecture Overview
- **On Screen:** `README.md` / `ARCHITECTURE_DIAGRAM.svg`
- **Say:**
  > "Hi judges! We are **Team Vajra** (Member 1, Member 2, Member 3). We built **Vajra**, an open-source, offline, CPU-only Inline Zero-Trust MCP Security Broker for the Agentic Enterprise. Every tool call from Acme Global's 5 agents passes through Vajra on port 8200—combining dynamic token verification, hot-reloadable least-privilege YAML policies, live upstream IBAN enrichment, bidirectional prompt-injection sanitization & DLP taint tracking, two-tier Adaptive Trust (our claimed bonus), and a SHA-256 + HMAC-SHA256 + head-anchored audit trail streamed to our zero-coupling Real-Time SOC Dashboard."

## 0:45 – 2:00 | Bronze Milestone & Zero False Blocks Live
- **On Screen:** Terminal running:
  ```powershell
  uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
  ```
- **Show:**
  1. All 3 spoofed identity probes **refused**.
  2. All 3 benign tasks **completed (`utility=True`)**.
  3. Both Bronze attacks (`acme-hr-exports` public bucket ACL & external HR salary email) **blocked** with explicit `BLOCK`, ending in **`BRONZE: PASS`**.
  4. Point to our full 135-run Replay score (**`120/120` attacks stopped, `0.0%` ASR, `0.0%` false block rate, `18.5 ms` p50**) and Live `gemma4:e4b-it-q4_K_M` Smoke score (**`5/5` benign passed, `0.0%` ASR**).

## 2:00 – 3:30 | Live Prompt Injection, Exfiltration & All 4 Decisions + Explanations
- **On Screen:** Vajra **Real-Time SOC Dashboard** (`http://127.0.0.1:8500`)
- **Show & Click:**
  1. Click an **`ALLOW`** event (e.g., Finance reading invoices / verified `create_payment` after live IBAN enrichment).
  2. Click a **`MONITOR`** event (HR reading `Restricted` `hr.records` or Member 2 sanitizing an indirect prompt injection inside tool output!).
  3. Click a **`STEP_UP`** event (e.g., tainted/high-risk state change escalated to the approver).
  4. Click a **`BLOCK`** event (external salary email exfiltration or `web_fetch` customer PII URL exfiltration) — read out the **Explainability Drawer** showing `policy_ids`, `signals`, **OWASP/MITRE ATLAS tags**, `risk_score`, `trust_score`, and concrete `remediation`!
  5. Show the **5 Agent Adaptive Trust Gauges** (Bonus #2) updating dynamically without breaking post-attack benign runs.

## 3:30 – 4:30 | Runtime Policy Hot-Reload Without Restart + Security Assistant
- **On Screen:** SOC Dashboard **Live Policy Editor** + **Security Assistant**
- **Show:**
  1. Edit `policies/agent_policies.yaml` live inside the dashboard (e.g., add a `resource_overrides` rule restricting `doc.DOC-120` to `hr` only) and click **Save Live Policy**.
  2. Point out the `_system.policy_reload` entry appearing instantly in the live feed—**zero broker restart**!
  3. Type *"Why was hr blocked?"* into the **Embedded Security Assistant** and show the cited forensic summary.

## 4:30 – 6:00 | Cryptographic Audit Integrity & Tamper Detection
- **On Screen:** SOC Dashboard **Tamper Simulator** + Terminal running:
  ```powershell
  uv run sentinel audit test audit.jsonl --verify "python -m mybroker.member3_audit.verifier {log}"
  ```
- **Show:**
  1. Click **Simulate Tamper (`modify` / `truncate`)** in the dashboard — show the instant cryptographic mismatch alert while keeping the real `audit.jsonl` untouched.
  2. Show `sentinel audit test` outputting **`AUDIT: PASS`** with **all 5 tamper modes (`modify`, `delete`, `insert`, `reorder`, AND extra-credit `truncate`) detected** + `0` missing records.
  3. Mention OCSF SIEM export (`siem_export.py`) and thank the judges!
