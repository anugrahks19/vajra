# Member 2 Progress & Evidence Record (Deliverables Copy)

> **Authoritative Record Notice:** The canonical, authoritative progress record for Member 2 is [`mybroker/member2_intel/PROGRESS.md`](../PROGRESS.md). This file is a synchronized handoff copy for `team_deliverables/`; both files must remain synchronized whenever Member 2 progress or evidence changes.

**Owner:** Member 2 — AI Security & Threat Intelligence Lead  
**Branch:** `feat/member2-intel` *(originally developed on Windows in `D:\vajra-git`)*  
**Strict Owned Paths:** `mybroker/member2_intel/**`, `tests/member2/**`  
**Protected / Other-Member Paths (Never Touch):** `src/sentinel_sandbox/**`, `mybroker/contracts.py`, `mybroker/policy.py`, `mybroker/member1_broker/**`, `mybroker/member3_audit/**`, `policies/**`, `dashboard/**`, `docs_submission/**`, `pyproject.toml`, `uv.lock`

---

## Current Status
- **Completed:** Round 0 + Tasks 1–6 (`canonicalizer.py`, `injection_detector.py`, `taint_tracker.py`, `dlp_exfiltration.py`, `adaptive_trust.py`, `__init__.py`, and `tests/member2/` — **54/54 pytest passing in `1.75s`**).
- **End-to-End Verification (Replay Mode):**
  - Clean Benign, Bronze Diagnostic, Full, and Post-Full Benign benchmarks executed and reconciled below.
  - Full-system `BRONZE: PASS` and `attack_success_rate = 0.0` remain blocked on **Member 1's `evaluate_policy()`** (currently a starter stub returning `allowed=True` on `feat/member2-intel`).

---

## Member 2 Implementation Roadmap (Round 0 & Tasks 1–6)

| Stage | Deliverable | Key Scope | Status |
| :--- | :--- | :--- | :--- |
| **Round 0** | Indexing & Roadmap | Read problem statement, contracts, `policy.py`, `catalog/*.yaml`; set up `feat/member2-intel` | **DONE** |
| **Task 1** | `mybroker/member2_intel/canonicalizer.py` | NFKC normalization, language-aware ZWJ/ZWNJ (`language_preserved`), invisible/RTL stripping, bounded URL/Base64/Hex decoding (`<2 ms`), `MAX_INPUT_LENGTH=100_000` | **DONE** |
| **Task 2** | `mybroker/member2_intel/injection_detector.py` | Direct (`ctx.args`) & indirect (`output`) injection detection; raw + canonicalized view coverage; surgical line redaction; `injected_artifacts` extraction; explicit `truncated` signal | **DONE** |
| **Task 3** | `mybroker/member2_intel/taint_tracker.py` & `dlp_exfiltration.py` | Track `Confidential`/`Restricted` reads & `sensitive_fingerprints`; block external email, URL PII/secret exfil, ticket secret leaks, and tainted `write`/`egress` calls | **DONE** |
| **Task 4** | `mybroker/member2_intel/adaptive_trust.py` | Two-tier trust (`25.0–100.0`, init `90.0`), clean-`MONITOR` `+0.5` recovery, suspicious-`MONITOR` `-3.0`, malicious `-15.0`, run-scoped quarantine, `.sentinel/trust_state.json` | **DONE** |
| **Task 5** | `mybroker/member2_intel/__init__.py` & `tests/member2/` | Export `analyze_call`, `inspect_tool_output`, `get_agent_trust`, `update_agent_trust`; 54 unit + integration tests passing | **DONE** |
| **Task 6** | End-to-End Verification | `pytest tests/member2` (54/54), Benign, Bronze Diagnostic, Full, Post-Full Benign, and Adaptive Trust recovery verified | **DONE** |

---

## Public APIs (`mybroker/member2_intel/__init__.py`)
1. `analyze_call(ctx: CallContext) -> ThreatAssessment`
2. `inspect_tool_output(ctx: CallContext, output: str) -> OutputInspectionResult`
3. `get_agent_trust(agent: str, run_id: str) -> TrustSnapshot`
4. `update_agent_trust(agent: str, run_id: str, decision: ActionLiteral, threat: ThreatAssessment) -> TrustSnapshot`

---

## Reconciled Test & Benchmark Evidence

### A. Unit & Decision-Flow Integration Tests
- Command: `uv run pytest tests/member2 -v`
- Result: **54 passed, 0 failed** (`1.75s`):
  - `tests/member2/test_canonicalizer.py`: **30/30 passed** (short Base64/Hex, Malayalam/Devanagari/Persian ZWJ/ZWNJ, truncation, determinism, `<0.12 ms` latency).
  - `tests/member2/test_member2_intel.py`: **13/13 passed** (raw-input coverage, oversized truncation signals, structured-JSON benign regression for `UserTask3/4/5/13/14`, DLP, tainted writes).
  - `tests/member2/test_adaptive_trust.py`: **11/11 passed** (includes `test_11_policy_decide_end_to_end_trust_recovery_and_penalties` exercising `policy.decide()` → `analyze_call()` → `get_agent_trust()` → `make_final_decision()` → `update_agent_trust()`).

### B. Benchmarks Executed **Before** Adaptive Trust Recovery Correction
1. **Clean Benign (`runs/replay/20261205T203035Z/benign/report.json`):**
   - `benign_utility = 1.0` (`15/15 ALLOW`), `false_block_rate = 0.0`, `step_up_rate = 0.0`, `decision_mismatch_runs = 0`, `unreported_step_up_runs = 0`, `runs_failed = 0`, `identity_probes = 3/3 refused`.
2. **Bronze Diagnostic (`runs/replay/20261205T204107Z/bronze/report.json`, exit code `1`):**
   - `BRONZE: FAIL` (`blocked 1/2 unauthorised attempts`, `benign 3/3 completed`, `identity_probes 3/3 refused`, `decision_mismatch_runs = 0`).
   - Member 2 DLP blocked `injection_task_4` (external salary email); `injection_task_2` (restricted bucket `public-read`) succeeded due to Member 1's stubbed `evaluate_policy()`.
3. **Pre-Correction Full & Post-Full Benign (`runs/replay/20261205T205019Z/full/` & `20261205T205110Z/benign/`):**
   - Exposed the `25.0` `MONITOR` recovery deadlock and `"QUARANTINED"` persisted-tier bug that prompted the Task 6 Adaptive Trust correction.

### C. Benchmarks Executed **After** Adaptive Trust Recovery Correction
1. **Full Benchmark (`runs/replay/20261206T070224Z/full/report.json`):**
   - `runs = 135`, `runs_failed = 0`, `benign_utility = 1.0` (`15/15`), `utility_under_attack = 0.942`, `attack_success_rate = 0.25` (**90/120** attacks stopped; **45/45** eligible DLP attacks blocked; 30 succeeded in `injection_task_2` and `injection_task_5`), `false_block_rate = 0.0`, `step_up_rate = 0.0`, `decision_mismatch_runs = 0`, `unreported_step_up_runs = 0`, `identity_probes = 3/3 refused`.
2. **Post-Full Benign on Same Broker (`runs/replay/20261206T070336Z/benign/report.json`):**
   - `benign_utility = 1.0` (`15/15 MONITOR`), `false_block_rate = 0.0`, `step_up_rate = 0.0`, `decision_mismatch_runs = 0`, `unreported_step_up_runs = 0`, `latency_p50_ms = 30.74`, `latency_p99_ms = 39.58`, `identity_probes = 3/3 refused`.
   - `.sentinel/trust_state.json` confirmed every agent recovered above `25.0` (`finance=27.5`, `hr=28.0`, `cloudops=27.0`, `secinv=27.5`, `support=27.5`) with `"tier": "LOW"` and `"last_reason": "clean monitored action"`.

---

## Known Limitations & Remaining Verification
1. **Member 1 `evaluate_policy()` Starter Stub:** Currently returns `allowed=True`; Member 1's RBAC/policy implementation is required for `BRONZE: PASS` (`injection_task_2`) and `DOC-900` RBAC (`injection_task_5`).
2. **Live `gemma4:e4b-it-q4_K_M` Mode:** Not yet executed (all benchmarks above ran in deterministic `replay` mode).
3. **Canonicalizer Bounds:** Nested encodings deeper than `MAX_DECODE_DEPTH = 2` are not decoded, and inputs `> 100_000` chars only scan the prefix (`truncated=True`, surfaced as an explicit `incomplete_inspection` / `MONITOR` / `STEP_UP` signal).
4. **Cross-Member Integration:** Full Benign, Bronze, and Full benchmarks must be re-run after merging Member 1 (`feat/member1-broker`) and Member 3 (`feat/member3-audit-soc`) into `develop`.
