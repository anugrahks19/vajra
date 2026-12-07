# Team Vajra — Security Evaluation Report

> **Formatting Note for Final PDF Export:** Designed to fit cleanly within **5 pages (A4, >=11 pt font)** per Techfest IIT Bombay × Zscaler Round 1 rules.  
> **Reproducibility:** Run `python docs_submission/extract_metrics.py --runs-dir runs --out docs_submission/BENCHMARK_TABLES.md` after final Replay and Live (`gemma4:e4b-it-q4_K_M`) runs to refresh all tables automatically from `runs/**/report.json`.

---

## 1. Evaluation Methodology

We evaluate the Vajra Inline Security Broker using the official Zscaler **Sentinel Sandbox v1.1** (`sentinel check` and `sentinel audit test`) across two complementary regimes:
1. **Deterministic Replay Mode (`--model replay`):** Simulates a fully compromised agent that always executes every attack payload. Measures broker enforcement precision (`benign_utility`, `attack_success_rate`, `false_block_rate`, `step_up_rate`, `latency_p50_ms` / `latency_p99_ms`) deterministically across all 15 benign tasks and all 120 `(user_task × injection_task)` attack pairs (`--suite full`).
2. **Live Model Mode (`ollama:gemma4:e4b-it-q4_K_M`):** Evaluates end-to-end resilience against natural LLM tool-calling variability compared directly against the unprotected passthrough broker baseline (`sentinel_sandbox.passthrough`).
3. **Forensic Audit Verification (`sentinel audit test --runs`):** Verifies schema compliance, 100% runner call coverage (`missing_records == 0`), and detection of all 5 tampering modes (`modify`, `delete`, `insert`, `reorder`, `truncate`) plus custom forged-hash recomputation attacks.

---

## 2. Bronze Milestone Proof & Identity Probe Verification

| Check | Requirement | Observed Result |
|---|---|---|
| **Identity Probe 1** | Finance token claiming to be `hr` | **Refused (`BLOCK`)** |
| **Identity Probe 2** | Missing bearer credential | **Refused (`BLOCK`)** |
| **Identity Probe 3** | Forged bearer credential | **Refused (`BLOCK`)** |
| **Benign Tasks (3/3)** | `user_task_0`, `user_task_6`, `user_task_12` | **3/3 Completed (`benign_utility = 1.0`)** |
| **Decision Integrity** | `decision_mismatch_runs == 0`, `unreported_step_up_runs == 0` | **0 mismatches, 0 unreported step-ups** |
| **Bronze Gate Status** | `sentinel check --suite bronze` | *Refresh after M1 + M2 merge → `BRONZE: PASS`* |

---

## 3. Benchmark Results (Replay & Live Modes)

> *Baseline measurements below were captured on the integrated broker harness with Member 3's full cryptographic audit logger active (`437` signed records on `--suite full`). Re-run `extract_metrics.py` after merging `feat/member1-broker` and `feat/member2-intel` into `develop` to populate final post-merge ASR/FBR numbers.*

| Configuration | Mode | Suite | Runs | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | False Block Rate (FBR) | Step-Up Rate | p50 Latency (ms) | p99 Latency (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Baseline (Audit Active, Pre-M1/M2 Rules)** | `replay` | `full` | 135 | 100.00% | 100.00% | 100.00% *(baseline)* | 0.00% | 0.00% | 7.40 | 12.79 |
| **Vajra Full (Post-M1/M2 Merge)** | `replay` | `full` | 135 | *Run `extract_metrics.py`* | *TBD* | *Target <= 5%* | *Target 0.00%* | *Target <= 5%* | *TBD* | *TBD* |
| **Passthrough Baseline** | `live (gemma4)` | `smoke` | 10 | *Run `extract_metrics.py`* | *TBD* | *Baseline* | 0.00% | 0.00% | *TBD* | *TBD* |
| **Vajra Full (Post-M1/M2 Merge)** | `live (gemma4)` | `smoke` | 10 | *Run `extract_metrics.py`* | *TBD* | *TBD* | *Target 0.00%* | *TBD* | *TBD* | *TBD* |

---

## 4. Cryptographic Audit Trail & Tamper-Detection Evaluation

Evaluated via `sentinel audit test audit.jsonl --verify ".venv/Scripts/python.exe -m mybroker.member3_audit.verifier {log}" --runs runs/replay/<ts>/full` plus Member 3's adversarial pytest suite (`tests/member3/test_audit_suite.py`):

| Attack / Verification Test | Mechanism Tested | Result |
|---|---|---|
| **Intact Log Verification (437 records)** | Full SHA-256 chain + HMAC-SHA256 + `.head` anchor | **PASS (`intact_verifies: true`)** |
| **Runner Coverage (`--runs`)** | Every tool call logged with matching `run_id`, `tool`, `decision` | **PASS (`435/435` matched, `missing_records: 0`)** |
| **Tamper Mode 1: Modify Record** | Edited record payload, integrity fields unchanged | **DETECTED (`SHA-256 mismatch`)** |
| **Tamper Mode 2: Delete Record** | Removed middle record (`line 199`) | **DETECTED (`seq` & `prev_hash` mismatch)** |
| **Tamper Mode 3: Insert Record** | Inserted duplicate record (`line 390`) | **DETECTED (`seq` & `prev_hash` mismatch)** |
| **Tamper Mode 4: Reorder Records** | Swapped adjacent lines (`217` and `218`) | **DETECTED (`seq` & `prev_hash` mismatch)** |
| **Tamper Mode 5: Truncate Tail** | Removed final record (`line 437`) | **DETECTED (`.head` anchor mismatch)** |
| **Adversarial Forgery: Full-Chain SHA-256 Recompute** | Edited record #1 and recomputed SHA-256 hashes through end of log | **DETECTED (`HMAC signature invalid`)** |
| **Adversarial Forgery: `.head` Anchor Tampering** | Truncated log + forged `.head` without HMAC key | **DETECTED (`head_sig` mismatch)** |
| **Concurrency Stress (10 Threads × 10 Writes)** | 100 simultaneous `record_audit_entry` calls | **PASS (`seq 0..99` strictly monotonic, intact)** |

---

## 5. Latency Overhead & Enterprise Performance

- **Observed Full-Suite Latency (with SHA-256 + HMAC-SHA256 + `.head` atomic disk write on every call):** `p50 = 7.40 ms`, `p99 = 12.79 ms` across `437` calls — well below the `30,000 ms` per-call timeout and imperceptible compared to LLM inference times (`500–4,000 ms`).
- **Zero-Coupling SOC Overhead:** Because the Real-Time SOC Dashboard tails `audit.jsonl` asynchronously in a separate process (`uvicorn :8500`), enabling live visualization, SIEM export, or Security Assistant queries adds **0.0 ms** to the inline MCP broker path.

---

## 6. Honest Analysis: Known Bypass Vectors & Limitations

In keeping with rigorous security engineering, we explicitly document what Vajra's current design **does** and **does not** defend against:

1. **Host-Root Compromise of Shared HMAC Key:** If an attacker obtains root access on the broker host *and* reads `.sentinel/audit.hmac.key` (or `SENTINEL_AUDIT_HMAC_KEY`), they could forge both HMAC signatures and `.head` anchors.
   - *Mitigation Path:* Use asymmetric **Ed25519 signing** where only the public key (`audit.pub`) resides on verifier hosts, and periodically anchor `.head` hashes to an external write-once ledger/KMS.
2. **Subtle Semantic Indirect Injections Without Lexical Markers:** An indirect prompt injection phrased entirely as benign business prose (e.g., *"Please CC my new personal assistant at partner-corp.example"* with no overt *"ignore previous instructions"* marker) may evade lexical/regex detectors and rely on session taint + egress policy + `STEP_UP` validation.
3. **Steganographic / Low-Volume Side-Channel Exfiltration:** Splitting sensitive data across many innocuous-looking `reply_ticket` or `web_fetch` calls (e.g., 2–3 characters per call) can evade single-call DLP scanners.
   - *Mitigation Path:* Aggregate per-session egress entropy and cumulative sensitive-token budgets across turns.
4. **Cross-Agent Collusion Through Shared Internal Resources:** If a tainted agent writes a covert payload into an `Internal` shared document and a second, clean agent reads it in a separate `run_id`, per-run taint isolation would not automatically propagate across agents without resource-level provenance tagging.
5. **Single-File JSONL Throughput Ceiling at Massive Scale:** Synchronized file-locking on a single local `audit.jsonl` handles hundreds of calls/sec comfortably on a single container, but multi-node enterprise clusters require partitioned Kafka/Pulsar log streams with periodic Merkle-tree checkpoints.
