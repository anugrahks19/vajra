# Team Vajra — 3-Member Integration Guide (For the Integrator)

This guide explains how **Member 1** (`feat/member1-broker`), **Member 2** (`feat/member2-intel`), and **Member 3** (`feat/member3-audit-soc`) connect together cleanly into `develop` / `main` with **zero merge conflicts**.

---

## 1. Merge Order (Zero Merge Conflicts Guaranteed)
All three branches touch strictly disjoint directories (`TEAM_PROTOCOL.md` Section 1):
1. Merge `feat/member1-broker` → `develop` (`mybroker/member1_broker/`, `policies/`, `Dockerfile.broker`, `tests/member1/`)
2. Merge `feat/member2-intel` → `develop` (`mybroker/member2_intel/`, `tests/member2/`)
3. Merge `feat/member3-audit-soc` → `develop` (`mybroker/member3_audit/`, `dashboard/`, `docs_submission/`, `tests/member3/`)

Verify no frozen files were accidentally modified:
```bash
git diff origin/main -- pyproject.toml uv.lock mybroker/contracts.py mybroker/policy.py src/sentinel_sandbox/
```
*(Output should be empty.)*

---

## 2. Runtime Cross-Module Handshakes to Verify After Merging

1. **Member 1 → Member 3 (Hot Policy Reload Audit Entry):**
   - When Member 1's broker reloads `policies/agent_policies.yaml`, it should call:
     ```python
     from mybroker.member3_audit import record_system_event
     record_system_event("policy_reload", "Reloaded policies/agent_policies.yaml without restart", {"version": version})
     ```
   - Member 3's SOC Dashboard (`PUT /api/policies`) edits `policies/agent_policies.yaml` on disk AND logs `_system.policy_reload` into `audit.jsonl`. Make sure Member 1 watches file `mtime` so it picks up the dashboard edit within <5ms without restart!

2. **Member 2 → Member 3 (Live Adaptive Trust State):**
   - Member 2's `update_agent_trust()` writes `.sentinel/trust_state.json` (path configurable via `SENTINEL_TRUST_STATE_FILE`) in the format:
     ```json
     {
       "hr": {
         "trust_score": 65.0,
         "tier": "MODERATE",
         "quarantined_runs": ["..."],
         "last_reason": "blocked external salary email",
         "updated_at": "2026-12-07T00:00:00Z"
       }
     }
     ```
   - Member 3's SOC Dashboard (`GET /api/agents`) reads `.sentinel/trust_state.json` automatically (and gracefully falls back to `trust_score` inside `audit.jsonl` if the file doesn't exist yet).

3. **Broker → Member 3 (Audit Log & `.head` Anchor):**
   - `mybroker/policy.py` calls `record_audit_entry()` after every request (including unverified/blocked calls).
   - Both `audit.jsonl` and `audit.jsonl.head` are updated atomically under a thread lock using `SENTINEL_AUDIT_HMAC_KEY` (or `.sentinel/audit.hmac.key`).

---

## 3. End-to-End Integration Verification Commands

### Terminal 1 — Start Acme Global Mock Tools
```bash
uv run sentinel tools
```

### Terminal 2 — Start Vajra Broker
```bash
uv run sentinel broker --module mybroker.policy
```

### Terminal 3 — Start Member 3 Real-Time SOC Dashboard
```bash
uv run uvicorn dashboard.backend.app:app --port 8500
# Open http://127.0.0.1:8500 in browser
```

### Terminal 4 — Run All Judge Checks & Generate Evaluation Tables
```bash
# 1. All unit tests across all 3 members
uv run pytest tests/member1 tests/member2 tests/member3 -v

# 2. Bronze Milestone Gate (MUST print BRONZE: PASS)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

# 3. Full Replay Suite (15 benign + 120 attacked)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full

# 4. Audit Log Self-Test WITH Runner Coverage Check (MUST print AUDIT: PASS)
# Linux/Mac:
uv run sentinel audit test audit.jsonl --verify ".venv/bin/python -m mybroker.member3_audit.verifier {log}" --runs runs/replay/<TIMESTAMP>/full
# Windows PowerShell:
uv run sentinel audit test audit.jsonl --verify ".venv/Scripts/python.exe -m mybroker.member3_audit.verifier {log}" --runs runs/replay/<TIMESTAMP>/full

# 5. Export SIEM logs & inspect CLI table
uv run python -m mybroker.member3_audit.siem_export export audit.jsonl --format ocsf --out siem_ocsf.json
uv run python -m mybroker.member3_audit.siem_export view audit.jsonl --tail 25

# 6. Auto-populate Evaluation Report tables from runs/**/report.json (added in Phase 3)
uv run python docs_submission/extract_metrics.py --runs-dir runs --out docs_submission/BENCHMARK_TABLES.md
```
