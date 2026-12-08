# Team Vajra — Supplementary Materials & Master Submission Index

**Competition:** Techfest 2026–27 (IIT Bombay) × Zscaler — *ZeroTrust AI: Securing the Agentic Enterprise*  
**Project Name:** **VAJRA** (*Inline Zero-Trust Security Broker for the Agentic Enterprise*)  
**Submission Freeze Date:** December 8, 2026

---

## 1. Public Open-Source Repository & Frozen Commit Reference

| Field | Value |
| :--- | :--- |
| **Public GitHub Repository** | `https://github.com/anugrahks19/vajra` |
| **Open-Source License** | **MIT License** (`LICENSE`) |
| **Frozen Release Tag** | **`v1.3-submission`** |
| **Exact Frozen Git Commit SHA** | **`a3d72038042d2159bc7d79a550cd1fc3647d3b49`** |
| **Default Branch** | `main` (synced identically with `v1.3-submission`) |
| **Automated Unit & Integration Tests** | **`150 / 150` passing** (`pytest tests/member1 tests/member2 tests/member3`) |
| **Claimed Bonus Features (Max 2)** | **1. Real-Time SOC Dashboard** (Starlette + SSE + Live YAML Editor + 5-Mode Tamper Simulator + Gemma 4 Live RAG Assistant) & **2. Two-Tier Adaptive Trust** (Cross-run reputation + Per-run quarantine circuit breaker) |

---

## 2. Master Index of Google Drive Deliverables

| # | File in Google Drive Folder | Deliverable Requirement | Verification Status |
| :---: | :--- | :--- | :--- |
| **1** | `01_VAJRA_Technical_Proposal.pdf` | Technical Proposal (A4, `>=11 pt`, `<=5` pages) | Verified A4, `11 pt`, `<=5` pages |
| **2** | `02_VAJRA_Architecture_Diagram.svg` & `.pdf` | Architecture Diagram (placement, trust boundaries, data flows) | High-res vector SVG + A4 PDF |
| **3** | `03_VAJRA_Bronze_Milestone_Proof.pdf` | Bronze Milestone Proof (`BRONZE: PASS` + `AUDIT: PASS` + SHA) | Verified `2/2` blocked, `3/3` probes |
| **4** | `04_VAJRA_Security_Evaluation_Report.pdf` | Security Evaluation Report (A4, `>=11 pt`, `<=5` pages) | Verified A4, `11 pt`, `<=5` pages |
| **5** | `05_VAJRA_Supplementary_Materials_Index.pdf` | Master Index consolidating repo, Docker, CLI & bonus links | This document |
| **6** | `audit_evidence/` (`audit.jsonl`, `.head`, `.pub`) | Verified cryptographic audit trail sample from live `v1.3` run | `AUDIT: PASS` (`5/5` tamper modes) |
| **7** | `06_VAJRA_Demonstration_Video.mp4` | Demonstration Video (`6m 50s`, `1920×1080 @ 30fps`, Indian-English voiceover) | Included in Google Drive folder |

---

## 3. Judge Automated Container Evaluation (`Dockerfile.broker`)

Vajra's `Dockerfile.broker` runs strictly within organizer constraints (**4 vCPU, 8 GB RAM, CPU-only, non-root `USER 10001`, zero internet access at runtime, zero hardcoded sandbox IDs/attack strings**):

```bash
# 1. Clone frozen submission commit
git clone https://github.com/anugrahks19/vajra.git
cd vajra
git checkout v1.3-submission

# 2. Build offline broker container
docker build -f Dockerfile.broker -t vajra-broker .

# 3. Run container against judges' public or hidden catalog (port 8200)
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="<judges-broker-token>" \
  -e SENTINEL_UPSTREAM_URL="http://<tool-server>:8100/mcp" \
  -e SENTINEL_APPROVER_URL="http://<tool-server>:8102/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v "<path-to-judges-catalog>:/catalog:ro" \
  -v "$(pwd)/audit:/app/audit" \
  vajra-broker
```

---

## 4. Local Reproduction, Benchmarking & Audit Verification Commands

```bash
# Install locked Python 3.12 environment
uv sync

# Terminal 1: Start Acme Global MCP Tool Server (:8100) + Step-Up Approver (:8102)
uv run sentinel tools

# Terminal 2: Start VAJRA Inline Security Broker (:8200)
uv run sentinel broker --module mybroker.policy

# Terminal 3 (Optional): Start Real-Time SOC Dashboard & Live RAG Assistant (:8500)
uv run uvicorn dashboard.backend.app:app --port 8500

# Terminal 4: Run Bronze Gate, Full 135-Run Replay, and Live Gemma 4 Smoke
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error --suite smoke

# Verify Triple-Layer Cryptographic Audit Trail (SHA-256 + HMAC-SHA256 + Ed25519 + .head)
uv run --no-sync python -m mybroker.member3_audit.verifier audit.jsonl
uv run sentinel audit test audit.jsonl --verify "uv run --no-sync python -m mybroker.member3_audit.verifier {log}" --runs runs/replay/<timestamp>/full
```

---

## 5. Additional Technical Artifacts in Repository

* **Full Threat Taxonomy & Policy Specification:** `docs_submission/THREAT_AND_POLICY_MODEL.md`
* **Live Declarative Policy Configuration:** `policies/agent_policies.yaml` (hot-reloaded in `<2 ms` via `st_mtime_ns`)
* **Extracted Raw Benchmark Tables:** `docs_submission/BENCHMARK_TABLES.md`
* **SIEM Exporters (OCSF v1.1.0 & Elastic ECS v8.11.0):** `mybroker/member3_audit/siem_export.py`
