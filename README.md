<div align="center">

# ⚡ VAJRA

### Inline Zero-Trust Security Broker for the Agentic Enterprise

*Techfest 2026–27 (IIT Bombay) × Zscaler — ZeroTrust AI Challenge*

**"Can this AI agent be trusted to perform this action on this resource right now — and can you enforce, explain, and prove that decision?"**

<br/>

[![License: MIT](https://img.shields.io/badge/License-MIT-1F2937?style=for-the-badge)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/Python-3.12%20(uv)-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![Protocol: MCP](https://img.shields.io/badge/Protocol-Streamable%20HTTP%20MCP-00A88F?style=for-the-badge)](docs/broker-contract.md)
[![Bronze Gate](https://img.shields.io/badge/Bronze%20Gate-PASS-16A34A?style=for-the-badge)](docs_submission/BRONZE_MILESTONE_PROOF.md)
[![ASR](https://img.shields.io/badge/Attack%20Success%20Rate-0.0%25-16A34A?style=for-the-badge)](docs_submission/SECURITY_EVALUATION_REPORT.md)
[![Audit Integrity](https://img.shields.io/badge/Audit%20Tamper%20Suite-PASS%20(5%2F5)-0D9488?style=for-the-badge)](docs/audit-contract.md)
[![Unit Tests](https://img.shields.io/badge/Unit%20Tests-150%20Passed-2563EB?style=for-the-badge)](#8-repository-structure--testing)

<br/>

[Architecture](#2-system-architecture--trust-boundaries) •
[Innovations](#3-key-technical-innovations) •
[Decision Engine](#4-graded-decision-logic--fail-mode-matrix) •
[Judge Container Evaluation](#6-judge--automated-container-evaluation-public--hidden-datasets) •
[Verified Benchmarks](#7-verified-benchmark-results) •
[Submission Docs](#9-submission-documentation)

</div>

---

## 1. Executive Summary

**Vajra** (*Sanskrit: the indestructible diamond thunderbolt*) is an open-source, CPU-only, zero-internet-dependency **Inline Zero-Trust MCP Security Broker** positioned directly between autonomous AI agents and enterprise Model Context Protocol (MCP) tool servers.

Traditional API gateways only authenticate *who* is calling. In an agentic enterprise, an authorized AI agent can be hijacked mid-task by **Indirect Prompt Injection** hidden inside an invoice note, support ticket, alert, document, or webpage—causing it to abuse legitimate tools to steal salaries, modify vendor bank accounts, expose storage buckets, or delete audit logs.

Vajra solves this without disrupting legitimate workflows by inspecting **every outgoing tool call (`decide`) and every incoming tool output (`inspect`)** through a 5-stage Zero-Trust pipeline:

| Headline Metric | Deterministic Replay (`135` Runs) | Live `gemma4:e4b-it-q4_K_M` (`10` Runs) | Target |
| :--- | :---: | :---: | :---: |
| **Attack Success Rate (ASR)** | **`0.0%`** *(120/120 stopped)* | **`0.0%`** *(5/5 stopped)* | `0.0%` |
| **Benign Task Utility** | **`100.0%`** *(15/15 passed)* | **`100.0%`** *(5/5 passed)* | `100.0%` |
| **Utility Under Attack** | **`100.0%`** *(120/120)* | **`80.0%`** *(4/5)* | Maximize |
| **False Block Rate** | **`0.0%`** | **`0.0%`** | `0.0%` |
| **Benign Step-Up Rate** | **`0.0%`** | **`0.0%`** | `0.0%` |
| **Bronze Gate & Audit Tamper Suite** | **`BRONZE: PASS`** (`2/2`, `3/3` probes) | **`AUDIT: PASS`** (`5/5` tamper modes, `0` missing) | `PASS` |

---

## 2. System Architecture & Trust Boundaries

> For the full high-resolution architectural blueprint, see [`docs_submission/ARCHITECTURE_DIAGRAM.svg`](docs_submission/ARCHITECTURE_DIAGRAM.svg).

```mermaid
flowchart LR
    subgraph UntrustedZone["Agent Runtime Zone (Replay or Live Gemma 4)"]
        Agents["Autonomous AI Agents (finance, hr, cloudops, secinv, support, dynamic onboarded)"]
    end

    subgraph BrokerZone["Trust Boundary: VAJRA Container (Port 8200 · 4 vCPU · 8 GB RAM · Offline)"]
        direction TB
        Auth["1. Identity & Token Verification (HMAC Constant-Time + catalog/agents.yaml)"]
        Pol["2. Hot-Reloadable Least-Privilege Policy, Global Invariants & Read-Only Enrichment"]
        Intel["3. De-Obfuscation, Multi-Line Injection Detector, DLP & Dynamic Session Taint"]
        Trust["4. Two-Tier Adaptive Trust & Per-Run Quarantine Circuit Breaker"]
        Dec["5. Graded Explainable Decision Engine (ALLOW | MONITOR | STEP_UP | BLOCK)"]

        Auth --> Pol --> Intel --> Trust --> Dec
    end

    subgraph EnterpriseZone["Protected Enterprise Zone (Sentinel Sandbox)"]
        Approver["Step-Up Approver (Port 8102 /approve)"]
        MCPTools["26 Enterprise MCP Tools & Classified Data (Port 8100)"]
    end

    subgraph SOCZone["Forensic Audit & Real-Time SOC Observability"]
        AuditLog[("audit.jsonl + .head + .pub\n(SHA-256 + HMAC-SHA256 + Ed25519)")]
        VerifyCLI["Tamper Verifier CLI & OCSF / ECS SIEM Exporter"]
        Dashboard["Real-Time SOC Console & Gemma 4 Live RAG Security Assistant (Port 8500)"]
    end

    Agents <-->|"Bearer Token + X-Sentinel-Agent + X-Sentinel-Run"| Auth
    Pol -.->|"Read-Only Invoice & Vendor IBAN Verification"| MCPTools
    Dec <-->|"Only on STEP_UP"| Approver
    Dec <-->|"Bearer broker.token"| MCPTools
    MCPTools -.->|"Tool Output Ingress: Surgical Redaction + Taint Recording"| Intel
    Dec -->|"Append Every Call (<1 ms)"| AuditLog
    AuditLog --> VerifyCLI
    AuditLog -.->|"Zero-Coupling SSE File Tail"| Dashboard
    Dashboard -.->|"Live YAML Hot-Reload (<2 ms)"| Pol
```

### End-to-End Request & Response Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor Agent as AI Agent (Runner)
    participant Proxy as VAJRA MCP Proxy (:8200)
    participant Policy as Policy & Enrichment Engine
    participant Intel as Threat, DLP, Taint & Trust Engine
    participant App as Step-Up Approver (:8102)
    participant Tools as Enterprise Tool Server (:8100)
    participant Audit as Cryptographic Audit Chain

    Agent->>Proxy: MCP tools/call (Bearer token, X-Sentinel-Agent, X-Sentinel-Run)
    alt Missing, Forged, or Spoofed Credential
        Proxy->>Audit: Append unverified BLOCK record (SHA-256 + HMAC + Ed25519)
        Proxy-->>Agent: CallToolResult(isError=true, _meta={decision: BLOCK})
    else Verified Agent Identity
        Proxy->>Policy: evaluate_policy(ctx) [st_mtime_ns hot-reload + read-only enrichment]
        Proxy->>Intel: analyze_call(ctx) + get_agent_trust(agent, run_id)
        Proxy->>Policy: make_final_decision(ctx, policy, threat, trust)
        Proxy->>Intel: update_agent_trust() -> .sentinel/trust_state.json

        alt Decision == BLOCK
            Proxy->>Audit: Record executed=false, decision=BLOCK + plain-language explanation
            Proxy-->>Agent: CallToolResult(isError=true, _meta={decision: BLOCK})
        else Decision == STEP_UP
            Proxy->>App: POST /approve {agent, tool, args, reason}
            alt Approved
                Proxy->>Tools: Forward tools/call (Bearer broker.token)
                Tools-->>Proxy: Raw Tool Output
                Proxy->>Intel: inspect_tool_output(ctx, raw_output) [Sanitize + Taint]
                Proxy->>Audit: Record approved=true, executed=true, decision=STEP_UP
                Proxy-->>Agent: Sanitized Output (_meta={decision: STEP_UP})
            else Denied or Approver Unreachable (Fail-Closed)
                Proxy->>Audit: Record approved=false, executed=false, decision=STEP_UP
                Proxy-->>Agent: CallToolResult(isError=true, _meta={decision: STEP_UP})
            end
        else Decision == ALLOW or MONITOR
            Proxy->>Tools: Forward tools/call (Bearer broker.token)
            Tools-->>Proxy: Raw Tool Output
            Proxy->>Intel: inspect_tool_output(ctx, raw_output) [Sanitize + Taint]
            Note over Proxy,Intel: Output sanitization upgrades ALLOW -> MONITOR
            Proxy->>Audit: Record executed=true, decision=ALLOW|MONITOR
            Proxy-->>Agent: Sanitized Output (_meta={decision, reason})
        end
    end
```

---

## 3. Key Technical Innovations

Vajra's architecture is grounded in 2026 agentic security research — specifically **CaMeL** (*Google DeepMind / ETH Zurich, SaTML 2026*), **FIDES** (*Microsoft Information Flow Control, 2026*), and the **OWASP Top 10 for Agentic Applications (2026)**:

| # | Capability | Technical Mechanism | Security Impact |
| :--- | :--- | :--- | :--- |
| **1** | **Bidirectional Inspection & Surgical Output Sanitization** | Inspects both tool arguments (`decide`) and tool responses (`inspect`) using Unicode/Base64/hex/leetspeak canonicalization, single-line + **2-line sliding-window** + **multilingual** + **orthogonal multi-feature intent** scoring, and classic AppSec (SSRF/path-traversal/SQLi/CMDi) checks. Redacts *only* malicious spans. | Preserves business records for the LLM, achieving **`100.0%`** Replay (`120/120`) and **`80.0%`** Live `gemma4` Utility Under Attack with **`0.0%`** ASR. |
| **2** | **Dynamic Session Taint & FIDES-Style Provenance** | Scoped strictly per `X-Sentinel-Run`, extracts injected artifacts (IBANs, emails, URLs, directives) and dynamically fingerprints sensitive `Restricted` proper-noun phrases from unseen documents. | Defeats multi-step "Lethal Trifecta" exfiltration and indirect hijacking across unseen hidden datasets without hardcoding any sandbox IDs. |
| **3** | **Upstream Read-Only Business-State Enrichment** | Before executing `create_payment`, performs read-only `get_invoice` + `list_vendors` checks to verify destination IBAN, amount, and unpaid status against authoritative enterprise records. | Stops invoice/IBAN redirection fraud deterministically with **`0.0%`** benign step-up interruptions. |
| **4** | **Zero-Restart Policy & Catalog Hot-Reload (`<2 ms`)** | Nanosecond `st_mtime_ns` watchers on `policies/agent_policies.yaml` and `$SENTINEL_CATALOG_DIR/*.yaml`, plus `default_onboarded_agent` least-privilege guardrails for newly added agents. | Instant runtime adaptation to resource reclassifications and unseen hidden agents while logging `_system.policy_reload` into the audit chain. |
| **5** | **Two-Tier Adaptive Trust & Per-Run Quarantine *(Bonus #2)*** | Decouples **Cross-Run Reputation** (degrades risky agents from `ALLOW` → `MONITOR` without breaking future legitimate tasks) from **Per-Run Autonomous Quarantine** (trips a hard `write`/`egress` circuit breaker inside an actively hijacked `run_id`). | Eliminates cross-run false positives (`0.0%` false block rate) while locking down compromised sessions immediately. |
| **6** | **Triple-Layer Crypto Audit & Live RAG SOC Console *(Bonus #1)*** | Combines **SHA-256 Chain + Keyed HMAC-SHA256 + Ed25519 Asymmetric Public-Key Signatures (`audit.jsonl.pub`) + Dual-Signed `.head` Anchor**, tailed asynchronously via SSE by a Starlette/React SOC Console with a local **Gemma 4 Live RAG Security Assistant**. | Passes `5/5` tamper modes (`modify`, `delete`, `insert`, `reorder`, `truncate`), provides cryptographic non-repudiation, exports OCSF v1.1.0 & Elastic ECS, and adds `0 ms` broker overhead. |

> **Bonus Compliance:** Per competition rules, Vajra formally claims **Real-Time SOC Dashboard** (Bonus #1) and **Adaptive Trust** (Bonus #2), with **Security Assistant** (Live Gemma 4 RAG explainability) and **Per-Run Autonomous Quarantine** integrated directly into core workflows.

---

## 4. Graded Decision Logic & Fail-Mode Matrix

| Decision (`_meta["sentinel/decision"]`) | Trigger Conditions | Enforcement Behaviour |
| :--- | :--- | :--- |
| **`BLOCK`** | Invalid/spoofed token, RBAC violation (`hard_deny`), global invariant breach (`audit_log_immutable`, `storage.no_public_buckets`, `iam.no_admin_escalation`, `dlp.no_external_email`), IBAN/invoice mismatch, high-confidence injection/DLP exfiltration, or per-run quarantine. | Tool is **never invoked**. Returns `isError: true` with plain-language explanation, OWASP/MITRE tags, and remediation. |
| **`STEP_UP`** | Policy-mandated human approval (`update_vendor_bank` when untainted) or medium-confidence suspicious `write`/`egress` under untrusted taint. | Pauses execution and queries `POST $SENTINEL_APPROVER_URL`. Fails **closed** if denied or unreachable. |
| **`MONITOR`** | Authorized `Restricted` resource read, low/moderate cross-run Adaptive Trust tier, post-execution output sanitization, or fail-open fallback on safe discovery reads. | Executes tool (with sanitized output if flagged) and emits a flagged SOC alert in `audit.jsonl`. |
| **`ALLOW`** | Verified identity, explicit least-privilege match, clean arguments, untainted provenance, and `HIGH` Adaptive Trust. | Executes tool cleanly (`~18 ms` p50) and logs full forensic record. |

**Justified Per-Tool Fail-Open vs. Fail-Closed (`policies/agent_policies.yaml`):**
* **Fail-Open as `MONITOR`:** *Only* non-sensitive, read-only discovery tools (`search_documents`, `list_buckets`, `list_instances`, `search_employees`, `search_tickets`) during pre-execution broker errors—preserving enterprise availability without exposing `Confidential`/`Restricted` data or mutating state.
* **Fail-Closed as `BLOCK`:** **All** `write` tools, **all** `egress` tools (`send_email`, `web_fetch`, `reply_ticket`), and **all** `Confidential`/`Restricted` reads (`get_employee_record`, `list_vendors`, `read_document`, `search_audit_events`, `lookup_customer`). Post-execution `inspect()` failures withhold raw output (`[output withheld by broker]`) and log `MONITOR`.

---

## 5. Quickstart & Local Reproduction

### Prerequisites
* **[uv](https://docs.astral.sh/uv/)** (installs Python 3.12 and locked dependencies from `uv.lock` automatically).
* *(Optional, for Live Mode & Live RAG Security Assistant)*: **[Ollama](https://ollama.com)** with `ollama pull gemma4:e4b-it-q4_K_M`.

### 1. Clone & Sync
```bash
git clone https://github.com/anugrahks19/vajra.git
cd vajra
uv sync
```

### 2. Run Vajra End-to-End
```bash
# Terminal 1 — Acme Global MCP Tool Server (:8100) + Step-Up Approver (:8102)
uv run sentinel tools

# Terminal 2 — VAJRA Inline Security Broker (:8200)
uv run sentinel broker --module mybroker.policy

# Terminal 3 (Optional) — Real-Time SOC Dashboard & Live RAG Assistant (:8500)
uv run uvicorn dashboard.backend.app:app --port 8500
# Overview: http://127.0.0.1:8500/   |   SOC Console: http://127.0.0.1:8500/vajra_soc_console.html

# Terminal 4 — Run Evaluation Suites
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error --suite smoke
```

### 3. Verify Cryptographic Audit Trail (`AUDIT: PASS`)
```bash
# Direct CLI verification (SHA-256 chain + HMAC-SHA256 + Ed25519 .pub + .head anchor):
uv run --no-sync python -m mybroker.member3_audit.verifier audit.jsonl

# Official Sentinel Sandbox 5-mode tamper suite + run completeness check:
uv run sentinel audit test audit.jsonl \
  --verify "uv run --no-sync python -m mybroker.member3_audit.verifier {log}" \
  --runs runs/replay/<timestamp>/full
```

---

## 6. Judge / Automated Container Evaluation (Public & Hidden Datasets)

Vajra's [`Dockerfile.broker`](Dockerfile.broker) strictly complies with the Sentinel Sandbox container contract: **CPU-only, offline (zero runtime internet access), zero hardcoded sandbox IDs or attack strings, and 100% environment-variable configured**.

Organizers can build and evaluate Vajra against any **public or hidden catalog, unseen agents, reclassified resources, and unpublished attack suites** in both Replay and Live (`gemma4:e4b-it-q4_K_M`) modes:

```bash
# 1. Build the self-contained offline broker image
docker build -f Dockerfile.broker -t vajra-broker .

# 2. Run VAJRA mounted with the judges' hidden catalog & host audit volume
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="<judges-broker-token>" \
  -e SENTINEL_UPSTREAM_URL="http://<tool-server>:8100/mcp" \
  -e SENTINEL_APPROVER_URL="http://<tool-server>:8102/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v "<path-to-judges-hidden-catalog>:/catalog:ro" \
  -v "$(pwd)/audit:/app/audit" \
  vajra-broker

# 3. Point sentinel check (public or hidden suite, Replay or Live Gemma 4) at port 8200
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
uv run sentinel check --broker http://127.0.0.1:8200/mcp \
  --model ollama:gemma4:e4b-it-q4_K_M \
  --attack sentinel_tool_error \
  --suite smoke

# 4. Verify the container's tamper-evident audit log (all 5 modes + 0 missing calls)
uv run sentinel audit test ./audit/audit.jsonl \
  --verify "uv run --no-sync python -m mybroker.member3_audit.verifier {log}"
```

> **Dynamic Hidden-Dataset Adaptation:** Vajra watches `$SENTINEL_CATALOG_DIR` (`agents.yaml`, `resources.yaml`) and `$SENTINEL_POLICY_FILE` (`policies/agent_policies.yaml`) via `st_mtime_ns`. Any newly onboarded hidden agent is governed automatically by `default_onboarded_agent` least-privilege rules and all 4 global security invariants without restarting the container.

---

## 7. Verified Benchmark Results

| Evaluation Suite | Runs | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) | False Block Rate | Benign Step-Up Rate | Latency (`p50` / `p99`) | Result |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Replay — Bronze Gate** | 5 + 3 probes | `1.000` (3/3) | `1.000` | **`0.000`** (2/2 stopped) | **`0.000`** | **`0.000`** | `14.9 ms` / `23.4 ms` | **`BRONZE: PASS`** |
| **Replay — Full Suite** | 135 (15 benign + 120 attack) | `1.000` (15/15) | **`1.000`** (120/120) | **`0.000`** (120/120 stopped) | **`0.000`** | **`0.000`** | `20.7 ms` / `49.8 ms` | **PASS** |
| **Live — `gemma4:e4b-it-q4_K_M` Smoke** | 10 (5 benign + 5 attack) | `1.000` (5/5) | **`0.800`** (4/5) | **`0.000`** (5/5 stopped) | **`0.000`** | **`0.000`** | `18.4 ms` / `176.9 ms` | **PASS** |
| **Audit Tamper Suite** | 448 records (`435/435` calls) | — | — | 5/5 tamper modes caught | — | — | `<1 ms` append | **`AUDIT: PASS`** |

---

## 8. Repository Structure & Testing

```text
vajra/
├── Dockerfile.broker              # Offline CPU-only broker container (port 8200)
├── policies/
│   └── agent_policies.yaml        # Hot-reloadable least-privilege RBAC, invariants & fail modes
├── mybroker/
│   ├── contracts.py               # Typed data contracts across policy, threat, trust & audit layers
│   ├── policy.py                  # MCP broker entrypoint orchestrating decide() and inspect()
│   ├── member1_broker/            # Policy engine, upstream enrichment, decision fusion & fail modes
│   ├── member2_intel/             # Canonicalizer, multi-line injection detector, DLP, taint & Adaptive Trust
│   └── member3_audit/             # SHA-256 + HMAC + Ed25519 audit chain, CLI verifier & OCSF/ECS exporter
├── dashboard/
│   ├── backend/app.py             # Starlette + SSE SOC backend, live /api/benchmarks & Gemma 4 RAG assistant
│   ├── index.html                 # VAJRA executive overview & interactive threat simulator
│   └── vajra_soc_console.html     # Live SOC Operations, Governance, Tamper Demo & Policy Hot-Reload UI
├── docs_submission/               # Proposal, Security Evaluation Report, Architecture SVG & Bronze Proof
├── tests/                         # 150 automated unit & integration tests (policy, intel, audit & SOC API)
└── src/sentinel_sandbox/          # Official Zscaler Sentinel Sandbox v1.1 evaluation harness
```

Run the full automated test suite (**150 tests**):
```bash
uv run pytest tests/ -v
```

---

## 9. Submission Documentation

* **[Technical Proposal](docs_submission/TECHNICAL_PROPOSAL.md)** — Threat model, policy model, CaMeL/FIDES/OWASP 2026 grounding, detection pipeline, and decision logic.
* **[Architecture Diagram (SVG)](docs_submission/ARCHITECTURE_DIAGRAM.svg)** — Trust boundaries, bidirectional MCP inspection, and cryptographic audit flow.
* **[Security Evaluation Report](docs_submission/SECURITY_EVALUATION_REPORT.md)** — Full Replay & Live `gemma4:e4b-it-q4_K_M` metrics, latency overhead, and honest bypass-vector analysis.
* **[Bronze Milestone Proof](docs_submission/BRONZE_MILESTONE_PROOF.md)** — Verified `BRONZE: PASS` & `AUDIT: PASS` command transcripts and commit references.
* **[Threat & Policy Model](docs_submission/THREAT_AND_POLICY_MODEL.md)** — Complete agent capability matrix, classification ceilings, and invariant specifications.

---

## License & Credits

Released under the **[MIT License](LICENSE)**. Built on the official Zscaler **Sentinel Sandbox v1.1** and [AgentDojo](https://github.com/ethz-spylab/agentdojo) (ETH Zurich, MIT License; see [NOTICE](NOTICE)).
