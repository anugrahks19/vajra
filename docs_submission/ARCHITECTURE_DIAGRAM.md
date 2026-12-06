# Team Vajra — System Architecture & Trust Boundaries

The standalone publication-ready vector diagram is located at [`ARCHITECTURE_DIAGRAM.svg`](ARCHITECTURE_DIAGRAM.svg).

## Interactive Mermaid Diagram

```mermaid
flowchart LR
  subgraph Z1["Trust Boundary 1: Untrusted AI Agents"]
    A1["Finance Agent"]
    A2["HR Agent"]
    A3["CloudOps Agent"]
    A4["Security Investigator"]
    A5["Customer Support"]
  end

  subgraph Z2["Trust Boundary 2: Vajra Inline Security Broker (MCP :8200 | CPU-only | Offline)"]
    AUTH["Dynamic Bearer Auth\n(catalog/agents.yaml)"]
    M1["M1: Policy & 4-Outcome Engine\n(YAML + Hot-Reload <5ms)"]
    M2["M2: Threat Intel & Adaptive Trust\n(Injection, DLP, Output Sanitizer, Taint)"]
    M3["M3: Cryptographic Audit Logger\n(SHA-256 + HMAC-SHA256 + .head)"]
    AUTH --> M1 --> M2 --> M1
    M1 --> M3
    M2 --> M3
  end

  subgraph Z3["Trust Boundary 3: Protected Enterprise Services"]
    TOOLS["Acme Global MCP Server (:8100)\n26 Tools | 4 Data Tiers"]
    APPROVER["Human Step-Up Oracle (:8102)\nInvoked ONLY on STEP_UP"]
  end

  subgraph Z4["Trust Boundary 4: Zero-Coupling Forensic & SOC Layer"]
    STORE["audit.jsonl + audit.jsonl.head\n.sentinel/trust_state.json"]
    SOC["Real-Time SOC Dashboard (:8500)\nSSE + Assistant + Tamper Sim + Live Policy"]
    SIEM["SIEM Export (OCSF / ECS)\nRich CLI Viewer & Verifier"]
  end

  Z1 -->|"MCP Tool Call + Bearer Token"| AUTH
  M1 -->|"ALLOW / MONITOR / Approved STEP_UP"| TOOLS
  TOOLS -->|"Tool Output"| M2
  M1 -->|"STEP_UP Only"| APPROVER
  M3 --> STORE
  STORE -->|"File Tail (<250ms)"| SOC
  STORE --> SIEM
  SOC -.->|"Live YAML Edit -> Hot Reload"| M1
```

## Trust Boundary Summary

| Boundary | Components | Security Control |
|---|---|---|
| **Boundary 1 → 2** | Untrusted AI Agents → Vajra Broker (`:8200`) | Every call requires valid bearer token matching `X-Sentinel-Agent` (rotated dynamically via `$SENTINEL_CATALOG_DIR/agents.yaml`). Forged/missing tokens are blocked before policy evaluation. |
| **Boundary 2 → 3** | Vajra Broker → Acme Global Tools (`:8100`) & Approver (`:8102`) | Only `ALLOW`, `MONITOR`, or human-approved `STEP_UP` calls cross to `:8100`. All tool responses pass back through `inspect()` for prompt-injection sanitization and session tainting. |
| **Boundary 2 → 4** | Vajra Broker → Audit Store & SOC Dashboard (`:8500`) | Zero runtime coupling: broker appends signed hash-chained JSONL records; SOC Dashboard tails disk files over SSE without adding a single millisecond to broker tool-call latency. |
