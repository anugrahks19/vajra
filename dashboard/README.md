# Sentinel-X Real-Time SOC Dashboard (Member 3 Exclusive Directory)

**Owner:** Member 3 (`feat/member3-audit-soc`)

## Architecture (Zero Broker Coupling)
- **`dashboard/backend/`**: Lightweight Starlette/FastAPI + SSE server (`uvicorn`) that tails `audit.jsonl`, reads `policies/agent_policies.yaml`, and streams live security events without adding 1ms of latency to the MCP broker container.
- **`dashboard/frontend/`**: React + Tailwind + Recharts SOC UI displaying:
  1. Live MCP Tool Call Interception Feed (`ALLOW`, `MONITOR`, `STEP_UP`, `BLOCK`)
  2. 5 Acme Global Agent Adaptive Trust Gauges
  3. Security Analyst Remediation & Explainability Drawer (MITRE ATLAS / OWASP tags + remediation)
  4. Runtime Policy Hot-Reload Editor (`policies/agent_policies.yaml`)
  5. Live Cryptographic Audit Chain & Tamper Verification Status
