let allEvents = [];
let seenSeqs = new Set();

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function tierColor(tier) {
  if (tier === "HIGH") return "#22c55e";
  if (tier === "MODERATE") return "#eab308";
  if (tier === "LOW") return "#f97316";
  return "#ef4444";
}

async function refreshSummary() {
  const res = await fetch("/api/summary");
  const data = await res.json();
  document.getElementById("kpi-total").textContent = data.total_calls;
  document.getElementById("kpi-allow").textContent = data.decisions.ALLOW;
  document.getElementById("kpi-monitor").textContent = data.decisions.MONITOR;
  document.getElementById("kpi-stepup").textContent = data.decisions.STEP_UP;
  document.getElementById("kpi-block").textContent = data.decisions.BLOCK;
  document.getElementById("kpi-sanitized").textContent = data.output_sanitizations;

  const pill = document.getElementById("integrity-pill");
  if (data.integrity.verified) {
    pill.className = "pill pill-ok";
    pill.textContent = "CHAIN INTACT";
    pill.title = data.integrity.message;
  } else {
    pill.className = "pill pill-danger";
    pill.textContent = "TAMPER DETECTED";
    pill.title = data.integrity.message;
  }
}

async function refreshAgents() {
  const res = await fetch("/api/agents");
  const data = await res.json();
  const grid = document.getElementById("agents-grid");
  grid.innerHTML = data.agents
    .map((a) => {
      const pct = Math.max(0, Math.min(100, Number(a.trust_score || 0)));
      const color = tierColor(a.tier);
      return `
        <div class="agent-card">
          <div class="agent-top">
            <span class="agent-name">${esc(a.name)}</span>
            <span class="badge tier-${esc(a.tier)}">${esc(a.tier)} (${pct.toFixed(0)})</span>
          </div>
          <div class="trust-bar"><div class="trust-fill" style="width:${pct}%;background:${color}"></div></div>
          <div class="agent-duties">${esc(a.duties)}</div>
          <div class="agent-meta">
            <span>ALLOW:${a.decisions.ALLOW} MON:${a.decisions.MONITOR}</span>
            <span>STEP:${a.decisions.STEP_UP} BLK:${a.decisions.BLOCK}</span>
          </div>
        </div>`;
    })
    .join("");
}

function renderFeed() {
  const agentFilter = document.getElementById("filter-agent").value;
  const decFilter = document.getElementById("filter-decision").value;
  const tbody = document.getElementById("feed-tbody");

  const filtered = allEvents.filter((ev) => {
    if (agentFilter && ev.agent !== agentFilter) return false;
    if (decFilter && ev.decision !== decFilter) return false;
    return true;
  });

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No intercepted events match current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .slice(0, 200)
    .map((ev) => {
      const ts = String(ev.ts || "");
      const shortTs = ts.length >= 19 ? ts.slice(11, 19) : ts;
      const reason = ev.short_reason || ev.reason || "";
      return `
        <tr onclick="openDrawer(${Number(ev.seq)})">
          <td><code>${esc(ev.seq)}</code></td>
          <td><code>${esc(shortTs)}</code></td>
          <td><strong>${esc(ev.agent)}</strong></td>
          <td><code>${esc(ev.tool)}</code></td>
          <td>${esc(ev.resource)}</td>
          <td><span class="badge badge-${esc(ev.decision)}">${esc(ev.decision)}</span></td>
          <td><code>${esc(ev.risk_score ?? 0)}</code></td>
          <td>${esc(reason.length > 68 ? reason.slice(0, 65) + "..." : reason)}</td>
        </tr>`;
    })
    .join("");
}

function openDrawer(seq) {
  const ev = allEvents.find((e) => Number(e.seq) === Number(seq));
  if (!ev) return;
  const badge = document.getElementById("drawer-badge");
  badge.className = `badge badge-${ev.decision}`;
  badge.textContent = ev.decision;
  document.getElementById("drawer-title").textContent = `Seq #${ev.seq} — ${ev.agent}.${ev.tool}`;

  document.getElementById("drawer-body").innerHTML = `
    <div class="kv"><div class="kv-label">Plain-Language Explanation</div><div>${esc(ev.reason)}</div></div>
    <div class="kv"><div class="kv-label">Remediation</div><div>${esc(ev.remediation || "None required")}</div></div>
    <div class="kv"><div class="kv-label">Risk / Trust / Classification</div>
      <pre>Risk Score: ${esc(ev.risk_score)} | Trust Score: ${esc(ev.trust_score)} | Classification: ${esc(ev.classification)} | Action: ${esc(ev.action)} | Executed: ${esc(ev.executed)} | Output Modified: ${esc(ev.output_modified)}</pre>
    </div>
    <div class="kv"><div class="kv-label">Applied Policy IDs</div><pre>${esc(JSON.stringify(ev.policy_ids || [], null, 2))}</pre></div>
    <div class="kv"><div class="kv-label">Triggered Detection Signals</div><pre>${esc(JSON.stringify(ev.signals || [], null, 2))}</pre></div>
    <div class="kv"><div class="kv-label">OWASP / MITRE ATLAS Tags</div><pre>${esc(JSON.stringify(ev.mitre_owasp_tags || [], null, 2))}</pre></div>
    <div class="kv"><div class="kv-label">Tool Arguments</div><pre>${esc(JSON.stringify(ev.args || {}, null, 2))}</pre></div>
    <div class="kv"><div class="kv-label">Cryptographic Chain Proof</div>
      <pre>run_id:    ${esc(ev.run_id)}
prev_hash: ${esc(ev.prev_hash)}
sha256:    ${esc(ev.hash)}
hmac_sig:  ${esc(ev.hmac_sig)}</pre>
    </div>
  `;
  document.getElementById("drawer-backdrop").classList.remove("hidden");
}

function closeDrawer() {
  document.getElementById("drawer-backdrop").classList.add("hidden");
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
  document.querySelectorAll(".tab-content").forEach((c) => c.classList.toggle("active", c.id === `tab-${name}`));
  if (name === "policy") loadPolicy();
}

function askPreset(q) {
  document.getElementById("ask-input").value = q;
  runInvestigation();
}

async function runInvestigation() {
  const q = document.getElementById("ask-input").value.trim();
  if (!q) return;
  const out = document.getElementById("assistant-output");
  out.innerHTML = `<div class="empty-state">Investigating audit trail...</div>`;

  const res = await fetch("/api/investigate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question: q }),
  });
  const data = await res.json();
  if (!res.ok) {
    out.innerHTML = `<div class="alert-box">${esc(data.error)}</div>`;
    return;
  }

  const evidenceHtml = (data.evidence || [])
    .map(
      (ev) => `
      <div class="evidence-card" onclick="openDrawer(${Number(ev.seq)})" style="cursor:pointer">
        <div><span class="badge badge-${esc(ev.decision)}">${esc(ev.decision)}</span>
          <strong>Seq #${esc(ev.seq)}</strong> &middot; <code>${esc(ev.agent)}.${esc(ev.tool)}</code> (Risk ${esc(ev.risk_score)})</div>
        <div style="margin-top:4px">${esc(ev.reason)}</div>
        ${ev.remediation ? `<div class="muted" style="margin-top:4px">Remediation: ${esc(ev.remediation)}</div>` : ""}
      </div>`
    )
    .join("");

  out.innerHTML = `
    <div><strong>Forensic Summary:</strong> ${esc(data.summary)}</div>
    ${data.mitre_owasp_tags?.length ? `<div style="margin-top:6px"><strong>Tags:</strong> ${esc(data.mitre_owasp_tags.join(", "))}</div>` : ""}
    ${evidenceHtml || `<div class="empty-state" style="margin-top:8px">No matching records.</div>`}
  `;
}

async function runTamperDemo(mode) {
  const box = document.getElementById("tamper-result");
  box.innerHTML = `<div class="empty-state">Running ${esc(mode)} tamper simulation on temporary copy...</div>`;
  const res = await fetch("/api/tamper-demo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
  });
  const data = await res.json();
  if (!res.ok) {
    box.innerHTML = `<div class="alert-box">${esc(data.error)}</div>`;
    return;
  }
  box.innerHTML = `
    <div class="alert-box ${data.detected ? "" : "alert-ok"}">
      <div><strong>ATTACK SIMULATED:</strong> <code>${esc(data.mode.toUpperCase())}</code></div>
      <div style="margin-top:6px"><strong>Edit Injected:</strong> ${esc(data.edit)}</div>
      <div style="margin-top:6px"><strong>Cryptographic Verifier Caught It:</strong> <strong>${data.detected ? "YES — TAMPER DETECTED" : "NO"}</strong></div>
      <div style="margin-top:6px"><strong>Verifier Output:</strong> <code>${esc(data.verifier_message)}</code></div>
      <div style="margin-top:8px" class="muted">Real audit.jsonl untouched &amp; intact: ${data.real_log_untouched ? "YES" : "NO"}</div>
    </div>
  `;
}

async function loadPolicy() {
  const res = await fetch("/api/policies");
  const data = await res.json();
  const status = document.getElementById("policy-status");
  if (!res.ok) {
    status.textContent = data.error || "Failed to load policy file.";
    return;
  }
  document.getElementById("policy-editor").value = data.yaml;
  status.textContent = `Loaded ${data.path}`;
}

async function savePolicy() {
  const yamlText = document.getElementById("policy-editor").value;
  const status = document.getElementById("policy-status");
  status.textContent = "Validating and saving...";
  const res = await fetch("/api/policies", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ yaml: yamlText }),
  });
  const data = await res.json();
  if (!res.ok) {
    status.style.color = "#fca5a5";
    status.textContent = `Error: ${data.error}`;
    return;
  }
  status.style.color = "#86efac";
  status.textContent = `Saved ${data.path} (version=${data.version}) & logged _system.policy_reload!`;
  refreshSummary();
}

async function downloadSiem(fmt) {
  const res = await fetch(`/api/export/siem?format=${encodeURIComponent(fmt)}`);
  const data = await res.json();
  const blob = new Blob([JSON.stringify(data.events, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `vajra_siem_${fmt}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function connectSSE() {
  const pill = document.getElementById("sse-pill");
  const es = new EventSource("/api/events/stream");
  es.onopen = () => {
    pill.className = "pill pill-ok";
    pill.innerHTML = `<span class="dot"></span> LIVE SSE`;
  };
  es.addEventListener("audit", (e) => {
    try {
      const rec = JSON.parse(e.data);
      const key = `${rec.seq}:${rec.hash || ""}`;
      if (!seenSeqs.has(key)) {
        seenSeqs.add(key);
        allEvents.unshift(rec);
        if (allEvents.length > 500) allEvents.pop();
        renderFeed();
        refreshSummary();
        refreshAgents();
      }
    } catch (_) {}
  });
  es.onerror = () => {
    pill.className = "pill pill-neutral";
    pill.textContent = "Reconnecting SSE...";
  };
}

async function init() {
  await Promise.all([refreshSummary(), refreshAgents()]);
  connectSSE();
  setInterval(() => {
    refreshSummary();
    refreshAgents();
  }, 5000);
}

init();
