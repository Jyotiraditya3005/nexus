const API = window.NEXUS_API_BASE || `http://${location.hostname}:8000`;

const state = {
  servers: [],
  agents: [],
  policies: [],
  executions: [],
  approvals: [],
  auditEvents: [],
  toolsByServer: {},
  token: sessionStorage.getItem("nexus.lite.token"),
};

// ---------------------------------------------------------------- utils --

function $(sel) { return document.querySelector(sel); }
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour12: false });
}
// XSS guard: every piece of dynamic data rendered via innerHTML below goes
// through this first. A review pass correctly flagged that names,
// descriptions, tool arguments, and audit details all ultimately come from
// the backend (which in turn can include whatever an admin, agent, or MCP
// tool result contained) and were being interpolated into innerHTML
// unescaped — a stored-XSS path for a project whose whole premise is
// security. Static markup we write ourselves is untouched; only values
// pulled from `state`/API responses are escaped.
function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
function escJson(value) {
  return esc(JSON.stringify(value, null, 2));
}
function pill(status) {
  return `<span class="pill pill-${esc(status)}">${esc(status)}</span>`;
}
async function api(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(state.token ? { Authorization: `Bearer ${state.token}` } : {}), ...(opts.headers || {}) },
  });
  if (!res.ok) {
    if (res.status === 401 && state.token) signedOut();
    let msg = res.statusText;
    try { const j = await res.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (e) {}
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}
// A role may not include every page; show what it does include.
const optional = (path, fallback) => api(path).catch((e) => { if (!state.token) throw e; return fallback; });

// ------------------------------------------------------------- sign-in --

function signedOut() {
  state.token = null;
  sessionStorage.removeItem("nexus.lite.token");
  if (streamAbort) streamAbort.abort();
  $("#login").style.display = "flex";
}

async function signIn(email, password) {
  $("#login-error").textContent = "";
  try {
    const { token } = await api("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
    state.token = token;
    sessionStorage.setItem("nexus.lite.token", token);
    await start();
  } catch (e) {
    $("#login-error").textContent = e.message;
  }
}

$("#login-form").addEventListener("submit", (ev) => { ev.preventDefault(); signIn($("#login-email").value, $("#login-password").value); });
$("#sign-out").addEventListener("click", async () => { await api("/api/auth/logout", { method: "POST" }).catch(() => {}); signedOut(); });
fetch(`${API}/api/dev/demo-credentials`).then((r) => (r.ok ? r.json() : { users: [] })).then(({ users }) => {
  for (const u of users) {
    const button = el("button", "", `Demo: ${u.email}`);
    button.type = "button";
    button.addEventListener("click", () => signIn(u.email, u.password));
    $("#login-demo").appendChild(button);
  }
}).catch(() => {});

// ------------------------------------------------------------ nav / views --

document.querySelectorAll(".nav-item").forEach((item) => {
  item.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.remove("active"));
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    item.classList.add("active");
    $(`#view-${item.dataset.view}`).classList.add("active");
  });
});

setInterval(() => {
  $("#clock").textContent = new Date().toLocaleTimeString([], { hour12: false });
}, 1000);

// -------------------------------------------------------------- fetching --

async function refreshAll() {
  const [me, servers, tools, agents, policies, executions, approvals, audit] = await Promise.all([
    api("/api/auth/me"),
    optional("/api/mcp/servers", []),
    optional("/api/mcp/tools", []),
    optional("/api/agents", []),
    optional("/api/policies", []),
    optional("/api/executions?limit=50", { items: [], total: 0 }),
    optional("/api/approvals", []),
    optional("/api/audit/events", { items: [] }),
  ]);
  Object.assign(state, { me, servers, agents, policies, executions: executions.items, executionTotal: executions.total, approvals, auditEvents: audit.items });
  state.toolsByServer = Object.fromEntries(servers.map((s) => [s.name, tools.filter((t) => t.server_id === s.id)]));
  $("#who").textContent = `${me.name} (${me.role.replaceAll("_", " ")})`;

  renderOverview();
  renderRegistry();
  renderGatewayForm();
  renderExecutions();
  renderPolicies();
  renderApprovals();
  renderAudit();
  updateTopbar();
}

function updateTopbar() {
  $("#stat-servers").textContent = state.servers.filter((s) => s.status === "healthy").length + "/" + state.servers.length;
  $("#stat-agents").textContent = state.agents.length;
  $("#stat-executions").textContent = state.executionTotal;
  const pending = state.approvals.filter((a) => a.status === "pending").length;
  const badge = $("#approval-count");
  if (pending > 0) {
    badge.style.display = "inline-block";
    badge.textContent = pending;
  } else {
    badge.style.display = "none";
  }
}

// ------------------------------------------------------------- overview --

function renderOverview() {
  const wrap = $("#overview-stats");
  wrap.innerHTML = "";
  const stats = [
    ["Connected servers", `${state.servers.filter((s) => s.status === "healthy").length} / ${state.servers.length}`],
    ["Registered agents", state.agents.length],
    ["Pending approvals", state.approvals.filter((a) => a.status === "pending").length],
  ];
  for (const [label, value] of stats) {
    const p = el("div", "panel stat");
    p.innerHTML = `<div class="stat-value">${value}</div><div class="stat-label">${label}</div>`;
    wrap.appendChild(p);
  }
  renderFeedList($("#overview-feed"), state.auditEvents.slice(0, 20));
}

// --------------------------------------------------------- add MCP server --

$("#srv-submit").addEventListener("click", async () => {
  const resultEl = $("#srv-result");
  const [name, description, template] = ["srv-name", "srv-desc", "srv-template"].map((id) => $(`#${id}`).value.trim());
  if (!name) { resultEl.textContent = "a name is required"; return; }
  resultEl.textContent = "connecting…";
  try {
    const server = await api("/api/mcp/servers", { method: "POST", body: JSON.stringify({ name, description, template }) });
    resultEl.innerHTML = pill(server.status);
    $("#srv-name").value = $("#srv-desc").value = "";
    await refreshAll();
  } catch (e) {
    resultEl.textContent = "error: " + e.message;
  }
});

function renderRegistry() {
  const wrap = $("#registry-body");
  wrap.innerHTML = "";
  for (const server of state.servers) {
    const panel = el("div", "panel");
    const tools = state.toolsByServer[server.name] || [];
    panel.innerHTML = `
      <div class="panel-head">
        <span>${esc(server.name)} <span class="mono">— ${esc(server.description)}</span></span>
        <span>${pill(server.status)} <span class="mono" style="color:var(--text-faint); font-size:10px">checked ${esc(server.last_health_check ? fmtTime(server.last_health_check) : "never")}</span></span>
      </div>
      <table>
        <thead><tr><th>Tool</th><th>Description</th><th>Risk</th></tr></thead>
        <tbody>
          ${tools.map((t) => `
            <tr>
              <td class="tool-name mono">${esc(t.name)}</td>
              <td>${esc(t.description || "—")}</td>
              <td>${pill(t.risk_level)}</td>
            </tr>`).join("") || `<tr><td colspan="3" class="empty-state">No tools discovered</td></tr>`}
        </tbody>
      </table>`;
    wrap.appendChild(panel);
  }
}

// --------------------------------------------------------------- gateway --

function renderGatewayForm() {
  if ($("#view-gateway").contains(document.activeElement)) return; // do not reset a form in use
  const agentSel = $("#gw-agent");
  const serverSel = $("#gw-server");
  const toolSel = $("#gw-tool");

  agentSel.innerHTML = state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.role)})</option>`).join("");
  serverSel.innerHTML = state.servers.map((s) => `<option value="${esc(s.name)}">${esc(s.name)}</option>`).join("");

  function refreshTools() {
    const tools = state.toolsByServer[serverSel.value] || [];
    toolSel.innerHTML = tools.map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`).join("");
  }
  serverSel.onchange = refreshTools;
  refreshTools();
}

$("#gw-submit").addEventListener("click", async () => {
  const resultEl = $("#gw-result");
  resultEl.textContent = "submitting…";
  let args = {};
  try {
    args = JSON.parse($("#gw-args").value || "{}");
  } catch (e) {
    resultEl.textContent = "invalid JSON arguments";
    return;
  }
  try {
    const exec = await api("/api/playground/execute", {
      method: "POST",
      body: JSON.stringify({
        agent_id: $("#gw-agent").value,
        server_name: $("#gw-server").value,
        tool_name: $("#gw-tool").value,
        arguments: args,
      }),
    });
    resultEl.innerHTML = pill(exec.status) + ` <span class="mono">${esc(exec.error || "")}</span>`;
    await refreshAll();
  } catch (e) {
    resultEl.textContent = "error: " + e.message;
  }
});

function renderExecutions() {
  const wrap = $("#executions-body");
  const rows = state.executions.slice(0, 15);
  wrap.innerHTML = `
    <table>
      <thead><tr><th>Time</th><th>Server.Tool</th><th>Status</th><th>Decision</th><th>Duration</th></tr></thead>
      <tbody>
        ${rows.map((e) => `
          <tr class="exec-row-link" data-exec="${esc(e.id)}">
            <td class="mono">${esc(fmtTime(e.started_at))}</td>
            <td class="mono">${esc(e.server_name)}.${esc(e.tool_name)}</td>
            <td>${pill(e.status)}</td>
            <td>${e.policy_decision ? pill(e.policy_decision) : "—"}</td>
            <td class="mono">${e.duration_ms ? Math.round(e.duration_ms) + "ms" : "—"}</td>
          </tr>`).join("") || `<tr><td colspan="5" class="empty-state">No executions yet</td></tr>`}
      </tbody>
    </table>`;
  wrap.querySelectorAll("[data-exec]").forEach((row) =>
    row.addEventListener("click", () => openExecutionReplay(row.dataset.exec))
  );
}

// ------------------------------------------------------- execution replay --

async function openExecutionReplay(executionId) {
  const [exec, events] = await Promise.all([api(`/api/executions/${executionId}`), api(`/api/executions/${executionId}/events`)]);

  const stageOf = (type) => {
    if (type === "tool.requested") return "requested";
    if (type === "policy.allowed" || type === "policy.denied") return "policy";
    if (type === "approval.requested" || type === "approval.approved" || type === "approval.denied") return "approval";
    if (type === "tool.started") return "started";
    if (type === "tool.completed" || type === "tool.failed") return "done";
    return null;
  };
  const reached = new Set(events.map((e) => stageOf(e.event_type)).filter(Boolean));
  const denied = events.some((e) => e.event_type === "policy.denied" || e.event_type === "approval.denied");
  const waitingApproval = events.some((e) => e.event_type === "approval.requested") && !events.some((e) => e.event_type.startsWith("approval.") && e.event_type !== "approval.requested");

  const stages = [
    { key: "requested", label: "Requested" },
    { key: "policy", label: "Policy" },
    { key: "approval", label: "Approval", optional: true },
    { key: "started", label: "Executing" },
    { key: "done", label: "Result" },
  ].filter((s) => !s.optional || reached.has("approval"));

  const pipelineHtml = stages.map((s, i) => {
    let cls = "";
    if (denied && (s.key === "policy" || s.key === "approval")) cls = reached.has(s.key) ? "blocked" : "";
    else if (s.key === "approval" && waitingApproval) cls = "waiting";
    else if (reached.has(s.key)) cls = "done";
    const connectorDone = i > 0 && reached.has(stages[i - 1].key) && !denied;
    return (i > 0 ? `<div class="pipe-connector ${connectorDone ? "done" : ""}"></div>` : "") +
      `<div class="pipe-node ${cls}"><div class="pipe-dot">${cls === "done" ? "✓" : cls === "blocked" ? "✕" : cls === "waiting" ? "…" : i + 1}</div><div class="pipe-label">${s.label}</div></div>`;
  }).join("");

  const timelineHtml = events.map((e) => `
    <div class="replay-event">
      <span class="t">${esc(fmtTime(e.timestamp))}</span>
      <span>${esc(e.event_type)} ${e.detail && e.detail.reason ? `<span class="mono" style="color:var(--text-faint)">— ${esc(e.detail.reason)}</span>` : ""}</span>
    </div>`).join("") || `<div class="empty-state">No audit events found for this execution.</div>`;

  $("#exec-modal-body").innerHTML = `
    <div><b>${esc(exec.server_name)}.${esc(exec.tool_name)}</b> ${pill(exec.status)} <span class="mono" style="color:var(--text-faint)">${esc(exec.id)}</span></div>
    <div class="pipeline">${pipelineHtml}</div>
    <div class="panel">
      <div class="panel-head">Timeline</div>
      <div class="replay-timeline" style="padding:0 14px">${timelineHtml}</div>
    </div>
    <div class="mono" style="color:var(--text-faint); font-size:11px; margin-top:10px">Arguments</div>
    <div class="replay-payload">${escJson(exec.arguments)}</div>
    ${exec.result ? `<div class="mono" style="color:var(--text-faint); font-size:11px; margin-top:10px">Result</div><div class="replay-payload">${escJson(exec.result)}</div>` : ""}
    ${exec.error ? `<div class="mono" style="color:var(--signal-danger); font-size:11px; margin-top:10px">Error</div><div class="replay-payload">${esc(exec.error)}</div>` : ""}
  `;
  $("#exec-modal").style.display = "flex";
}

$("#exec-modal-close").addEventListener("click", () => { $("#exec-modal").style.display = "none"; });
$("#exec-modal").addEventListener("click", (ev) => {
  if (ev.target.id === "exec-modal") $("#exec-modal").style.display = "none";
});

// -------------------------------------------------------------- policies --

$("#pol-submit").addEventListener("click", async () => {
  const name = $("#pol-name").value.trim();
  const role = $("#pol-role").value.trim();
  const server_name = $("#pol-server").value.trim();
  const tool_pattern = $("#pol-tool").value.trim();
  const effect = $("#pol-effect").value;
  const rateStr = $("#pol-rate").value.trim();
  if (!name || !role || !server_name || !tool_pattern) return;
  try {
    await api("/api/policies", {
      method: "POST",
      body: JSON.stringify({
        name, role, server_name, tool_pattern, effect,
        rate_limit_per_min: rateStr ? parseInt(rateStr, 10) : null,
      }),
    });
    ["pol-name", "pol-role", "pol-server", "pol-tool", "pol-rate"].forEach((id) => ($(`#${id}`).value = ""));
    await refreshAll();
  } catch (e) {
    alert("Could not add policy: " + e.message);
  }
});

function renderPolicies() {
  const wrap = $("#policies-body");
  const byRole = {};
  for (const p of state.policies) {
    (byRole[p.role] ||= []).push(p);
  }
  wrap.innerHTML = "";
  for (const [role, policies] of Object.entries(byRole)) {
    const panel = el("div", "panel");
    panel.innerHTML = `
      <div class="panel-head">${esc(role)}</div>
      <table>
        <thead><tr><th>Name</th><th>Server</th><th>Tool</th><th>Effect</th><th>Rate limit</th><th></th></tr></thead>
        <tbody>
          ${policies.map((p) => `
            <tr>
              <td class="mono">${esc(p.name)}</td>
              <td class="mono">${esc(p.server_name)}</td>
              <td class="mono">${esc(p.tool_pattern)}</td>
              <td>${pill(p.effect)}</td>
              <td class="mono">${p.rate_limit_per_min || "—"}</td>
              <td><button data-del="${esc(p.id)}">Remove</button></td>
            </tr>`).join("")}
        </tbody>
      </table>`;
    wrap.appendChild(panel);
  }
  wrap.querySelectorAll("button[data-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/policies/${btn.dataset.del}`, { method: "DELETE" });
        await refreshAll();
      } catch (e) {
        alert("Could not remove policy: " + e.message);
      }
    });
  });
}

// ------------------------------------------------------------- approvals --

function renderApprovals() {
  const wrap = $("#approvals-body");
  const pending = state.approvals.filter((a) => a.status === "pending");
  const resolved = state.approvals.filter((a) => a.status !== "pending").slice(0, 10);

  wrap.innerHTML = "";
  if (pending.length === 0) {
    wrap.appendChild(el("div", "empty-state", "No approvals pending."));
  }
  for (const a of pending) {
    const card = el("div", "approval-card");
    card.innerHTML = `
      <div class="approval-top">
        <span><b>${esc(a.agent_name)}</b> → ${esc(a.server_name)}.<span class="tool-name">${esc(a.tool_name)}</span> ${pill(a.risk_level)}</span>
        <span class="mono">${esc(fmtTime(a.created_at))}</span>
      </div>
      <div class="approval-args mono">${escJson(a.arguments)}</div>
      <div class="approval-actions">
        <button class="primary" data-approve="${esc(a.id)}">Approve</button>
        <button class="danger" data-deny="${esc(a.id)}">Deny</button>
      </div>`;
    wrap.appendChild(card);
  }

  const resolvedPanel = el("div", "panel");
  resolvedPanel.innerHTML = `
    <div class="panel-head">Recently resolved</div>
    <table>
      <thead><tr><th>Time</th><th>Agent</th><th>Tool</th><th>Decision</th><th>Reviewer</th></tr></thead>
      <tbody>
        ${resolved.map((a) => `
          <tr>
            <td class="mono">${esc(fmtTime(a.resolved_at))}</td>
            <td class="mono">${esc(a.agent_name)}</td>
            <td class="mono">${esc(a.server_name)}.${esc(a.tool_name)}</td>
            <td>${pill(a.status)}</td>
            <td class="mono">${esc(a.votes.map((v) => v.reviewer).join(", ") || "—")}</td>
          </tr>`).join("") || `<tr><td colspan="5" class="empty-state">Nothing resolved yet</td></tr>`}
      </tbody>
    </table>`;
  wrap.appendChild(resolvedPanel);

  wrap.querySelectorAll("button[data-approve]").forEach((btn) =>
    btn.addEventListener("click", () => decide(btn.dataset.approve, true))
  );
  wrap.querySelectorAll("button[data-deny]").forEach((btn) =>
    btn.addEventListener("click", () => decide(btn.dataset.deny, false))
  );
}

async function decide(id, approve) {
  const reason = prompt(approve ? "Reason (required for critical actions):" : "Reason for denying:");
  if (reason === null) return;
  try {
    await api(`/api/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ approve, reason: reason || null }),
    });
    await refreshAll();
  } catch (e) {
    alert("Could not record decision: " + e.message);
  }
}

// ------------------------------------------------------------------ audit --

function renderAudit() {
  const wrap = $("#audit-body");
  wrap.innerHTML = `
    <table>
      <thead><tr><th>Time</th><th>Event</th><th>Agent</th><th>Server.Tool</th><th>Detail</th></tr></thead>
      <tbody>
        ${state.auditEvents.map((e) => `
          <tr>
            <td class="mono">${esc(fmtTime(e.timestamp))}</td>
            <td>${esc(e.event_type)}</td>
            <td class="mono">${esc(e.agent_name || "—")}</td>
            <td class="mono">${e.server_name ? esc(e.server_name) + "." + esc(e.tool_name || "") : "—"}</td>
            <td class="mono" style="max-width:340px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap">${escJson(e.detail)}</td>
          </tr>`).join("") || `<tr><td colspan="5" class="empty-state">No audit events yet</td></tr>`}
      </tbody>
    </table>`;
}

function renderFeedList(container, events) {
  if (!events.length) {
    container.innerHTML = `<div class="feed-empty">No activity yet — submit a tool call from the Gateway Feed tab.</div>`;
    return;
  }
  container.innerHTML = events.map((e) => `
    <div class="feed-row">
      <span class="feed-time">${esc(fmtTime(e.timestamp))}</span>
      <span class="feed-type ${eventClass(e.event_type)}">${esc(e.event_type)}</span>
      <span class="feed-detail"><b>${esc(e.agent_name || "—")}</b> ${e.server_name ? `→ ${esc(e.server_name)}.${esc(e.tool_name || "")}` : ""}</span>
    </div>`).join("");
}

function eventClass(type) {
  if (type.includes("denied") || type.includes("failed")) return "mono";
  return "mono";
}

// --------------------------------------------------------------- copilot --

$("#copilot-run").addEventListener("click", async () => {
  const wrap = $("#copilot-body");
  wrap.innerHTML = `<div class="empty-state">Analyzing…</div>`;
  try {
    const result = await api("/api/security/analyze");
    const panel = el("div", "panel");
    let html = `<div class="copilot-summary">${esc(result.summary || "")} <span class="mono" style="color:var(--text-faint)">(engine: ${esc(result.engine || "unknown")})</span></div>`;
    for (const f of result.findings || []) {
      html += `
        <div class="finding">
          <div class="finding-title">${pill(f.severity)} ${esc(f.title)}</div>
          <div class="finding-detail">${esc(f.detail)}</div>
          <div class="finding-rec">→ ${esc(f.recommendation)}</div>
        </div>`;
    }
    if (!result.findings || result.findings.length === 0) {
      html += `<div class="empty-state">No findings — permissions look tight.</div>`;
    }
    panel.innerHTML = html;
    wrap.innerHTML = "";
    wrap.appendChild(panel);
  } catch (e) {
    wrap.innerHTML = `<div class="empty-state">Analysis failed: ${esc(e.message)}</div>`;
  }
});

// ------------------------------------------------------------------- SSE --
// Read with fetch rather than EventSource, so the credential stays in a header.

let streamAbort = null;
let refreshTimer = null;

async function connectStream() {
  if (streamAbort) streamAbort.abort();
  if (!state.me.permissions.includes("audit:read")) { $("#conn-label").textContent = "refreshes every 15 s"; return; }
  const abort = (streamAbort = new AbortController());
  let lastId = null;
  while (!abort.signal.aborted) {
    try {
      const res = await fetch(`${API}/api/stream/events`, {
        signal: abort.signal, headers: { Authorization: `Bearer ${state.token}`, ...(lastId ? { "Last-Event-ID": lastId } : {}) },
      });
      if (res.status === 401 || res.status === 403) return;
      if (!res.ok) throw new Error();
      $("#conn-dot").className = "conn-dot up";
      $("#conn-label").textContent = "live";
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += value;
        const blocks = buffer.split("\n\n");
        buffer = blocks.pop();
        for (const block of blocks) {
          const data = block.split("\n").find((l) => l.startsWith("data: "));
          if (!data) continue;
          const event = JSON.parse(data.slice(6));
          lastId = String(event.seq);
          state.auditEvents = [event, ...state.auditEvents.filter((e) => e.seq !== event.seq)].slice(0, 200);
        }
        renderFeedList($("#overview-feed"), state.auditEvents.slice(0, 20));
        renderFeedList($("#gateway-feed"), state.auditEvents.slice(0, 20));
        refreshTimer ??= setTimeout(() => { refreshTimer = null; refreshAll().catch(() => {}); }, 500);
      }
    } catch (e) { /* reconnect below */ }
    if (abort.signal.aborted) return;
    $("#conn-dot").className = "conn-dot down";
    $("#conn-label").textContent = "reconnecting…";
    await new Promise((r) => setTimeout(r, 2000));
  }
}

// ------------------------------------------------------------------- init --

async function start() {
  await refreshAll();
  $("#login").style.display = "none";
  connectStream();
}

if (state.token) start().catch(() => signedOut());
setInterval(() => { if (state.token) refreshAll().catch(() => {}); }, 15000);
