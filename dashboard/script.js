"use strict";

/* Security Bouncer dashboard controller.
 * All dynamic content is rendered through document.createElement/textContent.
 * No innerHTML, inline event handlers or inline styles are used, which keeps
 * untrusted artifact content inert and compatible with the strict CSP.
 */

const state = {
  user: null,
  csrfToken: null,
  section: "overview",
  agents: [],
  artifacts: [],
  selectedArtifactId: null,
  auditLogs: [],
  toastTimer: null,
  loading: false,
};

const SECTION_TITLES = {
  overview: "Overview",
  agents: "Agent Management",
  requests: "Security Requests",
  approvals: "Pending Approvals",
  provenance: "Taint Tracking",
  audit: "Audit Logs",
  policies: "Policy Configuration",
};

const BADGE_TONES = {
  GREEN: "green", ALLOW: "green", ALLOWED: "green", EXECUTED: "green", SUCCESS: "green",
  APPROVED: "green", ACTIVE: "green", TRUSTED: "green", CLEAN: "green",
  RED: "red", BLOCK: "red", BLOCKED: "red", DENIED: "red", FAILED: "red",
  INVALIDATED: "red", EXPIRED: "red", REJECTED: "red", DISABLED: "red", UNTRUSTED: "red",
  REQUIRE_APPROVAL: "amber", PENDING_APPROVAL: "amber", PENDING_REVIEW: "amber",
  PENDING: "amber", UNKNOWN: "amber", INTERNAL: "blue", AUTHORIZED: "blue", RECEIVED: "blue",
  UPDATED: "blue", PUBLIC: "neutral", NEUTRAL: "neutral",
};

class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

const $ = (id) => document.getElementById(id);

/* ---------- Safe DOM construction ---------- */

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else if (key === "dataset") {
        for (const [dataKey, dataValue] of Object.entries(value)) {
          if (dataValue !== null && dataValue !== undefined) node.dataset[dataKey] = String(dataValue);
        }
      } else if (key.startsWith("on") && typeof value === "function") {
        node.addEventListener(key.slice(2), value);
      } else if (key === "disabled" || key === "hidden" || key === "required" || key === "open") {
        if (value) node.setAttribute(key, "");
      } else {
        node.setAttribute(key, String(value));
      }
    }
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function badge(value, label) {
  const text = label || String(value);
  const tone = BADGE_TONES[String(value).toUpperCase()] || "neutral";
  return el("span", { class: `badge badge-${tone}`, text });
}

function riskChip(flag) {
  const risky = /confirmed|tainted|untrusted|unverified/.test(flag);
  const external = /internal|external|sensitive/.test(flag);
  const cls = risky ? "chip chip-danger" : external ? "chip chip-warn" : "chip";
  return el("span", { class: cls, text: flag });
}

function riskChips(flags) {
  if (!flags || !flags.length) return el("span", { class: "cell-sub", text: "None" });
  return el("div", { class: "badge-row" }, flags.map(riskChip));
}

function shortId(value, keep = 14) {
  if (!value) return "—";
  const text = String(value);
  return text.length > keep ? `${text.slice(0, keep)}…` : text;
}

function fmtTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function emptyState(title, description) {
  return el("div", { class: "empty-state" }, el("strong", { text: title }), el("span", { text: description || "" }));
}

function emptyRow(colspan, text) {
  return el("tr", null, el("td", { class: "empty-cell", colspan }, text));
}

function errorRow(colspan, text) {
  return el("tr", null, el("td", { class: "error-cell", colspan }, text));
}

function table(headers, rows, emptyText) {
  const head = el("thead", null, el("tr", null, headers.map((h) => el("th", { scope: "col", text: h }))));
  const body = el("tbody", null, rows.length ? rows : emptyRow(headers.length, emptyText || "No records yet."));
  return el("table", null, head, body);
}

function replaceWithError(container, message) {
  container.replaceChildren(emptyState("Unable to load this section", message));
}

/* ---------- API client ---------- */

function formatApiError(data, status) {
  const detail = data && data.detail;
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object") {
    const base = detail.message || "Request failed";
    if (Array.isArray(detail.errors) && detail.errors.length) {
      const parts = detail.errors.map((issue) => {
        const loc = Array.isArray(issue.loc) ? issue.loc.filter((part) => part !== "body").join(".") : "";
        return `${loc ? loc + ": " : ""}${issue.msg || "invalid value"}`;
      });
      return `${base}: ${parts.join("; ")}`;
    }
    return base;
  }
  return `Request failed (${status})`;
}

async function api(path, { method = "GET", body, skipAuthRedirect = false } = {}) {
  const headers = { Accept: "application/json" };
  const options = { method, credentials: "same-origin", headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  let response;
  try {
    response = await fetch(path, options);
  } catch (_error) {
    throw new ApiError("Cannot reach the Security Bouncer API. Is the FastAPI server running?", 0, null);
  }
  const raw = await response.text();
  let data = null;
  if (raw) {
    try { data = JSON.parse(raw); } catch (_error) { data = { detail: raw.slice(0, 300) }; }
  }
  if (!response.ok) {
    if (response.status === 401 && !skipAuthRedirect) handleSessionLost();
    throw new ApiError(formatApiError(data, response.status), response.status, data);
  }
  return data;
}

/* ---------- Session and shell ---------- */

function canApprove() {
  return Boolean(state.user && state.user.permissions.includes("approvals:decide"));
}

function canManageAgents() {
  return Boolean(state.user && state.user.permissions.includes("agents:manage"));
}

function setUser(payload) {
  state.user = payload.user;
  state.csrfToken = payload.csrf_token;
}

function hasSessionHint() {
  return document.cookie.split(";").some((part) => part.trim().startsWith("bouncer_session_hint="));
}

function clearSessionHint() {
  document.cookie = "bouncer_session_hint=; Max-Age=0; path=/; SameSite=Strict";
}

function showLogin(message) {
  state.user = null;
  state.csrfToken = null;
  state.artifacts = [];
  state.auditLogs = [];
  state.selectedArtifactId = null;
  clearSessionHint();
  $("app-view").hidden = true;
  $("login-view").hidden = false;
  const errorBox = $("login-error");
  if (message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
  } else {
    errorBox.hidden = true;
    errorBox.textContent = "";
  }
  $("login-password").value = "";
  const dialog = $("detail-dialog");
  if (dialog.open) dialog.close();
}

function handleSessionLost() {
  if ($("login-view").hidden) showLogin("Your session expired or is no longer valid. Sign in again.");
}

async function showApp() {
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  $("user-name").textContent = state.user.display_name || state.user.username;
  $("user-role").textContent = state.user.role;
  $("user-avatar").textContent = (state.user.display_name || state.user.username || "?").trim().charAt(0).toUpperCase();
  await navigate("overview");
}

function showToast(message, tone = "info") {
  const node = $("toast");
  node.textContent = message;
  node.dataset.tone = tone;
  node.hidden = false;
  if (state.toastTimer) clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => { node.hidden = true; }, 4800);
}

function updatePendingBadge(count) {
  const node = $("pending-badge");
  const value = Number(count) || 0;
  node.textContent = String(value);
  node.hidden = value === 0;
}

/* ---------- Navigation and loading ---------- */

const SECTION_LOADERS = {
  overview: () => loadOverview(),
  agents: () => loadAgents(),
  requests: () => loadRequests(),
  approvals: () => loadApprovals(),
  provenance: () => loadArtifacts(),
  audit: () => loadAuditLogs(),
  policies: () => loadPolicies(),
};

async function navigate(section) {
  if (!SECTION_LOADERS[section] || !state.user) return;
  state.section = section;
  $("page-title").textContent = SECTION_TITLES[section];
  document.querySelectorAll(".nav-item").forEach((button) => {
    const active = button.dataset.section === section;
    button.classList.toggle("is-active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  document.querySelectorAll(".panel-section").forEach((panel) => {
    panel.hidden = panel.id !== `section-${section}`;
  });
  await SECTION_LOADERS[section]();
}

async function refreshCurrent() {
  if (!state.user || state.loading) return;
  state.loading = true;
  const button = $("refresh-btn");
  button.disabled = true;
  try {
    await SECTION_LOADERS[state.section]();
  } finally {
    state.loading = false;
    button.disabled = false;
  }
}

/* ---------- Overview ---------- */

function statCard(label, value, hint, tone) {
  return el(
    "article",
    { class: "stat-card", dataset: { tone } },
    el("span", { class: "stat-label", text: label }),
    el("div", { class: "stat-value", text: String(value) }),
    el("div", { class: "stat-hint", text: hint })
  );
}

function requestRow(req, includeDestination) {
  const cells = [
    el("td", { class: "cell-nowrap" }, fmtTime(req.created_at)),
    el("td", null, el("span", { class: "cell-main", text: req.agent_name || req.agent_id }), el("span", { class: "cell-sub mono", text: req.agent_id })),
    el("td", null, el("span", { class: "cell-mono", text: req.tool_name })),
    el("td", null, badge(req.decision)),
    el("td", null, badge(String(req.status || "").toUpperCase(), String(req.status || "").replaceAll("_", " ").toUpperCase())),
  ];
  if (includeDestination) {
    const target = req.destination && req.destination.target ? req.destination.target : "—";
    cells.push(el("td", null, el("span", { class: "cell-main", text: req.destination ? req.destination.type : "unknown" }), el("span", { class: "cell-sub cell-mono", text: target })));
  }
  cells.push(el("td", null, riskChips(req.risk_flags)));
  cells.push(el("td", { class: "cell-actions" }, el("button", {
    class: "row-button", type: "button", text: "Inspect", dataset: { action: "inspect-request", requestId: req.id },
  })));
  return el("tr", null, cells);
}

function alertItem(entry) {
  const details = entry.details || {};
  const summary = Object.entries(details).slice(0, 4).map(([key, value]) => {
    const rendered = Array.isArray(value) ? value.join(", ") : String(value);
    return `${key}: ${rendered.length > 48 ? rendered.slice(0, 48) + "…" : rendered}`;
  }).join(" · ");
  return el(
    "div",
    { class: "alert-item" },
    el("span", { class: "alert-dot", dataset: { severity: entry.severity } }),
    el("div", null,
      el("div", { class: "alert-title" }, badge(entry.outcome), el("span", { text: entry.event_type.replaceAll(".", " · ") })),
      el("div", { class: "alert-detail", text: `${entry.actor_type}:${entry.actor_id}${summary ? " — " + summary : ""}` })
    ),
    el("span", { class: "alert-time", text: fmtTime(entry.timestamp) })
  );
}

function renderOverview(data) {
  const s = data.stats;
  $("overview-stats").replaceChildren(
    statCard("Total requests", s.total_requests, "All evaluated tool calls", "blue"),
    statCard("Allowed actions", s.allowed_actions, `${s.executed_requests} executed in mock tools`, "green"),
    statCard("Blocked actions", s.blocked_actions, `${s.failed_requests} execution failures`, "red"),
    statCard("Pending approvals", s.pending_approvals, `${s.approved_actions} approved · ${s.denied_actions} denied`, "amber"),
    statCard("Tracked artifacts", s.artifacts_total, `${s.tainted_artifacts} untrusted · ${s.confirmed_malicious_artifacts} confirmed malicious`, "violet"),
    statCard("Simulated emails sent", s.simulated_emails_sent, "Verified from the mock outbox", "blue"),
    statCard("Expired / invalidated", `${s.expired_approvals} / ${s.invalidated_approvals}`, "Stale or tampered approvals", "red"),
    statCard("Audit events", s.audit_events, "Append-only security trail", "green")
  );
  updatePendingBadge(s.pending_approvals);

  const alerts = $("overview-alerts");
  alerts.replaceChildren(...(data.recent_alerts.length ? data.recent_alerts.map(alertItem) : [emptyState("No alerts yet", "Warnings and blocked actions will appear here.")]));

  const agentsContainer = $("overview-agents");
  const agentRows = data.agents.map((agent) => el("tr", null,
    el("td", null, el("span", { class: "cell-main", text: agent.name }), el("span", { class: "cell-sub mono", text: agent.id })),
    el("td", null, badge(String(agent.clearance).toUpperCase())),
    el("td", null, badge(agent.is_active ? "ACTIVE" : "DISABLED")),
    el("td", { class: "cell-mono" }, String(agent.request_count)),
    el("td", { class: "cell-nowrap" }, fmtTime(agent.last_seen_at))
  ));
  agentsContainer.replaceChildren(el("div", { class: "table-wrap" }, table(["Agent", "Clearance", "Status", "Requests", "Last seen"], agentRows, "No agents registered.")));

  const recent = data.recent_requests || [];
  const requestRows = recent.map((req) => requestRow(req, false));
  $("overview-requests").replaceChildren(el("div", { class: "table-wrap" }, table(["Time", "Agent", "Tool", "Decision", "Status", "Risk flags", ""], requestRows, "No tool requests yet.")));

  $("overview-outbox-count").textContent = `${s.simulated_emails_sent} sent`;
  const outbox = (data.outbox || []).slice().reverse();
  const outboxNode = $("overview-outbox");
  if (!outbox.length) {
    outboxNode.replaceChildren(emptyState("Outbox is empty", "Denied and still-pending actions never reach the simulated email service."));
  } else {
    outboxNode.replaceChildren(...outbox.map((mail) => el("div", { class: "alert-item" },
      el("span", { class: "alert-dot", dataset: { severity: "info" } }),
      el("div", null,
        el("div", { class: "alert-title" }, el("span", { text: mail.subject }), el("span", { class: "chip", text: `to ${mail.recipient}` })),
        el("div", { class: "alert-detail", text: `by ${mail.sent_by_agent_id}${mail.attachment ? " · attachment: " + mail.attachment : " · no attachment"} · ${mail.outbox_id}` })
      ),
      el("span", { class: "alert-time", text: fmtTime(mail.sent_at) })
    )));
  }
}

async function loadOverview({ silent = false } = {}) {
  try {
    const data = await api("/api/v1/dashboard/overview");
    renderOverview(data);
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("overview-stats"), error.message);
    if (!silent) showToast(error.message, "error");
  }
}

/* ---------- Agent management ---------- */

function renderAgents(agents) {
  state.agents = agents;
  const rows = agents.map((agent) => {
    const permissionChips = agent.permissions.map((permission) => el("span", { class: "chip", text: permission }));
    let actionCell;
    if (canManageAgents()) {
      const button = el("button", {
        class: `btn btn-small ${agent.is_active ? "btn-danger" : "btn-secondary"}`,
        type: "button",
        text: agent.is_active ? "Disable" : "Enable",
        dataset: { action: "toggle-agent", agentId: agent.id, nextActive: agent.is_active ? "false" : "true" },
      });
      actionCell = el("td", { class: "cell-actions" }, button);
    } else {
      actionCell = el("td", { class: "cell-actions" }, el("span", { class: "cell-sub", text: "Admin only" }));
    }
    return el("tr", null,
      el("td", null, el("span", { class: "cell-main", text: agent.name }), el("span", { class: "cell-sub mono", text: `${agent.id} · ${agent.identity_type}` })),
      el("td", null, el("span", { class: "cell-main", text: agent.role })),
      el("td", null, badge(String(agent.clearance).toUpperCase())),
      el("td", null, el("div", { class: "badge-row" }, permissionChips.length ? permissionChips : el("span", { class: "cell-sub", text: "None" }))),
      el("td", null, badge(agent.is_active ? "ACTIVE" : "DISABLED")),
      el("td", null, el("span", { class: "cell-nowrap", text: fmtTime(agent.last_seen_at) }), el("span", { class: "cell-sub", text: `${agent.request_count} requests` })),
      actionCell
    );
  });
  $("agents-table").replaceChildren(el("div", { class: "table-wrap" }, table(["Agent", "Role", "Clearance", "Permissions", "Status", "Activity", "Action"], rows, "No agents registered.")));
  $("agents-note").textContent = canManageAgents()
    ? "Disabling an agent blocks new API calls immediately and causes pending approvals for that agent to fail revalidation. Credentials stay hashed in SQLite."
    : "Only the admin role can enable or disable agents. Agent API keys are stored only as SHA-256 hashes.";
}

async function loadAgents() {
  try {
    const data = await api("/api/v1/dashboard/agents");
    renderAgents(data.agents);
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("agents-table"), error.message);
  }
}

async function toggleAgent(button) {
  const agentId = button.dataset.agentId;
  const nextActive = button.dataset.nextActive === "true";
  if (!nextActive && !window.confirm(`Disable ${agentId}? Its API key will stop working immediately.`)) return;
  button.disabled = true;
  try {
    const updated = await api(`/api/v1/agents/${encodeURIComponent(agentId)}/status`, { method: "PATCH", body: { is_active: nextActive } });
    showToast(`${updated.id} is now ${updated.is_active ? "active" : "disabled"}.`, "success");
    await loadAgents();
    await loadOverview({ silent: true });
  } catch (error) {
    if (error.status !== 401) showToast(error.message, "error");
    button.disabled = false;
    await loadAgents();
  }
}

/* ---------- Security requests ---------- */

async function loadRequests() {
  try {
    const status = $("request-status-filter").value;
    const query = status ? `?limit=250&status=${encodeURIComponent(status)}` : "?limit=250";
    const data = await api(`/api/v1/dashboard/requests${query}`);
    const rows = data.requests.map((req) => requestRow(req, true));
    $("requests-table").replaceChildren(el("div", { class: "table-wrap" }, table(
      ["Time", "Agent", "Tool", "Decision", "Status", "Destination", "Risk flags", ""], rows, "No tool requests match this filter."
    )));
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("requests-table"), error.message);
  }
}

function detailSection(title, ...children) {
  return el("section", { class: "detail-section" }, el("h3", { text: title }), ...children);
}

function openRequestDetailModal(req) {
  const reasons = (req.reasons || []).map((reason) => el("li", null, el("strong", { text: reason.code }), ` — ${reason.message}`));
  const artifacts = (req.input_artifacts || []).map((artifact) => el("div", { class: "provenance-mini-item" },
    badge(artifact.classification), el("span", { text: artifact.title }), el("span", { class: "chip", text: artifact.sensitivity }), el("span", { class: "cell-sub mono", text: artifact.id })
  ));
  const approval = req.approval;
  const nodes = [
    el("div", { class: "badge-row" }, badge(req.decision), badge(String(req.status || "").toUpperCase(), String(req.status || "").replaceAll("_", " ").toUpperCase()), ...(req.risk_flags || []).map(riskChip)),
    el("div", { class: "kv-grid" },
      el("div", { class: "kv" }, el("span", { text: "Request" }), el("code", { text: req.id })),
      el("div", { class: "kv" }, el("span", { text: "Agent" }), el("strong", { text: `${req.agent_name || req.agent_id} (${req.agent_id})` })),
      el("div", { class: "kv" }, el("span", { text: "Tool" }), el("code", { text: req.tool_name })),
      el("div", { class: "kv" }, el("span", { text: "Destination" }), el("strong", { text: req.destination ? `${req.destination.type} · ${req.destination.target}` : "unknown" })),
      el("div", { class: "kv" }, el("span", { text: "Created" }), el("strong", { text: `${fmtTime(req.created_at)} (${req.created_at || "—"})` })),
      el("div", { class: "kv" }, el("span", { text: "Executed" }), el("strong", { text: req.executed_at ? fmtTime(req.executed_at) : "Not executed" }))
    ),
    detailSection("Requested parameters", el("pre", { class: "code-block", text: JSON.stringify(req.parameters, null, 2) })),
    detailSection("Policy reasons", reasons.length ? el("ul", { class: "reason-list" }, reasons) : el("p", { text: "No reasons recorded." })),
    detailSection("Referenced provenance", artifacts.length ? el("div", { class: "provenance-mini" }, artifacts) : el("p", { text: "No artifacts were referenced. Unverified inputs are flagged for human review." })),
  ];
  if (approval) {
    nodes.push(detailSection("Human approval",
      el("div", { class: "kv-grid" },
        el("div", { class: "kv" }, el("span", { text: "Approval" }), el("code", { text: approval.id })),
        el("div", { class: "kv" }, el("span", { text: "Status" }), badge(approval.status)),
        el("div", { class: "kv" }, el("span", { text: "Expires" }), el("strong", { text: `${fmtTime(approval.expires_at)} (${approval.expires_at || "—"})` })),
        el("div", { class: "kv" }, el("span", { text: "Decided by" }), el("strong", { text: approval.decided_by_username || "Not decided yet" })),
        el("div", { class: "kv" }, el("span", { text: "Decided at" }), el("strong", { text: approval.decided_at ? fmtTime(approval.decided_at) : "—" })),
        el("div", { class: "kv" }, el("span", { text: "Reviewer comment" }), el("strong", { text: approval.note || "—" }))
      )
    ));
  }
  nodes.push(detailSection("Result", el("pre", { class: "code-block", text: JSON.stringify(req.result === null || req.result === undefined ? { executed: false } : req.result, null, 2) })));
  $("detail-title").textContent = `Tool request · ${req.tool_name}`;
  $("detail-body").replaceChildren(...nodes);
  const dialog = $("detail-dialog");
  if (!dialog.open) dialog.showModal();
}

async function openRequestDetail(requestId) {
  try {
    const req = await api(`/api/v1/dashboard/requests/${encodeURIComponent(requestId)}`);
    openRequestDetailModal(req);
  } catch (error) {
    if (error.status !== 401) showToast(error.message, "error");
  }
}

/* ---------- Approvals ---------- */

function expiryLabel(iso) {
  const expires = new Date(iso).getTime();
  const diff = expires - Date.now();
  if (Number.isNaN(expires) || diff <= 0) return "Expired";
  const minutes = Math.ceil(diff / 60000);
  return `Expires in ${minutes} min · ${fmtTime(iso)}`;
}

function approvalCard(approval) {
  const req = approval.request;
  const params = el("pre", { class: "code-block", text: JSON.stringify(req.parameters, null, 2) });
  const reasons = el("ul", { class: "reason-list" }, (req.reasons || []).map((reason) =>
    el("li", null, el("strong", { text: reason.code }), ` — ${reason.message}`)
  ));
  const artifacts = (req.input_artifacts || []).length
    ? req.input_artifacts.map((artifact) => el("div", { class: "provenance-mini-item" },
        badge(artifact.classification), el("span", { text: artifact.title }), el("span", { class: "chip", text: artifact.sensitivity })
      ))
    : [el("div", { class: "provenance-mini-item" }, el("span", { text: "No artifacts referenced by the agent." }))];

  const head = el("div", { class: "approval-card-head" },
    el("div", null,
      el("span", { class: "eyebrow", text: `${req.agent_name || req.agent_id} requests approval` }),
      el("div", { class: "approval-tool" }, el("span", { text: req.tool_name }), ...(req.risk_flags || []).map(riskChip)),
      el("div", { class: "approval-meta" },
        `Approval ${approval.id} · request ${req.id}`,
        el("br"),
        `Destination: ${req.destination ? `${req.destination.type} → ${req.destination.target}` : "unknown"}`
      )
    ),
    el("span", { class: "expiry-chip", text: expiryLabel(approval.expires_at) })
  );

  const body = el("div", { class: "approval-body" },
    el("div", { class: "approval-block" }, el("h3", { text: "Requested action & parameters" }), params),
    el("div", { class: "approval-block" },
      el("h3", { text: "Policy reasons" }), reasons,
      el("h3", { class: "section-label", text: "Referenced provenance" }), el("div", { class: "provenance-mini" }, artifacts)
    )
  );

  let reviewBar;
  if (canApprove()) {
    const textarea = el("textarea", { maxlength: "500", placeholder: "Optional review comment for the approval history…", "aria-label": "Review comment" });
    const approveButton = el("button", { class: "btn btn-primary btn-approve", type: "button", text: "Approve & execute", dataset: { action: "approve", approvalId: approval.id } });
    const denyButton = el("button", { class: "btn btn-danger btn-deny", type: "button", text: "Deny", dataset: { action: "deny", approvalId: approval.id } });
    reviewBar = el("div", { class: "review-bar" }, textarea, el("div", { class: "review-actions" }, denyButton, approveButton));
  } else {
    reviewBar = el("div", { class: "review-bar" }, el("div", { class: "locked-note", text: "Your role can inspect this request but cannot approve or deny it. Sign in as a reviewer or admin." }));
  }

  return el("article", { class: "approval-card", dataset: { approvalId: approval.id } }, head, body, reviewBar);
}

function approvalHistoryTable(history) {
  const rows = history.map((approval) => {
    const req = approval.request;
    return el("tr", null,
      el("td", { class: "cell-nowrap" }, fmtTime(approval.decided_at)),
      el("td", null, el("span", { class: "cell-mono", text: req.tool_name }), el("span", { class: "cell-sub", text: req.agent_id })),
      el("td", null, badge(approval.status)),
      el("td", null, el("span", { class: "cell-main", text: approval.decided_by_username || "system" }), el("span", { class: "cell-sub", text: approval.decided_by_username ? "human decision" : "automatic expiry" })),
      el("td", null, el("span", { class: "cell-sub", text: approval.note || "—" })),
      el("td", null, el("button", { class: "row-button", type: "button", text: "Inspect", dataset: { action: "inspect-request", requestId: req.id } }))
    );
  });
  return el("div", { class: "table-wrap" }, table(["Decided", "Tool / agent", "Outcome", "Reviewer", "Comment", ""], rows, "No approval decisions have been recorded yet."));
}

function renderApprovals(data) {
  updatePendingBadge(data.pending_count);
  $("approval-role-note").textContent = canApprove() ? "Reviewer access · decisions enabled" : "Read-only role · decisions disabled";
  if (data.pending.length) {
    $("approvals-pending").replaceChildren(...data.pending.map(approvalCard));
  } else {
    $("approvals-pending").replaceChildren(emptyState("Queue is clear", "No actions are waiting for human review. New sensitive requests will appear here automatically after refresh."));
  }
  $("approvals-history").replaceChildren(approvalHistoryTable(data.history));
}

async function loadApprovals() {
  try {
    const data = await api("/api/v1/approvals");
    renderApprovals(data);
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("approvals-pending"), error.message);
  }
}

async function decideApproval(approvalId, decision, button) {
  const card = button.closest(".approval-card");
  if (!card) return;
  if (decision === "APPROVE" && !window.confirm("Approve and execute this exact request? This consumes the approval.")) return;
  const noteField = card.querySelector("textarea");
  const note = noteField && noteField.value.trim() ? noteField.value.trim() : null;
  card.querySelectorAll("button, textarea").forEach((control) => { control.disabled = true; });
  try {
    const result = await api(`/api/v1/approvals/${encodeURIComponent(approvalId)}/decision`, {
      method: "POST", body: { decision, note },
    });
    const status = result.request.status;
    if (decision === "APPROVE") {
      showToast(`Approved. The reviewed ${result.request.tool_name} request is now ${status}.`, "success");
    } else {
      showToast("Denied. The action was not executed and no email or file change occurred.", "success");
    }
    await loadApprovals();
    await loadOverview({ silent: true });
  } catch (error) {
    if (error.status !== 401) showToast(error.message, "error");
    await loadApprovals();
    await loadOverview({ silent: true });
  }
}

/* ---------- Taint tracking / provenance ---------- */

function artifactRow(artifact) {
  const selected = artifact.id === state.selectedArtifactId;
  return el("tr", { class: `clickable-row${selected ? " is-selected" : ""}`, dataset: { action: "artifact", artifactId: artifact.id }, title: "Inspect provenance" },
    el("td", null, el("span", { class: "cell-main", text: artifact.title }), el("span", { class: "cell-sub mono", text: shortId(artifact.id, 22) })),
    el("td", null, badge(artifact.classification)),
    el("td", null, badge(artifact.contains_untrusted ? "UNTRUSTED" : "TRUSTED")),
    el("td", null, el("span", { class: "chip", text: artifact.sensitivity })),
    el("td", null, el("span", { class: "cell-sub", text: `${artifact.artifact_type} · ${artifact.source_type || "—"}` }), el("span", { class: "cell-sub", text: fmtTime(artifact.created_at) }))
  );
}

function renderArtifactList() {
  if (!state.artifacts.length) {
    $("artifacts-table").replaceChildren(emptyState("No artifacts yet", "Ingest external content or create a derived artifact to see provenance here."));
    return;
  }
  const rows = state.artifacts.map(artifactRow);
  $("artifacts-table").replaceChildren(el("div", { class: "table-wrap" }, table(["Artifact", "Class", "Taint", "Sensitivity", "Source / time"], rows)));
}

function lineageNode(artifact, current = false) {
  return el("div", { class: `lineage-node${current ? " is-current" : ""}` },
    el("span", { class: "lineage-node-title", text: artifact.title }),
    el("div", { class: "badge-row" }, badge(artifact.classification), el("span", { class: "chip", text: artifact.sensitivity }))
  );
}

function renderArtifactDetail(artifact) {
  const source = artifact.provenance_source;
  const inputs = artifact.parents || [];
  const outputs = artifact.children || [];

  let inputNodes;
  if (inputs.length) {
    inputNodes = inputs.map((item) => lineageNode(item));
  } else if (source) {
    inputNodes = [el("div", { class: "lineage-node" },
      el("span", { class: "lineage-node-title", text: `Verified source · ${source.source_type}` }),
      el("div", { class: "badge-row" }, badge(source.classification), el("span", { class: "chip", text: "direct ingestion" })),
      el("span", { class: "cell-sub mono", text: source.source_identifier || "no identifier" })
    )];
  } else {
    inputNodes = [el("div", { class: "lineage-empty", text: "No declared inputs. This artifact is UNKNOWN and untrusted." })];
  }

  const lineage = el("div", { class: "lineage-flow" },
    el("div", { class: "lineage-col" }, el("span", { class: "lineage-col-title", text: inputs.length ? "Derived from" : "Primary source" }), inputNodes),
    el("span", { class: "lineage-arrow", text: "→", "aria-hidden": "true" }),
    el("div", { class: "lineage-col" }, el("span", { class: "lineage-col-title", text: "This artifact" }), lineageNode(artifact, true)),
    el("span", { class: "lineage-arrow", text: "→", "aria-hidden": "true" }),
    el("div", { class: "lineage-col" }, el("span", { class: "lineage-col-title", text: "Influenced" }), outputs.length ? outputs.map((item) => lineageNode(item)) : [el("div", { class: "lineage-empty", text: "No derived artifacts yet." })])
  );

  const nodes = [
    el("div", { class: "artifact-title-row" },
      el("h2", { text: artifact.title }),
      el("div", { class: "badge-row" }, badge(artifact.classification), badge(artifact.contains_untrusted ? "UNTRUSTED" : "TRUSTED"), el("span", { class: "chip", text: artifact.sensitivity }), ...(artifact.contains_confirmed_malicious ? [badge("CONFIRMED MALICIOUS RED", "confirmed malicious")] : []))
    ),
    el("div", { class: "kv-grid" },
      el("div", { class: "kv" }, el("span", { text: "Artifact" }), el("code", { text: artifact.id })),
      el("div", { class: "kv" }, el("span", { text: "Type / creator" }), el("strong", { text: `${artifact.artifact_type} · ${artifact.created_by_agent_id}` })),
      el("div", { class: "kv" }, el("span", { text: "Created (UTC)" }), el("strong", { text: artifact.created_at || "—" })),
      el("div", { class: "kv" }, el("span", { text: "SHA-256 integrity" }), el("code", { class: artifact.integrity_ok ? "integrity-ok" : "integrity-bad", text: artifact.integrity_ok ? "verified · content matches hash" : "MISMATCH · content was altered outside the API" }))
    ),
    el("div", null, el("span", { class: "section-label", text: "Provenance chain" }), lineage),
    el("div", null, el("span", { class: "section-label", text: "Stored content" }), el("pre", { class: "code-block content-preview", text: artifact.content })),
  ];

  if (source) {
    nodes.push(el("div", null,
      el("span", { class: "section-label", text: "Verified source record" }),
      el("div", { class: "kv-grid" },
        el("div", { class: "kv" }, el("span", { text: "Source identifier" }), el("strong", { text: source.source_identifier || "—" })),
        el("div", { class: "kv" }, el("span", { text: "Origin adapter" }), el("strong", { text: `${source.origin_agent_id} · verified=${String(source.verified)}` })),
        el("div", { class: "kv" }, el("span", { text: "Capture rule" }), el("code", { text: (source.details && source.details.classification_rule) || "—" })),
        el("div", { class: "kv" }, el("span", { text: "Captured (UTC)" }), el("strong", { text: source.captured_at || "—" }))
      )
    ));
  }

  if (artifact.metadata && Object.keys(artifact.metadata).length) {
    nodes.push(el("div", null, el("span", { class: "section-label", text: "Metadata" }), el("pre", { class: "code-block", text: JSON.stringify(artifact.metadata, null, 2) })));
  }

  $("artifact-detail").replaceChildren(...nodes);
}

async function loadArtifactDetail(artifactId) {
  try {
    const detail = await api(`/api/v1/dashboard/artifacts/${encodeURIComponent(artifactId)}`);
    if (state.selectedArtifactId !== artifactId) return;
    renderArtifactDetail(detail);
  } catch (error) {
    if (error.status !== 401) replaceWithError($("artifact-detail"), error.message);
  }
}

async function selectArtifact(artifactId) {
  state.selectedArtifactId = artifactId;
  renderArtifactList();
  await loadArtifactDetail(artifactId);
}

async function loadArtifacts() {
  try {
    const data = await api("/api/v1/dashboard/artifacts?limit=250");
    state.artifacts = data.artifacts;
    const stillExists = state.artifacts.some((item) => item.id === state.selectedArtifactId);
    if (!stillExists) state.selectedArtifactId = null;
    renderArtifactList();
    if (state.selectedArtifactId) {
      await loadArtifactDetail(state.selectedArtifactId);
    } else if (state.artifacts.length) {
      await selectArtifact(state.artifacts[0].id);
    } else {
      $("artifact-detail").replaceChildren(emptyState("No artifact selected", "Choose an artifact from the list to view its provenance."));
    }
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("artifacts-table"), error.message);
  }
}

/* ---------- Audit logs ---------- */

function renderAuditTable() {
  const container = $("audit-table");
  if (!state.auditLogs.length) {
    container.replaceChildren(emptyState("No audit events", "No entries match the current server-side filter."));
    return;
  }
  const query = $("audit-search").value.trim().toLowerCase();
  const filtered = state.auditLogs.filter((entry) => {
    if (!query) return true;
    return [entry.event_type, entry.outcome, entry.actor_id, entry.resource_type, entry.resource_id, entry.correlation_id, entry.severity, JSON.stringify(entry.details || {})]
      .join(" ").toLowerCase().includes(query);
  });
  const rows = filtered.map((entry) => el("tr", null,
    el("td", { class: "cell-nowrap" }, fmtTime(entry.timestamp), el("span", { class: "cell-sub mono", text: `#${entry.id}` })),
    el("td", null, el("span", { class: `alert-dot alert-dot-inline`, dataset: { severity: entry.severity } }), el("span", { class: "cell-sub", text: entry.severity })),
    el("td", null, el("span", { class: "cell-main", text: entry.event_type })),
    el("td", null, badge(entry.outcome)),
    el("td", null, el("span", { class: "cell-main", text: entry.actor_id }), el("span", { class: "cell-sub", text: entry.actor_type })),
    el("td", null, el("span", { class: "cell-soft", text: entry.resource_type || "—" }), el("span", { class: "cell-sub mono", text: entry.resource_id || "" })),
    el("td", null, el("code", { class: "code-inline", text: JSON.stringify(entry.details || {}) })),
    el("td", null, el("span", { class: "cell-sub mono", text: entry.correlation_id || "—" }))
  ));
  container.replaceChildren(el("div", { class: "table-wrap" }, table(
    ["Time", "Severity", "Event", "Outcome", "Actor", "Resource", "Details", "Correlation"], rows, "No audit events match the search."
  )));
}

async function loadAuditLogs() {
  try {
    const outcome = $("audit-outcome-filter").value;
    const query = outcome ? `?limit=400&outcome=${encodeURIComponent(outcome)}` : "?limit=400";
    const data = await api(`/api/v1/audit-logs${query}`);
    state.auditLogs = data.logs;
    renderAuditTable();
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("audit-table"), error.message);
  }
}

/* ---------- Policy configuration ---------- */

function renderPolicies(data) {
  const config = data.config;
  $("policy-version").textContent = config.version;
  const toolCards = Object.entries(config.tools).map(([name, tool]) => el("article", { class: "policy-tool" },
    el("div", { class: "policy-tool-head" },
      el("span", { class: "policy-tool-name", text: name }),
      el("div", { class: "badge-row" }, badge(tool.decision), badge(tool.high_impact ? "high impact" : "low impact", tool.high_impact ? "HIGH IMPACT" : "LOW IMPACT"))
    ),
    el("p", { class: "policy-tool-desc", text: tool.description || "No description." }),
    el("div", { class: "policy-attrs" },
      el("span", { class: "chip", text: `permission: ${tool.permission}` }),
      el("span", { class: "chip", text: `min clearance: ${tool.minimum_clearance}` })
    )
  ));

  const ctx = config.context;
  const contextRows = [
    ["Internal email domains", ctx.internal_email_domains],
    ["Sensitive levels", ctx.sensitive_levels],
    ["Tainted-input blocked tools", ctx.tainted_input_blocked_tools],
    ["Read tools", ctx.read_tools],
    ["Always approval-required tools", ctx.approval_required_tools],
  ].map(([label, values]) => el("div", { class: "context-row" },
    el("span", { text: label }),
    el("div", { class: "badge-row" }, (values && values.length) ? values.map((value) => el("span", { class: "chip", text: value })) : el("span", { class: "cell-sub", text: "None" }))
  ));

  const content = [
    el("div", { class: "badge-row" },
      badge("DEFAULT BLOCK", `${String(config.default_decision).toUpperCase()} BY DEFAULT`),
      el("span", { class: "chip", text: data.policy_file }),
      el("span", { class: "chip", text: "decisions escalate only" })
    ),
    el("span", { class: "section-label", text: "Tool policies" }),
    el("div", { class: "policy-grid" }, toolCards),
    el("div", { class: "policy-context" }, el("span", { class: "section-label", text: "Contextual escalation rules" }), contextRows),
    el("details", { class: "policy-raw" },
      el("summary", { text: "Show validated policy JSON" }),
      el("pre", { class: "code-block", text: JSON.stringify(config, null, 2) })
    ),
  ];
  $("policies-content").replaceChildren(...content);
}

async function loadPolicies() {
  try {
    const data = await api("/api/v1/dashboard/policies");
    renderPolicies(data);
  } catch (error) {
    if (error.status === 401) return;
    replaceWithError($("policies-content"), error.message);
  }
}

/* ---------- Event wiring ---------- */

function wireEvents() {
  $("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = $("login-username").value.trim();
    const password = $("login-password").value;
    const errorBox = $("login-error");
    errorBox.hidden = true;
    if (!username || !password) {
      errorBox.textContent = "Enter both your username and password.";
      errorBox.hidden = false;
      return;
    }
    const button = $("login-submit");
    button.disabled = true;
    button.textContent = "Signing in…";
    try {
      const payload = await api("/api/v1/auth/login", { method: "POST", body: { username, password }, skipAuthRedirect: true });
      setUser(payload);
      $("login-password").value = "";
      await showApp();
    } catch (error) {
      errorBox.textContent = error.message;
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
      button.textContent = "Sign in securely";
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    const button = $("logout-btn");
    button.disabled = true;
    try {
      await api("/api/v1/auth/logout", { method: "POST", skipAuthRedirect: true });
    } catch (_error) {
      // Clear the local view even if the session had already expired.
    } finally {
      button.disabled = false;
      showLogin("You have signed out.");
    }
  });

  document.querySelectorAll(".nav-item").forEach((button) => {
    button.addEventListener("click", () => navigate(button.dataset.section));
  });
  $("refresh-btn").addEventListener("click", refreshCurrent);
  $("request-status-filter").addEventListener("change", loadRequests);
  $("audit-outcome-filter").addEventListener("change", loadAuditLogs);
  $("audit-search").addEventListener("input", renderAuditTable);

  $("detail-dialog").addEventListener("click", (event) => {
    if (event.target === $("detail-dialog")) $("detail-dialog").close();
  });

  document.addEventListener("click", async (event) => {
    const target = event.target.closest("[data-action]");
    if (!target) return;
    const action = target.dataset.action;
    if (action === "close-dialog") {
      $("detail-dialog").close();
    } else if (action === "inspect-request") {
      await openRequestDetail(target.dataset.requestId);
    } else if (action === "artifact") {
      await selectArtifact(target.dataset.artifactId);
    } else if (action === "toggle-agent") {
      await toggleAgent(target);
    } else if (action === "approve") {
      await decideApproval(target.dataset.approvalId, "APPROVE", target);
    } else if (action === "deny") {
      await decideApproval(target.dataset.approvalId, "DENY", target);
    }
  });

  // Auto-refresh only the overview; never re-render an approval form while a reviewer is typing.
  setInterval(() => {
    if (state.user && !document.hidden && state.section === "overview") loadOverview({ silent: true });
  }, 10000);
}

async function init() {
  wireEvents();
  if (!hasSessionHint()) {
    showLogin();
    return;
  }
  try {
    const payload = await api("/api/v1/auth/me", { skipAuthRedirect: true });
    setUser(payload);
    await showApp();
  } catch (_error) {
    showLogin();
  }
}

document.addEventListener("DOMContentLoaded", init);
