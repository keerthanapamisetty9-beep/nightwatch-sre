import { icon } from "./icons.js";
import { createDemoDeploymentFlow, DEMO_DEPLOYMENT_NOTICE } from "./demo-deployment.js";

/* ---------- HTML escaping ---------- */

class Raw {
  constructor(value) {
    this.value = value;
  }
  toString() {
    return this.value;
  }
}
const raw = (value) => new Raw(value);
const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
function esc(value) {
  if (value instanceof Raw) return value.value;
  if (Array.isArray(value)) return value.map(esc).join("");
  if (value === null || value === undefined || value === false) return "";
  return String(value).replace(/[&<>"']/g, (char) => ESCAPES[char]);
}
function html(strings, ...values) {
  let out = "";
  strings.forEach((part, index) => {
    out += part;
    if (index < values.length) out += esc(values[index]);
  });
  return raw(out);
}
const ic = (name, size) => raw(icon(name, size));

/* ---------- API ---------- */

async function api(path, options = {}) {
  const init = { method: options.method ?? "GET", headers: {} };
  if (init.method !== "GET") {
    init.headers["X-NightWatch-Client"] = "web";
  }
  if (options.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const response = await fetch(`/api${path}`, init);
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    const message = data && typeof data.error === "string" ? data.error : `Request failed (${response.status})`;
    const error = new Error(message);
    error.details = data?.details;
    throw error;
  }
  return data;
}

/* ---------- Formatting ---------- */

function fmtTime(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
function fmtClock(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function relTime(iso) {
  if (!iso) return "never";
  const diff = Date.now() - new Date(iso).getTime();
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? "ago" : "from now";
  if (abs < 60_000) return diff >= 0 ? "just now" : "in under a minute";
  if (abs < 3_600_000) return `${Math.round(abs / 60_000)} min ${suffix}`;
  if (abs < 86_400_000) return `${Math.round(abs / 3_600_000)} h ${suffix}`;
  return `${Math.round(abs / 86_400_000)} d ${suffix}`;
}
const label = (value) => String(value ?? "").replace(/[_-]/g, " ");

const sevBadge = (severity) => html`<span class="badge sev-${severity}">${severity}</span>`;
const statusBadge = (status) => html`<span class="badge status-${status}">${status}</span>`;
const stateBadge = (state) => html`<span class="badge state-${state}">${label(state)}</span>`;
const healthBadge = (health) => html`<span class="badge health-${health}">${label(health)}</span>`;
const demoTag = (isDemo) => (isDemo ? html`<span class="demo-tag">Demo data</span>` : "");

function empty(title, text, iconName = "inbox") {
  return html`<div class="empty">${ic(iconName, 22)}<strong>${title}</strong>${text}</div>`;
}
function errorBanner(error) {
  return html`<div class="banner error">${ic("circle-alert")}<div><strong>Could not load this view.</strong><br />${error.message}</div></div>`;
}

/* ---------- Toasts ---------- */

function toast(message, kind = "info") {
  const region = document.getElementById("toasts");
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  node.innerHTML = esc(html`${ic(kind === "error" ? "circle-alert" : "check")}<span>${message}</span>`);
  region.appendChild(node);
  setTimeout(() => node.remove(), kind === "error" ? 7000 : 4000);
}

/* ---------- Navigation ---------- */

const NAV = [
  { route: "overview", label: "Overview", icon: "layout-dashboard" },
  { route: "incidents", label: "Incidents", icon: "triangle-alert" },
  { route: "services", label: "Services & Monitoring", icon: "server" },
  { route: "investigations", label: "AI Investigations", icon: "search" },
  { route: "activity", label: "Activity Timeline", icon: "activity" },
  { route: "reports", label: "Morning Reports", icon: "file-text" },
  { route: "settings", label: "Settings", icon: "settings" },
];

function parseRoute() {
  const hash = location.hash.replace(/^#\/?/, "");
  const [path, search = ""] = hash.split("?");
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  return { name: parts[0] || "overview", id: parts[1] ?? null, params: new URLSearchParams(search) };
}

function renderNav(route, counts = {}) {
  document.getElementById("nav").innerHTML = esc(
    NAV.map(
      (item) => html`<a href="#/${item.route}" class="${route.name === item.route ? "active" : ""}">${ic(item.icon)}<span>${item.label}</span>${
        counts[item.route] ? html`<span class="count">${counts[item.route]}</span>` : ""
      }</a>`,
    ),
  );
}

const main = () => document.getElementById("main");
let renderToken = 0;
let refreshTimer = null;

async function render() {
  const route = parseRoute();
  const token = ++renderToken;
  renderNav(route, state.counts);
  const view = VIEWS[route.name] ?? VIEWS.overview;
  if (!state.silent) main().innerHTML = '<div class="loading">Loading…</div>';
  try {
    const content = await view(route);
    if (token !== renderToken) return;
    main().innerHTML = esc(content);
  } catch (error) {
    if (token !== renderToken) return;
    main().innerHTML = esc(errorBanner(error));
  }
  state.silent = false;
  clearTimeout(refreshTimer);
  if (["overview", "services"].includes(route.name) || (route.name === "investigations" && route.id)) {
    refreshTimer = setTimeout(() => {
      if (!document.activeElement || !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
        state.silent = true;
        void render();
      }
    }, 15000);
  }
}

const state = { counts: {}, silent: false };

async function refreshChrome() {
  try {
    const [health, dash] = await Promise.all([api("/health"), api("/dashboard")]);
    state.counts = { incidents: dash.metrics.activeIncidents || 0 };
    renderNav(parseRoute(), state.counts);
    document.getElementById("sidebar-foot").innerHTML = esc(html`
      <div>${ic("shield-check", 14)} Plan-only investigations</div>
      <div>${ic("clock", 14)} Agent investigations ${health.investigationsEnabled ? "enabled" : "disabled"}</div>
      <div>${ic("clock", 14)} Live monitoring ${health.liveMonitoringEnabled ? "enabled" : "disabled"}</div>
      <div class="faint">Server time ${fmtClock(health.time)}</div>`);
  } catch {
    document.getElementById("sidebar-foot").innerHTML = esc(html`<div>${ic("circle-alert", 14)} API unreachable</div>`);
  }
}

/* ---------- Views ---------- */

function alertsChart(buckets) {
  const max = Math.max(1, ...buckets.map((bucket) => bucket.count));
  const width = 600;
  const height = 160;
  const gap = 6;
  const barWidth = (width - gap * (buckets.length - 1)) / buckets.length;
  const bars = buckets.map((bucket, index) => {
    const barHeight = bucket.count === 0 ? 2 : Math.max(4, (bucket.count / max) * (height - 34));
    const x = index * (barWidth + gap);
    const y = height - 18 - barHeight;
    const hour = new Date(bucket.hour).getHours().toString().padStart(2, "0");
    return html`<g><title>${bucket.count} alert(s) at ${hour}:00</title>
      <rect class="bar ${bucket.count ? "nonzero" : ""}" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${barHeight.toFixed(1)}" rx="3"></rect>
      ${bucket.count ? html`<text x="${(x + barWidth / 2).toFixed(1)}" y="${(y - 4).toFixed(1)}" text-anchor="middle">${bucket.count}</text>` : ""}
      <text x="${(x + barWidth / 2).toFixed(1)}" y="${height - 4}" text-anchor="middle">${hour}</text></g>`;
  });
  return html`<div class="chart"><svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Alerts received per hour">${bars}</svg></div>`;
}

function incidentRows(incidents, compact = false) {
  return incidents.map(
    (incident) => html`<tr class="clickable" data-href="#/incidents/${encodeURIComponent(incident.id)}">
      <td class="mono nowrap">${incident.id}</td>
      <td>${sevBadge(incident.severity)}</td>
      <td><div class="truncate">${incident.title} ${demoTag(incident.isDemo)}</div></td>
      <td class="muted">${incident.service}</td>
      ${compact ? "" : html`<td class="muted">${incident.source}</td>`}
      <td>${statusBadge(incident.status)}</td>
      <td class="muted nowrap">${compact ? relTime(incident.firstDetectedAt) : fmtTime(incident.firstDetectedAt)}</td>
      ${compact ? "" : html`<td class="muted">${incident.occurrenceCount}</td><td>${stateBadge(incident.investigationStatus)}</td>`}
    </tr>`,
  );
}

function activityList(events) {
  if (events.length === 0) return empty("No activity yet", "Events appear here as alerts arrive and operators act.", "activity");
  return html`<ul class="timeline">${events.map(
    (event) => html`<li><span class="dot ${event.category}"></span><div>
      <div>${event.message} ${demoTag(event.isDemo)}</div>
      <div class="meta"><span>${fmtTime(event.at)}</span><span>${event.category}</span><span>${event.source}</span>
        ${event.incidentId ? html`<a href="#/incidents/${encodeURIComponent(event.incidentId)}">${event.incidentId}</a>` : ""}
        ${event.investigationId ? html`<a href="#/investigations/${encodeURIComponent(event.investigationId)}">${event.investigationId}</a>` : ""}
      </div></div></li>`,
  )}</ul>`;
}

const DEMO_ACTIONS = html`
  <button class="btn" data-action="demo-incident">${ic("flask-conical")} Demo incident</button>
  <button class="btn" data-action="demo-scenario">${ic("layers")} Demo scenario</button>`;

async function overviewView() {
  const dash = await api("/dashboard");
  const m = dash.metrics;
  const monitoring = dash.monitoring;
  return html`
    <div class="page-head">
      <div><h1>Overview</h1><p>Current state from incidents and alerts recorded by NightWatch.</p></div>
      <div class="actions">${DEMO_ACTIONS}<button class="btn ghost" data-action="refresh">${ic("refresh-cw")} Refresh</button></div>
    </div>
    ${m.demoIncidents > 0 ? html`<div class="banner demo">${ic("flask-conical")}<div><strong>Demo data present.</strong> ${m.demoIncidents} incident(s) were created by the demo generator and are not real telemetry. Reset them from Settings.</div></div>` : ""}
    <div class="grid metrics">
      <div class="card metric"><div class="label">${ic("triangle-alert", 14)} Active incidents</div><div class="value">${m.activeIncidents}</div><div class="hint">Not resolved</div></div>
      <div class="card metric ${m.criticalIncidents ? "critical" : ""}"><div class="label">${ic("circle-alert", 14)} Critical</div><div class="value">${m.criticalIncidents}</div><div class="hint">Active critical incidents</div></div>
      <div class="card metric"><div class="label">${ic("server", 14)} Services</div><div class="value">${m.servicesMonitored}</div><div class="hint">Seen in received signals</div></div>
      <div class="card metric"><div class="label">${ic("inbox", 14)} Alerts received</div><div class="value">${m.alertsReceived}</div><div class="hint">Stored raw events</div></div>
      <div class="card metric"><div class="label">${ic("search", 14)} Investigations</div><div class="value">${m.investigationsRunning}</div><div class="hint">Running · ${m.investigationsCompleted} completed</div></div>
      <div class="card metric"><div class="label">${ic("clock", 14)} Monitoring</div><div class="value">${monitoring ? stateBadge(monitoring.status) : html`<span class="muted">—</span>`}</div>
        <div class="hint">${monitoring ? `${monitoring.cyclesCompleted}/${monitoring.cyclesTotal} cycles · last success ${relTime(monitoring.lastSuccessAt)}` : "No session started"}</div></div>
    </div>
    <div class="grid two">
      <div class="card"><h2>${ic("activity")} Alerts received <span class="card-sub">Last 12 hours, per hour</span></h2>
        ${m.alertsReceived === 0 ? empty("No alerts received", "Generate a demo incident or connect an alert source.") : alertsChart(dash.alertsByHour)}</div>
      <div class="card"><h2>${ic("server")} Service health <a class="card-sub" href="#/services">All services</a></h2>
        ${dash.services.length === 0 ? empty("No services yet", "Services appear when alerts reference them.", "server") : html`<div class="health-list">${dash.services.map(
          (service) => html`<div class="health-row"><div><a href="#/services/${encodeURIComponent(service.id)}">${service.name}</a> ${demoTag(service.isDemo)}
            <div class="faint">${service.activeIncidents} active · last signal ${relTime(service.lastSignalAt)}</div></div>${healthBadge(service.health)}</div>`,
        )}</div>`}</div>
    </div>
    <div class="grid two">
      <div class="card"><h2>${ic("triangle-alert")} Recent incidents <a class="card-sub" href="#/incidents">View all</a></h2>
        ${dash.recentIncidents.length === 0 ? empty("No incidents", "Nothing has been detected yet.") : html`<div class="table-wrap"><table>
          <thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Service</th><th>Status</th><th>Detected</th></tr></thead>
          <tbody>${incidentRows(dash.recentIncidents, true)}</tbody></table></div>`}</div>
      <div class="card"><h2>${ic("activity")} Latest activity <a class="card-sub" href="#/activity">Timeline</a></h2>${activityList(dash.activity)}</div>
    </div>`;
}

async function incidentsView(route) {
  const params = route.params;
  const query = new URLSearchParams();
  for (const key of ["q", "severity", "status", "source", "sort"]) {
    if (params.get(key)) query.set(key, params.get(key));
  }
  const { incidents } = await api(`/incidents?${query}`);
  const select = (name, options, placeholder) =>
    html`<select data-filter="${name}" aria-label="${placeholder}"><option value="">${placeholder}</option>${options.map(
      (option) => html`<option value="${option}" ${params.get(name) === option ? raw("selected") : ""}>${label(option)}</option>`,
    )}</select>`;
  return html`
    <div class="page-head"><div><h1>Incidents</h1><p>${incidents.length} incident(s) match the current filters.</p></div>
      <div class="actions">${DEMO_ACTIONS}</div></div>
    <div class="filters">
      <input type="search" data-filter="q" placeholder="Search ID, title, service" value="${params.get("q") ?? ""}" aria-label="Search incidents" />
      ${select("severity", ["critical", "high", "warning", "info"], "All severities")}
      ${select("status", ["open", "acknowledged", "investigating", "resolved"], "All statuses")}
      ${select("source", ["prometheus", "grafana", "application", "sonarcloud", "demo"], "All sources")}
      <select data-filter="sort" aria-label="Sort">${[
        ["newest", "Newest first"],
        ["severity", "Severity"],
        ["status", "Status"],
      ].map(([value, text]) => html`<option value="${value}" ${(params.get("sort") ?? "newest") === value ? raw("selected") : ""}>${text}</option>`)}</select>
    </div>
    <div class="card">${incidents.length === 0 ? empty("No incidents found", "Adjust the filters, or generate a demo incident.") : html`<div class="table-wrap"><table>
      <thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Service</th><th>Source</th><th>Status</th><th>First detected</th><th>Count</th><th>Investigation</th></tr></thead>
      <tbody>${incidentRows(incidents)}</tbody></table></div>`}</div>`;
}

async function incidentDetailView(route) {
  const detail = await api(`/incidents/${encodeURIComponent(route.id)}`);
  const incident = detail.incident;
  return html`
    <a class="back" href="#/incidents">${ic("chevron-left", 14)} Incidents</a>
    <div class="page-head">
      <div><h1><span class="mono">${incident.id}</span> · ${incident.title}</h1>
        <p class="actions">${sevBadge(incident.severity)} ${statusBadge(incident.status)} ${demoTag(incident.isDemo)}
          <span class="muted">${incident.source} · ${incident.category}</span></p></div>
      <div class="actions"><button class="btn primary" data-action="investigate" data-id="${incident.id}" ${incident.investigationStatus === "running" ? raw("disabled") : ""}>${ic("search")} Investigate</button></div>
    </div>
    ${incident.isDemo ? html`<div class="banner demo">${ic("flask-conical")}<div><strong>Demo data.</strong> This incident was produced by the demo generator and does not reflect real telemetry.</div></div>` : ""}
    ${incident.category === "code-quality" ? html`<div class="banner">${ic("file-search")}<div><strong>Code-quality signal.</strong> This SonarCloud finding is not a production outage.</div></div>` : ""}
    <div class="grid two">
      <div class="stack">
        <div class="card"><h2>Summary</h2>
          <dl class="kv">
            <div><dt>Service</dt><dd><a href="#/services/${encodeURIComponent(incident.service)}">${incident.service}</a></dd></div>
            <div><dt>Environment</dt><dd>${incident.environment}</dd></div>
            <div><dt>First detected</dt><dd>${fmtTime(incident.firstDetectedAt)}</dd></div>
            <div><dt>Last seen</dt><dd>${fmtTime(incident.lastSeenAt)}</dd></div>
            <div><dt>Occurrences</dt><dd>${incident.occurrenceCount}</dd></div>
            <div><dt>Investigation</dt><dd>${stateBadge(incident.investigationStatus)}</dd></div>
          </dl>
          <p class="section-label">Description</p><p class="muted">${incident.description || "No description provided by the source."}</p>
          ${incident.resolution ? html`<p class="section-label">Resolution</p><p class="muted">Resolved ${fmtTime(incident.resolution.resolvedAt)} by ${incident.resolution.by}: ${incident.resolution.note}</p>` : ""}
          ${Object.keys(incident.labels).length ? html`<p class="section-label">Labels</p><p>${Object.entries(incident.labels).map(([key, value]) => html`<span class="badge plain state-none mono">${key}=${value}</span> `)}</p>` : ""}
        </div>
        <div class="card"><h2>${ic("activity")} Timeline</h2>${activityList(detail.timeline)}</div>
        <div class="card"><h2>${ic("search")} Investigations</h2>
          ${detail.investigations.length === 0 ? empty("Not investigated", "Use Investigate to correlate this incident and, when agent runs are enabled, have Omega investigate it.", "search") : html`<div class="table-wrap"><table><tbody>${detail.investigations.map(
            (entry) => html`<tr class="clickable" data-href="#/investigations/${encodeURIComponent(entry.id)}"><td class="mono">${entry.id}</td><td>${stateBadge(entry.status)}</td><td class="muted">${fmtTime(entry.startedAt)}</td><td class="muted">Tirion: ${label(entry.tirion)}</td></tr>`,
          )}</tbody></table></div>`}</div>
        <div class="card"><h2>${ic("inbox")} Raw events <span class="card-sub">${detail.rawEvents.length} most recent, secrets redacted</span></h2>
          ${detail.rawEvents.length === 0 ? empty("No raw events retained", "") : detail.rawEvents.map((event) => html`<p class="faint">${fmtTime(event.receivedAt)} · ${event.source}</p><pre>${JSON.stringify(event.payload, null, 2)}</pre>`)}</div>
      </div>
      <div class="stack">
        <div class="card elevated"><h2>Status</h2>
          ${detail.allowedTransitions.length === 0 ? html`<p class="muted">No transitions available.</p>` : html`
            <label class="field">Move to
              <select id="next-status">${detail.allowedTransitions.map((status) => html`<option value="${status}">${status}</option>`)}</select></label>
            <label class="field">Resolution note (used when resolving)<textarea id="resolution-note" maxlength="2000" placeholder="What was done and by whom"></textarea></label>
            <div class="actions"><button class="btn primary" data-action="update-status" data-id="${incident.id}">${ic("check")} Update status</button></div>`}
        </div>
        <div class="card"><h2>Operator notes</h2>
          <textarea id="incident-notes" maxlength="4000" placeholder="Notes are saved with the incident">${incident.notes}</textarea>
          <div class="actions"><button class="btn" data-action="save-notes" data-id="${incident.id}">Save notes</button></div></div>
        <div class="card"><h2>Related incidents</h2>
          ${detail.related.length === 0 ? html`<p class="muted">No incidents on the same service or within one hour.</p>` : html`<div class="health-list">${detail.related.map(
            (entry) => html`<div class="health-row"><div><a href="#/incidents/${encodeURIComponent(entry.id)}" class="mono">${entry.id}</a> ${entry.title}<div class="faint">${entry.service} · ${entry.relation}</div></div>${sevBadge(entry.severity)}</div>`,
          )}</div>`}</div>
        <div class="card"><h2>Standard checklist</h2>
          <p class="faint">Generic runbook steps for ${incident.category} incidents. This is not incident-specific analysis.</p>
          <ul class="list">${detail.runbookChecklist.map((step) => html`<li>${step}</li>`)}</ul></div>
      </div>
    </div>`;
}

function monitoringPanel(session, liveEnabled) {
  const controls = !session || ["stopped", "completed"].includes(session.status)
    ? html`<button class="btn primary" data-action="monitor-start" ${liveEnabled ? "" : raw("disabled")}>${ic("play")} Start 6-hour session</button>`
    : html`${session.status === "running" ? html`<button class="btn" data-action="monitor-pause">${ic("pause")} Pause</button>` : ""}
       ${["paused", "interrupted"].includes(session.status) ? html`<button class="btn primary" data-action="monitor-resume" ${liveEnabled ? "" : raw("disabled")}>${ic("play")} Resume</button>` : ""}
       <button class="btn danger" data-action="monitor-stop">${ic("square")} Stop</button>`;
  return html`<div class="card"><h2>${ic("clock")} Monitoring session <span class="card-sub actions">${controls}</span></h2>
    ${liveEnabled ? "" : html`<div class="banner">${ic("shield-check")}<div><strong>Live monitoring is disabled.</strong> Each cycle runs the existing Omega SonarCloud monitor and calls external services. Restart the server with NIGHTWATCH_ENABLE_LIVE_MONITORING=1 to allow it. Enabling agent investigations does not enable monitoring.</div></div>`}
    ${!session ? empty("No session started", "A session runs one cycle every 30 minutes for 6 hours and resumes without repeating completed cycles.", "clock") : html`
      <dl class="kv">
        <div><dt>Status</dt><dd>${stateBadge(session.status)}</dd></div>
        <div><dt>Started</dt><dd>${fmtTime(session.startedAt)}</dd></div>
        <div><dt>Ends</dt><dd>${fmtTime(session.endsAt)}</dd></div>
        <div><dt>Interval</dt><dd>${session.intervalMinutes} min</dd></div>
        <div><dt>Last success</dt><dd>${fmtTime(session.lastSuccessAt)}</dd></div>
        <div><dt>Last failure</dt><dd>${session.lastFailure ? html`${fmtTime(session.lastFailure.at)}<div class="faint">${session.lastFailure.error}</div>` : "—"}</dd></div>
      </dl>
      ${session.status === "interrupted" ? html`<div class="banner">${ic("circle-alert")}<div><strong>Interrupted.</strong> The server restarted during this session. Resume to continue; completed cycles will not run again.</div></div>` : ""}
      <p class="section-label">Cycles</p>
      <div class="cycles">${session.cycles.map(
        (cycle) => html`<div class="cycle cycle-${cycle.status}" title="${cycle.summary ?? cycle.error ?? ""}"><div class="n">#${cycle.index + 1} · ${fmtClock(cycle.scheduledAt).slice(0, 5)}</div>${label(cycle.status)}${cycle.attempts > 1 ? ` (${cycle.attempts}×)` : ""}</div>`,
      )}</div>`}
  </div>`;
}

const demoDeployFlow = createDemoDeploymentFlow((body) => api("/demo/deployment", { method: "POST", body }));

function demoDeploymentCard(deployment) {
  const confirming = demoDeployFlow.state === "confirming";
  const note = {
    recorded: html`<p class="muted">The ${deployment.fixedVersion} demo deployment is recorded. New investigations of ${deployment.service} use it; existing incidents and investigations keep their original evidence.</p>`,
    unavailable: html`<p class="muted">${deployment.reason}</p>`,
    available: "",
  }[deployment.state];
  const confirmStep = html`<div class="confirm-panel" role="alertdialog" aria-labelledby="demo-deploy-confirm-title">
      <p id="demo-deploy-confirm-title"><strong>Record demo deployment to ${deployment.fixedVersion}?</strong></p>
      <ul class="list">${DEMO_DEPLOYMENT_NOTICE.map((line) => html`<li>${line}</li>`)}</ul>
      <div class="actions"><button class="btn" data-action="demo-deploy-cancel">Cancel</button>
        <button class="btn primary" data-action="demo-deploy-confirm">${ic("check")} Confirm and record demo event</button></div>
    </div>`;
  return html`<div class="card demo-deploy"><h2>${ic("server")} Demo Deployment <span class="demo-tag">Demo data</span></h2>
    <dl class="kv">
      <div><dt>Service</dt><dd class="mono">${deployment.service}</dd></div>
      <div><dt>Current recorded demo version</dt><dd>${deployment.currentVersion ?? "None recorded"}</dd></div>
      <div><dt>Available fixed version</dt><dd>${deployment.fixedVersion} <span class="faint mono">${deployment.fixedRevision.slice(0, 12)}</span></dd></div>
    </dl>
    <p class="muted">${deployment.summary}</p>
    ${note}
    ${deployment.state === "available" ? (confirming ? confirmStep : html`<div class="actions"><button class="btn primary" data-action="demo-deploy-open">Record deployment to ${deployment.fixedVersion}</button></div>`) : ""}
  </div>`;
}

async function servicesView() {
  const [{ services }, monitoring, { deployment }] = await Promise.all([api("/services"), api("/monitoring/session"), api("/demo/deployment")]);
  return html`
    <div class="page-head"><div><h1>Services & Monitoring</h1><p>Health is derived from active incidents. Availability is shown only when a source reports it.</p></div></div>
    <div class="stack">
      ${monitoringPanel(monitoring.session, monitoring.liveEnabled)}
      ${demoDeploymentCard(deployment)}
      <div class="card"><h2>${ic("server")} Services</h2>
        ${services.length === 0 ? empty("No services yet", "Services appear when alerts or demo incidents reference them.", "server") : html`<div class="table-wrap"><table>
          <thead><tr><th>Service</th><th>Health</th><th>Active</th><th>Sources</th><th>Availability</th><th>Last signal</th><th>Last alert</th></tr></thead>
          <tbody>${services.map(
            (service) => html`<tr class="clickable" data-href="#/services/${encodeURIComponent(service.id)}">
              <td>${service.name} ${demoTag(service.isDemo)}</td><td>${healthBadge(service.health)}</td><td>${service.activeIncidents}</td>
              <td class="muted">${service.monitoringSources.join(", ")}</td>
              <td class="muted">${service.availability ? `${service.availability.value}${service.availability.unit}` : "Not reported"}</td>
              <td class="muted">${relTime(service.lastSignalAt)}</td><td class="muted"><div class="truncate">${service.lastAlertTitle ?? "—"}</div></td></tr>`,
          )}</tbody></table></div>`}</div>
    </div>`;
}

async function serviceDetailView(route) {
  const detail = await api(`/services/${encodeURIComponent(route.id)}`);
  const service = detail.service;
  return html`
    <a class="back" href="#/services">${ic("chevron-left", 14)} Services</a>
    <div class="page-head"><div><h1>${service.name}</h1><p class="actions">${healthBadge(service.health)} ${demoTag(service.isDemo)}
      <span class="muted">${service.environment} · sources: ${service.monitoringSources.join(", ")}</span></p></div></div>
    <div class="grid halves">
      <div class="card"><h2>Metrics reported in alerts <span class="card-sub">Values from alert payloads only</span></h2>
        ${service.metrics.length === 0 ? empty("No metric values", "The sources for this service have not reported metric values.") : html`<div class="table-wrap"><table>
          <thead><tr><th>Metric</th><th>Value</th><th>Source</th><th>Observed</th></tr></thead>
          <tbody>${[...service.metrics].reverse().map((metric) => html`<tr><td class="mono">${metric.name}</td><td>${metric.value}${metric.unit ?? ""}</td><td class="muted">${metric.source}</td><td class="muted">${fmtTime(metric.observedAt)}</td></tr>`)}</tbody></table></div>`}</div>
      <div class="card"><h2>Summary</h2><dl class="kv">
        <div><dt>Active incidents</dt><dd>${service.activeIncidents}</dd></div>
        <div><dt>Total incidents</dt><dd>${service.totalIncidents}</dd></div>
        <div><dt>First seen</dt><dd>${fmtTime(service.firstSeenAt)}</dd></div>
        <div><dt>Last signal</dt><dd>${fmtTime(service.lastSignalAt)}</dd></div>
        <div><dt>Availability</dt><dd>${service.availability ? `${service.availability.value}${service.availability.unit}` : "Not reported by any source"}</dd></div>
      </dl></div>
    </div>
    <div class="card"><h2>Incidents</h2>${detail.incidents.length === 0 ? empty("No incidents", "") : html`<div class="table-wrap"><table>
      <thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Service</th><th>Source</th><th>Status</th><th>First detected</th><th>Count</th><th>Investigation</th></tr></thead>
      <tbody>${incidentRows(detail.incidents)}</tbody></table></div>`}</div>
    <div class="grid halves spaced">
      <div class="card"><h2>Recent alerts</h2>${activityList(detail.alerts)}</div>
      <div class="card"><h2>Health timeline</h2>${activityList(detail.healthTimeline)}</div>
    </div>`;
}

const FINDINGS_LABEL = { "omega-model": "Omega (model)", "rule-based": "Rule-based only", "cli-run": "CLI run", legacy: "Earlier version" };

async function investigationsView() {
  const { investigations } = await api("/investigations");
  return html`
    <div class="page-head"><div><h1>AI Investigations</h1><p>Rule-based correlation always runs. With agent runs enabled, Omega investigates with read-only tools and asks Tirion for plan-only code analysis when warranted. Nothing is applied automatically.</p></div>
      <div class="actions"><button class="btn" data-action="import-evidence">${ic("refresh-cw")} Re-scan run evidence</button></div></div>
    <div class="card">${investigations.length === 0 ? empty("No investigations yet", "Open an incident and choose Investigate, or run npm run investigate from the CLI.", "search") : html`<div class="table-wrap"><table>
      <thead><tr><th>ID</th><th>Title</th><th>Kind</th><th>Status</th><th>Findings</th><th>Omega</th><th>Tirion</th><th>Origin</th><th>Started</th></tr></thead>
      <tbody>${investigations.map(
        (entry) => html`<tr class="clickable" data-href="#/investigations/${encodeURIComponent(entry.id)}">
          <td class="mono nowrap">${entry.id.length > 22 ? `${entry.id.slice(0, 22)}…` : entry.id}</td><td><div class="truncate">${entry.title} ${demoTag(entry.isDemo)}</div></td>
          <td class="muted">${entry.kind}</td><td>${stateBadge(entry.status)}</td><td class="muted">${FINDINGS_LABEL[entry.findings] ?? entry.findings}</td><td>${stateBadge(entry.omega)}</td><td>${stateBadge(entry.tirion)}</td>
          <td class="muted">${entry.origin === "imported-run" ? "CLI run" : "NightWatch"}</td><td class="muted nowrap">${fmtTime(entry.startedAt)}</td></tr>`,
      )}</tbody></table></div>`}</div>`;
}

function bulletCard(title, items, emptyText) {
  return html`<div class="card"><h2>${title}</h2>${items.length === 0 ? html`<p class="muted">${emptyText}</p>` : html`<ul class="list">${items.map((item) => html`<li>${item}</li>`)}</ul>`}</div>`;
}

function unavailableSource(source) {
  if (source === "tool") return html`<span class="chip" title="A NightWatch tool reported this evidence as unavailable">Tool-confirmed</span>`;
  if (source === "model") return html`<span class="chip" title="Omega reported this in its findings; no tool confirmed it">Claimed by Omega · unverified</span>`;
  return "";
}

const evidenceChips = (ids) => html`<span class="chips">${ids.map((id) => html`<span class="chip mono" title="Evidence returned by an Omega tool">${id}</span>`)}</span>`;

function correlationCard(inv) {
  const c = inv.correlation;
  if (!c) return bulletCard(html`Observed facts <span class="card-sub">Recorded by the workflow</span>`, inv.observedFacts, "No facts recorded.");
  return html`<div class="card"><h2>Rule-based correlation <span class="card-sub">Deterministic · not AI</span></h2>
    <p class="faint">${c.rule}</p>
    <ul class="list">${c.facts.map((fact) => html`<li>${fact}</li>`)}</ul>
    <dl class="kv">
      <div><dt>Related incidents</dt><dd>${c.relatedIncidentIds.length ? c.relatedIncidentIds.map((id) => html`<a class="mono" href="#/incidents/${encodeURIComponent(id)}">${id}</a> `) : "None"}</dd></div>
      <div><dt>Rule-based severity</dt><dd>${sevBadge(c.assessedSeverity)}</dd></div>
    </dl></div>`;
}

function omegaCard(inv) {
  const a = inv.omegaAnalysis;
  if (!a) {
    const waiting = inv.omega.state === "running" ? "Omega is investigating." : inv.omega.detail;
    return html`<div class="card"><h2>Omega reasoning ${stateBadge(inv.omega.state)}</h2><p class="muted">${waiting}</p></div>`;
  }
  return html`<div class="card"><h2>Omega reasoning <span class="card-sub">Model-generated · not a confirmed root cause</span></h2>
    <p>${a.summary}</p>
    <h3 class="section-label">Hypotheses</h3>
    <ul class="list">${a.hypotheses.map((h) => html`<li><p class="hypothesis">${h.statement}</p><div class="actions"><span class="badge plain">Confidence: ${h.confidence}</span> ${evidenceChips(h.evidenceIds)}</div></li>`)}</ul>
    <h3 class="section-label">Recommendations · each requires human approval</h3>
    ${a.recommendations.length ? html`<ul class="list">${a.recommendations.map((r) => html`<li>${r.action}</li>`)}</ul>` : html`<p class="muted">No recommendations.</p>`}
    <h3 class="section-label">Validation steps</h3>
    ${a.validationSteps.length ? html`<ul class="list">${a.validationSteps.map((step) => html`<li>${step}</li>`)}</ul>` : html`<p class="muted">None.</p>`}
    <h3 class="section-label">Code investigation</h3>
    <p class="muted">${a.codeInvestigation.requested ? "Omega asked Tirion for code-level analysis: " : "Omega did not request code-level analysis: "}${a.codeInvestigation.reason}</p>
    <dl class="kv">
      <div><dt>Model</dt><dd class="mono">${a.model}</dd></div>
      <div><dt>Tools called</dt><dd>${[...new Set(a.toolsCalled)].join(", ") || "None"}</dd></div>
      <div><dt>Run / trace</dt><dd class="mono faint">${a.runId} · ${a.traceId}</dd></div>
    </dl></div>`;
}

function tirionCard(inv) {
  const t = inv.tirionAnalysis;
  if (!t) return html`<div class="card"><h2>Tirion code analysis ${stateBadge(inv.tirion.state)}</h2><p class="muted">${inv.tirion.detail}</p></div>`;
  return html`<div class="card"><h2>Tirion code analysis ${stateBadge(t.status)} <span class="card-sub">Plan-only · invoked by Omega</span></h2>
    <dl class="kv">
      <div><dt>Repository</dt><dd><span class="mono">${t.target.repository}@${t.target.revision.slice(0, 12)}</span> ${demoTag(t.target.isDemo)}</dd></div>
      <div><dt>Service</dt><dd>${t.target.service}</dd></div>
      <div><dt>Question</dt><dd>${t.question}</dd></div>
      ${t.sessionId ? html`<div><dt>Session</dt><dd class="mono faint">${t.sessionId}</dd></div>` : ""}
    </dl>
    ${t.error ? html`<div class="banner error">${ic("circle-alert")}<div>${t.error}</div></div>` : ""}
    ${t.reasoning ? html`<h3 class="section-label">Reasoning · model-generated</h3><p class="hypothesis">${t.reasoning}</p>` : ""}
    ${t.proposedFix ? html`<h3 class="section-label">Proposed fix · not applied</h3><p>${t.proposedFix}</p>` : ""}
    ${t.relevantFiles.length ? html`<h3 class="section-label">Relevant files</h3><ul class="list">${t.relevantFiles.map((file) => html`<li class="mono">${file}</li>`)}</ul>` : ""}
    ${t.validationSteps.length ? html`<h3 class="section-label">Validation steps</h3><ul class="list">${t.validationSteps.map((step) => html`<li>${step}</li>`)}</ul>` : ""}
  </div>`;
}

function legacyFindings(inv) {
  const source = inv.origin === "imported-run" ? "Recorded by a CLI run (Omega monitor + Tirion)" : "Recorded before model-driven investigation";
  return html`
    <div class="card"><h2>Hypothesis <span class="card-sub">${source} · not a confirmed root cause</span></h2>
      ${inv.hypothesis ? html`<p class="hypothesis">${inv.hypothesis}</p>` : html`<p class="muted">${inv.status === "running" ? "Investigation in progress." : "No hypothesis was produced."}</p>`}</div>
    ${bulletCard("Recommended actions (require human review)", inv.recommendations, "No recommendations.")}
    ${bulletCard("Validation steps", inv.validationSteps, "No validation steps.")}`;
}

async function investigationDetailView(route) {
  const { investigation: inv } = await api(`/investigations/${encodeURIComponent(route.id)}`);
  const modelDriven = Boolean(inv.correlation);
  const unavailable = inv.unavailableEvidence ?? [];
  return html`
    <a class="back" href="#/investigations">${ic("chevron-left", 14)} Investigations</a>
    <div class="page-head"><div><h1>${inv.title}</h1><p class="actions">${stateBadge(inv.status)} ${demoTag(inv.isDemo)}
      <span class="muted mono">${inv.id}</span><span class="muted">${inv.origin === "imported-run" ? "Imported from CLI run evidence" : "Started from NightWatch"}</span></p></div></div>
    <div class="banner safety">${ic("shield-check")}<div><strong>Plan-only.</strong> ${inv.safety.note}</div></div>
    ${inv.error ? html`<div class="banner error">${ic("circle-alert")}<div><strong>Investigation failed.</strong> ${inv.error}</div></div>` : ""}
    ${!modelDriven && inv.origin !== "imported-run" ? html`<div class="banner">${ic("clock")}<div>This investigation was recorded by an earlier NightWatch version, before Omega's model-driven investigation; its stage labels reflect that workflow.</div></div>` : ""}
    <div class="grid two">
      <div class="stack">
        ${correlationCard(inv)}
        ${modelDriven ? omegaCard(inv) : legacyFindings(inv)}
        ${modelDriven ? tirionCard(inv) : html`<div class="grid halves">
          <div class="card"><h2>Omega ${stateBadge(inv.omega.state)}</h2><p class="muted">${inv.omega.detail}</p></div>
          <div class="card"><h2>Tirion ${stateBadge(inv.tirion.state)}</h2><p class="muted">${inv.tirion.detail}</p>${inv.tirion.sessionId ? html`<p class="faint mono">Session ${inv.tirion.sessionId}</p>` : ""}</div></div>`}
        ${modelDriven ? bulletCard(html`Unavailable evidence <span class="card-sub">Not guessed</span>`, unavailable.map((entry) => html`<strong>${label(entry.kind)}:</strong> ${entry.reason} ${unavailableSource(entry.source)}`), "Every requested evidence source was available.") : ""}
      </div>
      <div class="stack">
        <div class="card"><h2>Scope</h2><dl class="kv">
          <div><dt>Linked incident</dt><dd>${inv.incidentId ? html`<a href="#/incidents/${encodeURIComponent(inv.incidentId)}" class="mono">${inv.incidentId}</a>` : "—"}</dd></div>
          <div><dt>Omega</dt><dd>${stateBadge(inv.omega.state)}</dd></div>
          <div><dt>Tirion</dt><dd>${stateBadge(inv.tirion.state)}</dd></div>
          <div><dt>Top hypothesis confidence</dt><dd>${inv.confidence ?? "Not stated"}</dd></div>
          <div><dt>Affected services</dt><dd>${inv.affectedServices.join(", ") || "—"}</dd></div>
        </dl></div>
        ${bulletCard("Unverified assumptions", inv.unverifiedAssumptions, "None recorded.")}
        ${bulletCard("Supporting evidence", inv.supportingEvidence, "None recorded.")}
        ${modelDriven ? "" : bulletCard("Relevant files", inv.relevantFiles.map((file) => raw(`<span class="mono">${esc(file)}</span>`)), "None identified.")}
        <div class="card"><h2>Timeline</h2><ul class="timeline">${inv.timeline.map((entry) => html`<li><span class="dot investigation"></span><div><div>${entry.message}</div><div class="meta">${fmtTime(entry.at)}</div></div></li>`)}</ul></div>
      </div>
    </div>`;
}

const ACTIVITY_CATEGORIES = ["alert", "incident", "dedup", "severity", "status", "investigation", "evidence", "monitoring", "failure", "report", "demo"];

async function activityView(route) {
  const params = route.params;
  const query = new URLSearchParams({ limit: "500" });
  for (const key of ["category", "service", "incident", "since"]) {
    if (params.get(key)) query.set(key, key === "since" ? new Date(params.get(key)).toISOString() : params.get(key));
  }
  const { activity } = await api(`/activity?${query}`);
  const byDay = new Map();
  for (const event of activity) {
    const day = new Date(event.at).toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric" });
    if (!byDay.has(day)) byDay.set(day, []);
    byDay.get(day).push(event);
  }
  return html`
    <div class="page-head"><div><h1>Activity Timeline</h1><p>Every recorded alert, status change, investigation, monitoring cycle, and failure.</p></div></div>
    <div class="filters">
      <select data-filter="category" aria-label="Category"><option value="">All categories</option>${ACTIVITY_CATEGORIES.map((category) => html`<option value="${category}" ${params.get("category") === category ? raw("selected") : ""}>${category}</option>`)}</select>
      <input type="search" data-filter="service" placeholder="Service ID" value="${params.get("service") ?? ""}" aria-label="Service" />
      <input type="search" data-filter="incident" placeholder="Incident ID" value="${params.get("incident") ?? ""}" aria-label="Incident" />
      <input type="date" data-filter="since" value="${params.get("since") ?? ""}" aria-label="Since" />
    </div>
    <div class="card">${activity.length === 0 ? empty("No matching activity", "Try different filters.", "activity") : [...byDay.entries()].map(
      ([day, events]) => html`<div class="day-label">${day}</div>${activityList(events)}`,
    )}</div>`;
}

/* Minimal Markdown renderer for reports produced by the server. Input is escaped before formatting. */
function renderMarkdown(markdown) {
  const PLACEHOLDER = "\u0000";
  const inline = (text) => {
    const stash = [];
    const protectedText = text.replace(/\\([\\`*_[\]<>|#])/g, (_, char) => {
      stash.push(char);
      return `${PLACEHOLDER}${stash.length - 1}${PLACEHOLDER}`;
    });
    return esc(protectedText)
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(new RegExp(`${PLACEHOLDER}(\\d+)${PLACEHOLDER}`, "g"), (_, index) => esc(stash[Number(index)]));
  };
  const splitRow = (line) => {
    const cells = [];
    let current = "";
    for (let i = 1; i < line.length; i += 1) {
      const char = line[i];
      if (char === "\\" && i + 1 < line.length) {
        current += char + line[i + 1];
        i += 1;
      } else if (char === "|") {
        cells.push(current.trim());
        current = "";
      } else {
        current += char;
      }
    }
    return cells;
  };
  const out = [];
  const lines = markdown.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.startsWith("### ")) out.push(`<h3>${inline(line.slice(4))}</h3>`);
    else if (line.startsWith("## ")) out.push(`<h2>${inline(line.slice(3))}</h2>`);
    else if (line.startsWith("# ")) out.push(`<h1>${inline(line.slice(2))}</h1>`);
    else if (line.startsWith("> ")) out.push(`<blockquote>${inline(line.slice(2))}</blockquote>`);
    else if (line.startsWith("- ")) {
      const items = [];
      while (i < lines.length && lines[i].startsWith("- ")) items.push(`<li>${inline(lines[i++].slice(2))}</li>`);
      i -= 1;
      out.push(`<ul class="list">${items.join("")}</ul>`);
    } else if (line.startsWith("| ")) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith("| ")) rows.push(lines[i++]);
      i -= 1;
      const [header, , ...body] = rows;
      out.push(
        `<div class="table-wrap"><table><thead><tr>${splitRow(header).map((cell) => `<th>${inline(cell)}</th>`).join("")}</tr></thead><tbody>${body
          .map((row) => `<tr>${splitRow(row).map((cell) => `<td>${inline(cell)}</td>`).join("")}</tr>`)
          .join("")}</tbody></table></div>`,
      );
    } else if (line.trim()) out.push(`<p>${inline(line)}</p>`);
  }
  return raw(out.join(""));
}

async function reportsView(route) {
  const { reports } = await api("/reports");
  const selectedId = route.id ?? reports[0]?.id ?? null;
  const selected = selectedId ? (await api(`/reports/${encodeURIComponent(selectedId)}`)).report : null;
  return html`
    <div class="page-head"><div><h1>Morning Reports</h1><p>Generated only from evidence NightWatch recorded. No invented uptime, resolution times, or root causes.</p></div>
      <div class="actions"><select id="report-window" aria-label="Report window"><option value="6">Last 6 hours</option><option value="12" selected>Last 12 hours</option><option value="24">Last 24 hours</option></select>
        <button class="btn primary" data-action="generate-report">${ic("file-text")} Generate report</button></div></div>
    <div class="grid two">
      <div class="card">${!selected ? empty("No reports yet", "Generate a report to summarize the overnight window.", "file-text") : html`
        <div class="actions report-bar"><a class="btn small" href="/api/reports/${encodeURIComponent(selected.id)}/download" download>${ic("download", 14)} Download Markdown</a>
          <span class="faint">${selected.id} · window ${fmtTime(selected.windowStart)} – ${fmtTime(selected.windowEnd)}</span></div>
        <div class="markdown">${renderMarkdown(selected.markdown)}</div>`}</div>
      <div class="card"><h2>History</h2>${reports.length === 0 ? html`<p class="muted">No reports generated.</p>` : html`<div class="health-list">${reports.map(
        (report) => html`<div class="health-row"><div><a href="#/reports/${encodeURIComponent(report.id)}">${report.title}</a>
          <div class="faint">${report.id} · ${fmtTime(report.generatedAt)} · ${report.summary.uniqueIncidents} incident(s)${report.summary.demoIncidents ? ` · ${report.summary.demoIncidents} demo` : ""}</div></div>
          ${report.id === selectedId ? html`<span class="badge state-running">viewing</span>` : ""}</div>`,
      )}</div>`}</div>
    </div>`;
}

const sourceStatusBadge = (state) => {
  const labels = {
    not_configured: "Not Configured",
    configured: "Configured",
    receiving: "Receiving Alerts",
  };
  return html`<span class="badge state-${state}">${labels[state] ?? label(state)}</span>`;
};

async function settingsView() {
  const [status, { templates }] = await Promise.all([api("/integrations"), api("/demo/templates")]);
  const origin = location.origin;
  const alertSources = status.integrations.filter((entry) => ["prometheus", "grafana", "application", "sonarcloud"].includes(entry.id));
  const runtimeIntegrations = status.integrations.filter((entry) => !["prometheus", "grafana", "application", "sonarcloud"].includes(entry.id));
  return html`
    <div class="page-head"><div><h1>Settings</h1><p>Connection status only. Secret values are never sent to this page; configure credentials in the server environment.</p></div></div>
    <div class="card spaced"><h2>${ic("inbox")} Alert Sources &amp; Webhook Readiness</h2>
      <p class="muted">${status.ingestAuth ? status.ingestAuth.detail : ""}</p>
      <div class="table-wrap"><table>
      <thead><tr><th>Source</th><th>Role</th><th>Status</th><th>Last alert received</th><th>Most recent ingestion result</th></tr></thead>
      <tbody>${alertSources.map(
        (entry) => html`<tr><td>${entry.name}</td><td class="muted">${entry.role}</td><td>${sourceStatusBadge(entry.state)}${
          entry.historicalEvidenceAt ? html`<div class="faint">Historical CLI run evidence only (${fmtTime(entry.historicalEvidenceAt)}); not a live connection</div>` : ""
        }</td><td class="muted nowrap">${fmtTime(entry.lastActivityAt)}</td><td class="muted">${
          entry.lastResult ? html`${entry.lastResult.summary} <span class="faint">(${fmtTime(entry.lastResult.at)})</span>` : "No ingestion attempts yet"
        }</td></tr>`,
      )}</tbody></table></div></div>
    <div class="card spaced"><h2>${ic("server")} Runtime Integrations</h2><div class="table-wrap"><table>
      <thead><tr><th>Integration</th><th>Role</th><th>Status</th><th>Detail</th><th>Last activity</th></tr></thead>
      <tbody>${runtimeIntegrations.map(
        (entry) => html`<tr><td>${entry.name}</td><td class="muted">${entry.role}</td><td>${stateBadge(entry.state)}</td><td class="muted">${entry.detail}</td><td class="muted nowrap">${fmtTime(entry.lastActivityAt)}</td></tr>`,
      )}</tbody></table></div></div>
    <div class="grid halves">
      <div class="card"><h2>${ic("inbox")} Alert ingestion</h2>
        <p class="muted">Send Alertmanager-style payloads (Prometheus, Grafana) or application log errors to the ingest endpoint. Every request must send the configured bearer token. ${status.ingestEnabled ? "A valid NIGHTWATCH_INGEST_TOKEN is configured." : "Ingestion is disabled until a valid NIGHTWATCH_INGEST_TOKEN is set on the server."}</p>
        <pre>curl -X POST "${origin}/api/incidents/ingest?source=prometheus" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer $NIGHTWATCH_INGEST_TOKEN" \\
  -d '{"alerts":[{"status":"firing","labels":{"alertname":"HighLatency","service":"api","severity":"high"},"annotations":{"summary":"p99 above 2s"}}]}'</pre></div>
      <div class="card"><h2>${ic("flask-conical")} Demo data</h2>
        <p class="muted">Demo incidents are labelled DEMO DATA everywhere and are counted separately in reports. Reset removes every demo record.</p>
        <div class="actions">${templates.map((template) => html`<button class="btn small" data-action="demo-incident" data-template="${template.key}">${template.title}</button>`)}</div>
        <p></p>
        <div class="actions"><button class="btn" data-action="demo-scenario">${ic("layers")} Generate scenario</button></div>
        <p class="section-label">Reset demo data</p>
        <div class="actions"><input id="reset-confirm" placeholder='Type "RESET DEMO DATA"' aria-label="Reset confirmation" />
          <button class="btn danger" data-action="demo-reset">${ic("trash-2")} Reset</button></div></div>
    </div>
    <div class="card"><h2>${ic("shield-check")} Safety posture</h2><ul class="list">
      <li>Agent investigations (Omega/Tirion): <strong>${status.investigationsEnabled ? "enabled" : "disabled"}</strong>. Controlled by NIGHTWATCH_ENABLE_INVESTIGATIONS on the server. Each run is bounded to 15 minutes, and its artifacts are kept under runs/app-investigations.</li>
      <li>Live monitoring (SonarCloud and model provider cycles): <strong>${status.liveMonitoringEnabled ? "enabled" : "disabled"}</strong>. Controlled separately by NIGHTWATCH_ENABLE_LIVE_MONITORING on the server.</li>
      ${status.legacyAgentRunsFlagIgnored ? html`<li><strong>NIGHTWATCH_ENABLE_AGENT_RUNS is set but no longer enables anything.</strong> Use NIGHTWATCH_ENABLE_INVESTIGATIONS and NIGHTWATCH_ENABLE_LIVE_MONITORING instead.</li>` : ""}
      <li>Omega uses read-only investigation tools. Tirion runs only when Omega requests code analysis, in plan-only mode on a temporary detached checkout of the repository named by deployment evidence. NightWatch never applies fixes, deploys, merges, or remediates.</li>
      <li>The server listens on 127.0.0.1 only and rejects cross-origin write requests.</li>
    </ul></div>`;
}

const VIEWS = {
  overview: overviewView,
  incidents: (route) => (route.id ? incidentDetailView(route) : incidentsView(route)),
  services: (route) => (route.id ? serviceDetailView(route) : servicesView()),
  investigations: (route) => (route.id ? investigationDetailView(route) : investigationsView()),
  activity: activityView,
  reports: reportsView,
  settings: settingsView,
};

/* ---------- Actions ---------- */

async function runAction(button) {
  const action = button.dataset.action;
  const id = button.dataset.id;
  const describe = (outcome) => {
    const created = outcome.results.filter((result) => result.action === "created").length;
    const deduped = outcome.results.filter((result) => result.action === "deduplicated").length;
    return `Demo data: ${created} incident(s) created${deduped ? `, ${deduped} folded into existing incidents` : ""}`;
  };
  switch (action) {
    case "refresh":
      return render();
    case "demo-incident": {
      const outcome = await api("/demo/incident", { method: "POST", body: button.dataset.template ? { template: button.dataset.template } : {} });
      toast(describe(outcome));
      break;
    }
    case "demo-scenario":
      toast(describe(await api("/demo/scenario", { method: "POST", body: {} })));
      break;
    case "demo-reset": {
      const confirm = document.getElementById("reset-confirm").value;
      const result = await api("/demo/reset", { method: "POST", body: { confirm } });
      toast(`Removed ${result.removedIncidents} demo incident(s)`);
      break;
    }
    case "update-status": {
      const status = document.getElementById("next-status").value;
      const resolutionNote = document.getElementById("resolution-note").value;
      await api(`/incidents/${encodeURIComponent(id)}`, { method: "PATCH", body: { status, ...(resolutionNote ? { resolutionNote } : {}) } });
      toast(`${id} moved to ${status}`);
      break;
    }
    case "save-notes":
      await api(`/incidents/${encodeURIComponent(id)}`, { method: "PATCH", body: { notes: document.getElementById("incident-notes").value } });
      toast("Notes saved");
      break;
    case "investigate": {
      const { investigation } = await api(`/incidents/${encodeURIComponent(id)}/investigate`, { method: "POST", body: {} });
      toast(investigation.status === "running" ? `${investigation.id} started: Omega is investigating` : `${investigation.id} completed with rule-based correlation only`);
      location.hash = `#/investigations/${encodeURIComponent(investigation.id)}`;
      return;
    }
    case "generate-report": {
      const windowHours = Number(document.getElementById("report-window").value);
      const { report } = await api("/reports/generate", { method: "POST", body: { windowHours } });
      toast(`${report.id} generated`);
      location.hash = `#/reports/${encodeURIComponent(report.id)}`;
      return;
    }
    case "demo-deploy-open":
      demoDeployFlow.open();
      return render();
    case "demo-deploy-cancel":
      demoDeployFlow.cancel();
      return render();
    case "demo-deploy-confirm": {
      try {
        const result = await demoDeployFlow.confirm();
        toast(result.recorded ? `Recorded demo deployment event: ${result.evidence.id}` : `Demo deployment already recorded: ${result.evidence.id}`);
      } finally {
        await render();
      }
      break;
    }
    case "import-evidence": {
      const result = await api("/evidence/import", { method: "POST", body: {} });
      toast(`${result.imported} new run record(s) imported`);
      break;
    }
    case "monitor-start":
      await api("/monitoring/start", { method: "POST", body: {} });
      toast("Monitoring session started");
      break;
    case "monitor-pause":
    case "monitor-resume":
    case "monitor-stop": {
      const verb = action.replace("monitor-", "");
      if (verb === "stop" && !window.confirm("Stop the monitoring session? Remaining cycles will not run.")) return;
      await api(`/monitoring/${verb}`, { method: "POST", body: {} });
      toast(`Monitoring session ${verb === "stop" ? "stopped" : verb === "pause" ? "paused" : "resumed"}`);
      break;
    }
    default:
      return;
  }
  await Promise.all([render(), refreshChrome()]);
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-action]");
  if (button) {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    try {
      await runAction(button);
    } catch (error) {
      toast(error.details ? `${error.message}: ${error.details.join("; ")}` : error.message, "error");
    } finally {
      button.disabled = false;
    }
    return;
  }
  const row = event.target.closest("tr[data-href]");
  if (row && !event.target.closest("a")) {
    location.hash = row.dataset.href;
  }
});

let filterTimer = null;
function applyFilter(input) {
  const route = parseRoute();
  const params = new URLSearchParams(route.params);
  if (input.value) params.set(input.dataset.filter, input.value);
  else params.delete(input.dataset.filter);
  const query = params.toString();
  location.hash = `#/${route.name}${query ? `?${query}` : ""}`;
}
document.addEventListener("input", (event) => {
  const input = event.target.closest("input[data-filter]");
  if (!input || input.type === "date") return;
  clearTimeout(filterTimer);
  filterTimer = setTimeout(() => {
    applyFilter(input);
    setTimeout(() => {
      const next = document.querySelector(`input[data-filter="${input.dataset.filter}"]`);
      if (next) {
        next.focus();
        next.setSelectionRange(next.value.length, next.value.length);
      }
    }, 150);
  }, 350);
});
document.addEventListener("change", (event) => {
  const input = event.target.closest("select[data-filter], input[type=date][data-filter]");
  if (input) applyFilter(input);
});

window.addEventListener("hashchange", () => {
  demoDeployFlow.cancel();
  void render();
  main().focus();
});

document.getElementById("brand-mark").innerHTML = icon("moon", 18);
void render();
void refreshChrome();
setInterval(refreshChrome, 30000);
