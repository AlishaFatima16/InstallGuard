// InstallGuard dashboard. Updates arrive over the WebSocket (no polling):
// on every (re)connect, and after each batch/alert event, the REST snapshot
// is reloaded, which also recovers anything pub/sub missed.
"use strict";

const STATUS_LABEL = {
  vulnerable: "VULNERABLE", not_found: "NOT FOUND", yanked: "YANKED",
  no_advisory: "NO ADVISORY", failed: "LOOKUP FAILED", pending: "PENDING",
};
const KIND_TITLE = { not_found: "Package not found", yanked: "Release yanked" };

const $ = (id) => document.getElementById(id);
const state = { project: "", package: "", status: "", history: false, seenAlerts: new Set(), firstLoad: true };

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
// Advisory ids link to their public OSV record.
function osvLink(id) {
  return `<a href="https://osv.dev/vulnerability/${encodeURIComponent(id)}" target="_blank" rel="noopener">${esc(id)}</a>`;
}
function hhmm(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}
function when(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay ? hhmm(iso) : d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + hhmm(iso);
}
function toast(text) {
  const t = $("toast");
  t.textContent = text;
  t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove("show"), 3500);
}

// ---------------------------------------------------------------- snapshot
let loading = null;
let reloadQueued = false;
async function loadSnapshot() {
  if (loading) { reloadQueued = true; return loading; }
  const params = new URLSearchParams();
  for (const k of ["project", "package", "status"]) if (state[k]) params.set(k, state[k]);
  if (state.history) params.set("history", "true");
  loading = fetch("/api/snapshot?" + params.toString(), { cache: "no-store" })
    .then((r) => { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(render)
    .catch((err) => { $("freshness").textContent = "snapshot unavailable (" + err.message + ")"; })
    .finally(() => {
      loading = null;
      if (reloadQueued) { reloadQueued = false; loadSnapshot(); }
    });
  return loading;
}

let refreshTimer = null;
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(loadSnapshot, 400); // coalesce bursts of batch events
}

function fillSelect(select, values, current, labels) {
  const keep = current && !values.includes(current) ? [current, ...values] : values;
  select.innerHTML = '<option value="">all</option>' +
    keep.map((v) => `<option value="${esc(v)}"${v === current ? " selected" : ""}>${esc(labels ? labels[v] || v : v)}</option>`).join("");
}

function render(snap) {
  const s = snap.summary;
  $("c-affected").textContent = s.affected_projects;
  $("c-affected-of").textContent = "of " + s.projects;
  $("c-groups").textContent = s.advisory_groups;
  $("c-nf").textContent = `${s.not_found} / ${s.yanked}`;

  const ingest = snap.ingest || {};
  $("c-deferred").textContent = ingest.available ? ingest.lookups_deferred : "–";
  $("c-breaker").textContent = !ingest.available ? "no run yet"
    : ingest.any_breaker_open
      ? "breaker open: " + Object.entries(ingest.sources).filter(([, v]) => v.breaker_open).map(([k]) => k.toUpperCase()).join(", ")
      : "breaker closed";
  $("c-deferred").className = "big " + (ingest.any_breaker_open ? "red" : "green");

  const sourcesOk = ingest.available ? (!ingest.any_breaker_open && ingest.publish_ok ? "sources OK" : "sources degraded") : "";
  $("freshness").textContent = `OSV ${hhmm(s.osv_last)} · PyPI ${hhmm(s.pypi_last)}` + (sourcesOk ? " · " + sourcesOk : "");

  fillSelect($("f-project"), snap.filters.projects, state.project);
  fillSelect($("f-package"), snap.filters.packages, state.package);
  fillSelect($("f-status"), snap.filters.statuses, state.status, STATUS_LABEL);

  renderFindings(snap.findings);
  renderAlerts(snap.alerts);
  state.firstLoad = false;
}

function renderFindings(rows) {
  $("count-findings").textContent = rows.length + (rows.length === 1 ? " row" : " rows");
  if (!rows.length) {
    $("findings-body").innerHTML = '<tr><td colspan="5" class="muted">No findings yet. Drop a CSV into ./inbox (project,ecosystem,package,version).</td></tr>';
    return;
  }
  $("findings-body").innerHTML = rows.map((f) => {
    const checked = f.status === "vulnerable" || f.status === "no_advisory" ? f.osv_fetched_at
      : f.status === "failed" ? f.last_error_at : f.pypi_fetched_at || f.osv_fetched_at;
    const batch = f.evidence_batch_id ? `<div class="muted mono">${esc(f.evidence_batch_id)}</div>` : "";
    const evidence = f.status === "vulnerable" ? f.group_keys.map(osvLink).join(", ") : esc(f.evidence);
    const star = f.status === "no_advisory" ? "*" : "";
    const alsoYanked = f.yanked && f.status !== "yanked"
      ? ` <span class="badge yanked" title="${esc(f.yanked_reason || "release yanked")}">YANKED</span>` : "";
    return `<tr>
      <td>${esc(f.project)}</td>
      <td class="mono">${esc(f.package)}==${esc(f.version)}</td>
      <td><span class="badge ${esc(f.status)}">${STATUS_LABEL[f.status] || esc(f.status)}</span>${alsoYanked}</td>
      <td class="evidence">${evidence}${star}${batch}</td>
      <td class="muted">${when(checked)}</td>
    </tr>`;
  }).join("");
}

function alertTitle(a) {
  return a.kind === "vulnerable" ? a.group_key : KIND_TITLE[a.kind] || a.kind;
}

function alertHtml(a, isNew) {
  const src = a.evidence_source === "osv" ? "OSV" : "PyPI";
  const summary = a.kind === "vulnerable" && a.summary ? `<div class="summary">${esc(a.summary)}</div>` : "";
  const ids = a.kind === "vulnerable" && a.advisory_ids && a.advisory_ids.length > 1
    ? `<div class="meta">same advisory: ${esc(a.advisory_ids.join(", "))}</div>` : "";
  const reason = a.kind === "yanked" && a.yanked_reason ? `<div class="summary">${esc(a.yanked_reason)}</div>` : "";
  const ack = a.acknowledged_at
    ? `<div class="meta">acknowledged ${when(a.acknowledged_at)}</div>`
    : `<button type="button" data-ack="${a.alert_id}">Acknowledge</button>`;
  return `<li class="alert-item ${esc(a.kind)}${a.acknowledged_at ? " acked" : ""}${isNew ? " new" : ""}">
    <div class="title">${a.kind === "vulnerable" ? osvLink(a.group_key) : esc(alertTitle(a))}</div>
    <div class="meta">${esc(a.project)} · ${esc(a.package)} ${esc(a.version)}</div>
    ${summary}${reason}${ids}
    <div class="meta">${when(a.created_at)} · ${src} batch ${esc(a.evidence_batch_id || a.batch_id || "–")}</div>
    ${ack}
  </li>`;
}

function renderAlerts(alerts) {
  $("alerts-title").innerHTML = state.history
    ? 'Alert history <span class="muted">(incl. acknowledged)</span>'
    : 'New alerts <span class="muted">(each sent once)</span>';
  if (!alerts.length) {
    $("alerts-list").innerHTML = '<li class="muted">No alerts.</li>';
    return;
  }
  $("alerts-list").innerHTML = alerts.map((a) => {
    const isNew = !state.firstLoad && !state.seenAlerts.has(a.alert_id);
    state.seenAlerts.add(a.alert_id);
    return alertHtml(a, isNew);
  }).join("");
}

// --------------------------------------------------------------- websocket
let ws = null;
let retry = 0;
let pingTimer = null;

function setLive(online, text) {
  $("live").className = "live " + (online ? "online" : "offline");
  $("live-text").textContent = text;
}

function connect() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onopen = () => {
    retry = 0;
    setLive(true, "live (WebSocket)");
    loadSnapshot(); // recover anything missed while disconnected
    clearInterval(pingTimer);
    pingTimer = setInterval(() => { if (ws.readyState === 1) ws.send("ping"); }, 25000);
  };
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.type === "alert") {
      const a = msg.alert;
      toast(`${alertTitle(a)} — ${a.project} · ${a.package} ${a.version}`);
      scheduleRefresh();
    } else if (msg.type === "batch" || msg.type === "resync") {
      scheduleRefresh();
    } else if (msg.type === "status" || msg.type === "hello") {
      setLive(true, msg.redis === "down" ? "live (events link down)" : "live (WebSocket)");
      if (msg.type === "status" && msg.redis === "up") scheduleRefresh();
    }
  };
  ws.onclose = () => {
    clearInterval(pingTimer);
    // Jittered exponential backoff: 1 s, 2 s, 4 s … capped at 30 s.
    const delay = Math.min(30000, 1000 * 2 ** retry) * (0.8 + Math.random() * 0.4);
    retry = Math.min(retry + 1, 6);
    setLive(false, `offline · retry in ${Math.round(delay / 1000)}s`);
    setTimeout(connect, delay);
  };
  ws.onerror = () => ws.close();
}

// ------------------------------------------------------------------ wiring
for (const key of ["project", "package", "status"]) {
  $("f-" + key).addEventListener("change", (e) => { state[key] = e.target.value; loadSnapshot(); });
}
$("f-history").addEventListener("change", (e) => { state.history = e.target.checked; loadSnapshot(); });
$("alerts-list").addEventListener("click", async (e) => {
  const id = e.target.dataset && e.target.dataset.ack;
  if (!id) return;
  e.target.disabled = true;
  try {
    const r = await fetch(`/api/alerts/${id}/ack`, { method: "POST" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    loadSnapshot();
  } catch (err) {
    e.target.disabled = false;
    toast("Could not acknowledge: " + err.message);
  }
});

loadSnapshot();
connect();
