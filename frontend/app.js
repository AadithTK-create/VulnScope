const API_BASE = (window.VULNSCOPE_API_BASE || "http://127.0.0.1:8000").replace(/\/$/, "");
const HISTORY_PAGE_SIZE = 10;
const DASHBOARD_REFRESH_MS = 20_000;
const LIVE_ROUNDED_SELECTOR = [
  ".brand-mark", ".nav-link", ".scope-card", ".topbar", ".avatar", ".scan-hero",
  ".assessment-mark", ".target-input-wrap", ".primary-button", ".panel", ".stat-card",
  ".stat-icon", ".recent-item", ".target-glyph", ".severity-track", ".severity-badge",
  ".status-badge", ".mini-badge", ".search-field", ".select-wrap select", ".secondary-button",
  ".row-action", ".page-button", ".finding-tab", ".finding-search", ".finding-select",
  ".result-summary-card", ".service-card", ".service-stat", ".assessment-note",
  ".live-flow-window", ".flow-window-state", ".refresh-button", ".toast",
].join(",");

const state = {
  currentView: "dashboard",
  selectedScan: null,
  history: { offset: 0, total: 0, limit: HISTORY_PAGE_SIZE, target: "", status: "" },
  findingCategory: "verification_required",
  findingSearch: "",
  findingSeverity: "all",
  findingSort: "score-desc",
  recentScans: [],
  totalScans: 0,
  dashboardLoading: false,
  dashboardPrimed: false,
  knownScanIds: new Set(),
  newScanIds: new Set(),
  suppressedScanId: null,
  dashboardRefreshTimer: null,
  nextRefreshAt: Date.now() + DASHBOARD_REFRESH_MS,
  apiConnected: navigator.onLine,
  liveFeedConnected: false,
  pendingLiveRefresh: false,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

function formatDate(value, withTime = true) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Not recorded";
  return new Intl.DateTimeFormat(undefined, withTime
    ? { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }
    : { year: "numeric", month: "short", day: "numeric" }).format(date);
}

function apiUrl(path) {
  return `${API_BASE}${path}`;
}

function explainApiError(error) {
  if (window.location.protocol === "file:") {
    return "This page was opened as a file, so the browser blocks API access. Start both local servers using the README, then open http://127.0.0.1:5173.";
  }
  if (error instanceof TypeError) {
    return "VulnScope API is not reachable. Start the backend at http://127.0.0.1:8000, then refresh this page.";
  }
  return error?.message || "The request failed.";
}

async function apiRequest(path, options = {}) {
  const response = await fetch(apiUrl(path), {
    ...options,
    headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers },
  });
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const detail = typeof body === "object" && body ? body.detail : body;
    throw new Error(detail || `Request failed (${response.status})`);
  }
  return body;
}

function severityClass(severity) {
  const normalized = String(severity || "UNKNOWN").toLowerCase();
  return ["critical", "high", "medium", "low", "none"].includes(normalized) ? `sev-${normalized}` : "sev-unknown";
}

function severityFromScore(score) {
  if (score === null || score === undefined || score === "") return "UNKNOWN";
  const value = Number(score);
  if (!Number.isFinite(value)) return "UNKNOWN";
  if (value === 0) return "NONE";
  if (value >= 9) return "CRITICAL";
  if (value >= 7) return "HIGH";
  if (value >= 4) return "MEDIUM";
  return "LOW";
}

function statusClass(status) {
  const normalized = String(status || "unknown").toLowerCase().replace(/[^a-z0-9_-]/g, "_");
  return ["up", "down", "not_detected"].includes(normalized) ? `status-${normalized}` : "status-not_detected";
}

function severityBadge(severity) {
  const value = String(severity || "UNKNOWN").toUpperCase();
  return `<span class="severity-badge ${severityClass(value)}">${escapeHtml(value)}</span>`;
}

function scanStatusBadge(status) {
  const label = status === "up" ? "HOST UP" : status === "not_detected" ? "NOT DETECTED" : String(status || "UNKNOWN").toUpperCase();
  return `<span class="status-badge ${statusClass(status)}">${escapeHtml(label)}</span>`;
}

function showToast(message, kind = "error") {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.toggle("is-live", kind === "live");
  toast.hidden = false;
  window.clearTimeout(showToast.timeoutId);
  showToast.timeoutId = window.setTimeout(() => { toast.hidden = true; }, 5000);
}

function setHealth(dotId, textId, online, text) {
  const dot = $(`#${dotId}`);
  const label = $(`#${textId}`);
  dot?.classList.toggle("is-online", online);
  dot?.classList.toggle("is-offline", !online);
  if (label) label.textContent = text;
  const flowDot = dotId === "api-dot" ? $("#flow-api-indicator") : dotId === "db-dot" ? $("#flow-db-indicator") : null;
  flowDot?.classList.toggle("is-online", online);
  flowDot?.classList.toggle("is-offline", !online);
  if (dotId === "api-dot") {
    state.apiConnected = online;
    document.body.classList.toggle("api-live", online);
    renderLiveIndicator();
  }
}

function renderLiveIndicator() {
  const status = $("#dashboard-live-status");
  const label = $("#dashboard-live-label");
  const online = navigator.onLine && state.apiConnected;
  status?.classList.toggle("is-offline", !online);
  const flowConnection = $("#flow-connection");
  if (flowConnection) flowConnection.textContent = !online ? "OFFLINE" : state.liveFeedConnected ? "PUSH · 2s" : "POLL MODE";
  if (!label) return;
  if (!navigator.onLine) label.textContent = "DEVICE OFFLINE";
  else if (!state.apiConnected) label.textContent = "API OFFLINE · RETRYING";
  else if (state.liveFeedConnected) label.textContent = "LIVE PUSH · 2s scan stream";
  else label.innerHTML = 'LIVE POLL · next update in <b id="refresh-countdown">20s</b>';
}

function activateLiveRoundedSurfaces(root = document) {
  const candidates = [];
  if (root instanceof Element && root.matches(LIVE_ROUNDED_SELECTOR)) candidates.push(root);
  if (root.querySelectorAll) candidates.push(...root.querySelectorAll(LIVE_ROUNDED_SELECTOR));
  candidates.forEach((element) => {
    if (element.classList.contains("live-rounded")) return;
    element.classList.add("live-rounded");
    const delay = (element.parentElement?.children ? [...element.parentElement.children].indexOf(element) % 8 : 0) * -0.42;
    element.style.setProperty("--live-delay", `${delay.toFixed(2)}s`);
  });
}

function setView(view) {
  state.currentView = view;
  $$(".page").forEach((page) => {
    const active = page.id === `view-${view}`;
    page.hidden = !active;
    page.classList.toggle("active", active);
  });
  $$(".nav-link[data-view]").forEach((link) => link.classList.toggle("is-active", link.dataset.view === view));
  const labels = { dashboard: "Overview", history: "Scan history", results: "Scan results" };
  $("#breadcrumb-current").textContent = labels[view] || "Overview";
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function renderStats(scans, total) {
  const latest = scans[0];
  $("#stat-total-scans").textContent = Number.isFinite(total) ? total.toLocaleString() : "0";
  if (!latest) {
    $("#stat-latest-risk").textContent = "—";
    $("#stat-latest-target").textContent = "No completed scans yet";
    $("#stat-potential").textContent = "—";
    $("#stat-verification").textContent = "—";
    $("#severity-scan-label").textContent = "NO DATA";
    $("#severity-chart").innerHTML = '<p class="empty-note">Complete a scan to see severity details.</p>';
    return;
  }

  const risk = latest.risk_assessment || {};
  const severity = risk.overall_severity || "UNKNOWN";
  $("#stat-latest-risk").textContent = severity;
  $("#stat-latest-risk").className = `stat-number stat-word risk-${String(severity).toLowerCase()}`;
  $("#stat-latest-target").textContent = latest.target || "Target unavailable";
  $("#stat-potential").textContent = Number(risk.total_potential_matches || 0).toLocaleString();
  $("#stat-verification").textContent = Number(risk.total_verification_required || 0).toLocaleString();
  $("#severity-scan-label").textContent = severity;
  $("#severity-scan-label").className = `mini-badge ${severityClass(severity)}`;
  renderSeverity(risk.severity_counts || {});
}

function renderSeverity(counts) {
  const keys = [
    ["CRITICAL", "fill-critical"], ["HIGH", "fill-high"], ["MEDIUM", "fill-medium"],
    ["LOW", "fill-low"], ["NONE", "fill-none"],
  ];
  const maximum = Math.max(1, ...keys.map(([key]) => Number(counts[key] || 0)));
  $("#severity-chart").innerHTML = keys.map(([key, color]) => {
    const count = Number(counts[key] || 0);
    const width = count ? Math.max(4, (count / maximum) * 100) : 0;
    return `<div class="severity-row"><span class="severity-label">${key}</span><div class="severity-track"><div class="severity-fill ${color}" style="width:${width}%"></div></div><span class="severity-count">${count}</span></div>`;
  }).join("");
}

function renderRecent(scans) {
  const container = $("#recent-scans");
  if (!scans.length) {
    container.innerHTML = '<div class="empty-note">No saved assessments yet. Start a scan to create your first record.</div>';
    return;
  }
  container.innerHTML = scans.slice(0, 5).map((scan) => {
    const risk = scan.risk_assessment || {};
    const count = Array.isArray(scan.ports) ? scan.ports.length : 0;
    return `<div class="recent-item${state.newScanIds.has(String(scan._id)) ? " is-new" : ""}">
      <div class="target-cell"><span class="target-glyph"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M22 12h-3M12 22v-3M2 12h3"/></svg></span><span class="target-copy"><strong>${escapeHtml(scan.target || "Unknown target")}</strong><small>${escapeHtml(scan.hostname || scan._id || "Saved assessment")}</small></span></div>
      <span class="recent-date">${escapeHtml(formatDate(scan.created_at, false))}</span>
      <span class="recent-services">${count} service${count === 1 ? "" : "s"}</span>
      <button class="row-action" type="button" data-open-scan="${escapeHtml(scan._id)}">Open</button>
    </div>`;
  }).join("");
}

function renderLiveFlow(scans, total) {
  const latest = scans[0];
  const row = $("#flow-current-row");
  const isNew = latest && state.newScanIds.has(String(latest._id));
  row?.classList.toggle("is-arrival", Boolean(isNew));
  $("#flow-index").textContent = String(total || 0).padStart(2, "0");
  const activity = $("#flow-recent-events");
  if (!scans.length) {
    activity.innerHTML = '<div class="flow-feed-empty">No saved assessments yet</div>';
  } else {
    activity.innerHTML = scans.slice(0, 3).map((scan, index) => {
      const severity = String(scan.risk_assessment?.overall_severity || "UNKNOWN").toUpperCase();
      const time = scan.created_at && !Number.isNaN(new Date(scan.created_at).getTime())
        ? new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(scan.created_at))
        : "—";
      const fresh = state.newScanIds.has(String(scan._id));
      return `<div class="flow-feed-row${fresh ? " is-new" : ""}" style="--feed-order:${index}"><span class="flow-feed-signal"></span><strong>${escapeHtml(scan.target || "Unknown target")}</strong><span class="flow-feed-risk ${severityClass(severity)}">${escapeHtml(severity)}</span><time>${escapeHtml(time)}</time></div>`;
    }).join("");
  }
  if (!latest) {
    $("#flow-event-label").textContent = state.liveFeedConnected ? "STREAM READY · WAITING" : "SECURE SCAN STREAM";
    $("#flow-event-target").textContent = "Monitoring authorized lab";
    $("#flow-event-meta").textContent = "Awaiting first scan";
    return;
  }
  const risk = latest.risk_assessment || {};
  const serviceCount = Array.isArray(latest.ports) ? latest.ports.length : 0;
  const updated = latest.created_at ? new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(latest.created_at)) : "recently";
  $("#flow-event-label").textContent = isNew ? "NEW ASSESSMENT · JUST ARRIVED" : `LATEST SIGNAL · ${String(risk.overall_severity || "UNKNOWN").toUpperCase()} RISK`;
  $("#flow-event-target").textContent = latest.target || "Unknown target";
  $("#flow-event-meta").textContent = `${serviceCount} services · ${updated}`;
}

async function loadHealth() {
  try {
    const result = await apiRequest("/health");
    setHealth("api-dot", "api-status-text", result.status === "healthy", result.status === "healthy" ? "API connected" : "API unavailable");
  } catch {
    setHealth("api-dot", "api-status-text", false, "API unavailable");
  }

  try {
    const result = await apiRequest("/database-status");
    const connected = result.connection === "connected";
    setHealth("db-dot", "db-status-text", connected, connected ? "Database online" : "Database offline");
  } catch {
    setHealth("db-dot", "db-status-text", false, "Database unavailable");
  }
}

async function loadDashboard() {
  if (state.dashboardLoading) return;
  state.dashboardLoading = true;
  const refreshButton = $("#refresh-dashboard");
  refreshButton.disabled = true;
  refreshButton.classList.add("is-refreshing");
  try {
    const result = await apiRequest("/scans?limit=8&offset=0");
    const scans = result.scans || [];
    state.totalScans = result.total_scans || 0;
    const newScans = state.dashboardPrimed
      ? scans.filter((scan) => scan._id && !state.knownScanIds.has(String(scan._id)))
      : [];
    const externallyCreated = newScans.filter((scan) => String(scan._id) !== String(state.suppressedScanId));
    state.newScanIds = new Set(newScans.map((scan) => String(scan._id)));
    state.knownScanIds = new Set([...state.knownScanIds, ...scans.filter((scan) => scan._id).map((scan) => String(scan._id))]);
    state.dashboardPrimed = true;
    state.recentScans = scans;
    renderStats(state.recentScans, state.totalScans);
    renderRecent(state.recentScans);
    renderLiveFlow(state.recentScans, state.totalScans);
    if (externallyCreated.length) {
      const newest = externallyCreated[0];
      const extra = externallyCreated.length > 1 ? ` (+${externallyCreated.length - 1} more)` : "";
      showToast(`New assessment saved for ${newest.target || "a lab target"}${extra}`, "live");
    }
    if (newScans.length) {
      window.setTimeout(() => {
        newScans.forEach((scan) => state.newScanIds.delete(String(scan._id)));
        $$(".recent-item.is-new").forEach((item) => item.classList.remove("is-new"));
        renderLiveFlow(state.recentScans, state.totalScans);
      }, 2400);
    }
    state.suppressedScanId = null;
    $("#last-updated").textContent = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date());
    state.apiConnected = true;
    document.body.classList.add("api-live");
    renderLiveIndicator();
  } catch (error) {
    state.apiConnected = false;
    document.body.classList.remove("api-live");
    renderLiveIndicator();
    if (!state.recentScans.length) {
      $("#recent-scans").innerHTML = `<div class="error-banner">Could not load scan history. ${escapeHtml(explainApiError(error))}</div>`;
      renderStats([], 0);
    }
  } finally {
    state.dashboardLoading = false;
    refreshButton.disabled = false;
    refreshButton.classList.remove("is-refreshing");
    scheduleDashboardRefresh();
    if (state.pendingLiveRefresh) {
      state.pendingLiveRefresh = false;
      window.setTimeout(loadDashboard, 0);
    }
  }
}

function scheduleDashboardRefresh() {
  window.clearTimeout(state.dashboardRefreshTimer);
  state.nextRefreshAt = Date.now() + DASHBOARD_REFRESH_MS;
  state.dashboardRefreshTimer = window.setTimeout(() => {
    if (state.currentView === "dashboard" && document.visibilityState === "visible") loadDashboard();
    else scheduleDashboardRefresh();
  }, DASHBOARD_REFRESH_MS);
}

function updateRefreshCountdown() {
  const countdown = $("#refresh-countdown");
  if (!countdown) return;
  const seconds = Math.max(0, Math.ceil((state.nextRefreshAt - Date.now()) / 1000));
  countdown.textContent = `${seconds}s`;
}

function connectLiveFeed() {
  if (!("EventSource" in window)) return;
  let feed;
  try {
    feed = new EventSource(apiUrl("/events/scans"));
  } catch {
    state.liveFeedConnected = false;
    renderLiveIndicator();
    return;
  }

  feed.onopen = () => {
    state.liveFeedConnected = true;
    renderLiveIndicator();
  };
  feed.addEventListener("connected", () => {
    state.liveFeedConnected = true;
    renderLiveIndicator();
  });
  feed.addEventListener("scan_saved", (event) => {
    let scan;
    try { scan = JSON.parse(event.data); } catch { return; }
    if (!scan.scan_id || state.knownScanIds.has(String(scan.scan_id))) return;
    if (state.currentView === "history") loadHistory(true);
    if (state.dashboardLoading) state.pendingLiveRefresh = true;
    else loadDashboard();
  });
  feed.addEventListener("backend_status", (event) => {
    let status;
    try { status = JSON.parse(event.data); } catch { return; }
    if (status.database === "offline") setHealth("db-dot", "db-status-text", false, "Database unavailable");
    if (status.database === "connected") setHealth("db-dot", "db-status-text", true, "Database online");
  });
  feed.onerror = () => {
    state.liveFeedConnected = false;
    renderLiveIndicator();
  };
}

async function submitScan(event) {
  event.preventDefault();
  const target = $("#target-input").value.trim();
  const button = $("#scan-button");
  const feedback = $("#scan-feedback");
  button.disabled = true;
  $(".button-label", button).textContent = "Scanning…";
  feedback.classList.remove("is-error");
  feedback.textContent = "Nmap service detection and CVE assessment are running. This may take a few minutes.";

  try {
    const result = await apiRequest("/scan", {
      method: "POST",
      body: JSON.stringify({ target }),
      signal: AbortSignal.timeout(360_000),
    });
    state.suppressedScanId = result.scan_id;
    state.selectedScan = { ...result.results, _id: result.scan_id };
    state.findingCategory = "verification_required";
    state.findingSearch = "";
    state.findingSeverity = "all";
    state.findingSort = "score-desc";
    renderScanResult(state.selectedScan);
    setView("results");
    await loadDashboard();
    await loadHealth();
  } catch (error) {
    feedback.classList.add("is-error");
    feedback.textContent = error.name === "TimeoutError"
      ? "The request timed out while waiting for the scanner. Check the API before retrying."
      : explainApiError(error);
  } finally {
    button.disabled = false;
    $(".button-label", button).textContent = "Start scan";
  }
}

async function loadHistory(resetOffset = false) {
  if (resetOffset) state.history.offset = 0;
  state.history.target = $("#history-target-filter").value.trim();
  state.history.status = $("#history-status-filter").value;

  const params = new URLSearchParams({ limit: String(state.history.limit), offset: String(state.history.offset) });
  if (state.history.target) params.set("target", state.history.target);
  if (state.history.status) params.set("status", state.history.status);
  $("#history-body").innerHTML = '<tr><td colspan="7"><div class="loading-row"><span class="spinner"></span>Loading scan history…</div></td></tr>';

  try {
    const result = await apiRequest(`/scans?${params}`);
    state.history.total = result.total_scans || 0;
    renderHistoryRows(result.scans || []);
    updatePagination(result.scans?.length || 0);
  } catch (error) {
    $("#history-body").innerHTML = `<tr><td colspan="7"><div class="error-banner">${escapeHtml(error.message)}</div></td></tr>`;
    state.history.total = 0;
    updatePagination(0);
  }
}

function renderHistoryRows(scans) {
  $("#history-total").textContent = `${state.history.total.toLocaleString()} scan${state.history.total === 1 ? "" : "s"}`;
  if (!scans.length) {
    $("#history-body").innerHTML = '<tr><td colspan="7"><div class="empty-note">No scans match these filters.</div></td></tr>';
    return;
  }
  $("#history-body").innerHTML = scans.map((scan) => {
    const risk = scan.risk_assessment || {};
    const portCount = Array.isArray(scan.ports) ? scan.ports.length : 0;
    return `<tr>
      <td><span class="table-target">${escapeHtml(scan.target || "Unknown")}</span></td>
      <td><span class="table-host">${escapeHtml(scan.hostname || "—")}</span></td>
      <td><span class="table-date">${escapeHtml(formatDate(scan.created_at))}</span></td>
      <td>${portCount}</td>
      <td>${severityBadge(risk.overall_severity || "UNKNOWN")} <span class="table-risk">${escapeHtml(risk.overall_risk_score ?? "—")}</span></td>
      <td>${scanStatusBadge(scan.status)}</td>
      <td><div class="row-actions"><button class="row-action" type="button" data-open-scan="${escapeHtml(scan._id)}">Details</button><a class="row-action" href="${escapeHtml(apiUrl(`/scans/${encodeURIComponent(scan._id)}/report`))}" download>PDF</a></div></td>
    </tr>`;
  }).join("");
}

function updatePagination(currentCount) {
  const start = state.history.total === 0 ? 0 : state.history.offset + 1;
  const end = Math.min(state.history.offset + currentCount, state.history.total);
  $("#pagination-summary").textContent = `Showing ${start}–${end} of ${state.history.total}`;
  $("#page-previous").disabled = state.history.offset <= 0;
  $("#page-next").disabled = state.history.offset + currentCount >= state.history.total;
}

async function openScan(scanId) {
  try {
    const scan = await apiRequest(`/scans/${encodeURIComponent(scanId)}`);
    state.selectedScan = scan;
    state.findingCategory = "verification_required";
    state.findingSearch = "";
    state.findingSeverity = "all";
    state.findingSort = "score-desc";
    renderScanResult(scan);
    setView("results");
  } catch (error) {
    showToast(`Could not open scan: ${error.message}`);
  }
}

const CATEGORIES = [
  ["verification_required", "Verification required"],
  ["potential_matches", "Potential matches"],
  ["needs_review", "Needs review"],
  ["confirmed_vulnerabilities", "Confirmed"],
];

function collectFindings(scan, category) {
  const findings = [];
  (scan.vulnerability_assessments || []).forEach((assessment) => {
    (assessment[category] || []).forEach((cve) => findings.push({ ...cve, assessment }));
  });
  return findings;
}

function renderScanResult(scan) {
  const risk = scan.risk_assessment || {};
  const target = scan.target || "Unknown target";
  const scanId = scan._id || scan.scan_id || "Not saved";
  const portCount = Array.isArray(scan.ports) ? scan.ports.length : 0;
  $("#results-title").textContent = `Assessment · ${target}`;
  $("#results-subtitle").textContent = `Scan ${scanId} · ${formatDate(scan.created_at || scan.scan_ended_at)} · ${portCount} detected service${portCount === 1 ? "" : "s"}`;
  $("#download-report").href = apiUrl(`/scans/${encodeURIComponent(scanId)}/report`);
  $("#download-report").hidden = !scan._id && !scan.scan_id;

  const severity = risk.overall_severity || "UNKNOWN";
  const summary = `<div class="result-summary-grid">
    <article class="result-summary-card"><span>Overall severity</span><strong>${severityBadge(severity)}</strong><small>Highest CVSS ${escapeHtml(risk.overall_risk_score ?? "Not available")}</small></article>
    <article class="result-summary-card"><span>Potential CVE matches</span><strong>${Number(risk.total_potential_matches || 0).toLocaleString()}</strong><small>Preliminary applicability results</small></article>
    <article class="result-summary-card"><span>Verification required</span><strong>${Number(risk.total_verification_required || 0).toLocaleString()}</strong><small>Needs technical validation</small></article>
    <article class="result-summary-card"><span>Confirmed vulnerabilities</span><strong>${Number(risk.total_confirmed_vulnerabilities || 0).toLocaleString()}</strong><small>Separate verification evidence</small></article>
  </div>`;
  $("#result-content").innerHTML = `${summary}<div class="result-layout">
    <article class="panel result-panel"><div class="result-panel-head"><div><h2>Vulnerability findings</h2><p>Version and CPE matches are preliminary.</p></div>${severityBadge(severity)}</div>
      <div id="finding-tabs" class="finding-tabs"></div>
      <div class="finding-controls"><input class="finding-search" id="finding-search" type="search" placeholder="Search CVE, product, or description" aria-label="Search findings" /><label class="sr-only" for="finding-severity-filter">Filter by severity</label><select class="finding-select" id="finding-severity-filter"><option value="all">All severities</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option><option value="NONE">None</option><option value="UNKNOWN">Unknown</option></select><label class="sr-only" for="finding-sort">Sort findings</label><select class="finding-select" id="finding-sort"><option value="score-desc">Highest CVSS first</option><option value="score-asc">Lowest CVSS first</option><option value="cve">CVE ID A-Z</option></select></div>
      <div class="findings-table-wrap"><table class="data-table findings-table"><thead><tr><th>Port</th><th>Product</th><th>Version</th><th>CVE</th><th>CVSS</th><th>Severity</th><th>Description</th></tr></thead><tbody id="finding-body"></tbody></table></div>
      <p class="assessment-note">${escapeHtml(risk.assessment_note || "Potential matches do not prove exploitability. Findings need further technical verification.")}</p>
    </article>
    <article class="panel result-panel"><div class="result-panel-head"><div><h2>Detected services</h2><p>Services identified by Nmap and the risk summary.</p></div><span class="mini-badge">${portCount} PORTS</span></div><div id="service-list" class="service-list"></div></article>
  </div>`;
  $("#finding-search").value = state.findingSearch;
  $("#finding-severity-filter").value = state.findingSeverity;
  $("#finding-sort").value = state.findingSort;
  renderFindingTabs(scan);
  renderFindingRows(scan);
  renderServiceCards(scan);
  initTiltEffects();
}

function renderFindingTabs(scan) {
  const tabs = $("#finding-tabs");
  tabs.innerHTML = CATEGORIES.map(([key, label]) => {
    const count = collectFindings(scan, key).length;
    return `<button class="finding-tab ${state.findingCategory === key ? "is-active" : ""}" type="button" data-finding-category="${key}">${label}<span class="finding-tab-count">${count}</span></button>`;
  }).join("");
}

function renderFindingRows(scan) {
  const body = $("#finding-body");
  const all = collectFindings(scan, state.findingCategory);
  const query = state.findingSearch.toLowerCase();
  const findings = all.filter((cve) => [
    cve.cve_id, cve.description, cve.assessment.product, cve.assessment.version,
  ].join(" ").toLowerCase().includes(query)
    && (state.findingSeverity === "all" || severityFromScore(cve.cvss_score) === state.findingSeverity));

  findings.sort((left, right) => {
    if (state.findingSort === "cve") {
      return String(left.cve_id || "").localeCompare(String(right.cve_id || ""));
    }
    const leftScore = left.cvss_score === null || left.cvss_score === undefined ? -1 : Number(left.cvss_score);
    const rightScore = right.cvss_score === null || right.cvss_score === undefined ? -1 : Number(right.cvss_score);
    return state.findingSort === "score-asc" ? leftScore - rightScore : rightScore - leftScore;
  });

  if (!findings.length) {
    const categoryName = CATEGORIES.find(([key]) => key === state.findingCategory)?.[1] || "Findings";
    body.innerHTML = `<tr><td colspan="7"><div class="no-services">${all.length ? "No findings match your search." : `No ${escapeHtml(categoryName.toLowerCase())} for this scan.`}</div></td></tr>`;
    return;
  }

  body.innerHTML = findings.map((cve) => {
    const score = cve.cvss_score;
    const severity = severityFromScore(score);
    const cveId = String(cve.cve_id || "Unknown CVE");
    const cveLink = /^CVE-\d{4}-\d+$/i.test(cveId)
      ? `<a class="cve-link" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}" target="_blank" rel="noreferrer">${escapeHtml(cveId)} ↗</a>`
      : `<span class="cve-link">${escapeHtml(cveId)}</span>`;
    return `<tr><td>${escapeHtml(cve.assessment.port ?? "—")}</td><td>${escapeHtml(cve.assessment.product || "Unknown")}</td><td>${escapeHtml(cve.assessment.version || "Unknown")}</td><td>${cveLink}</td><td>${escapeHtml(score ?? "—")}</td><td>${severityBadge(severity)}</td><td><div class="finding-description">${escapeHtml(cve.description || "No description available.")}</div></td></tr>`;
  }).join("");
}

function renderServiceCards(scan) {
  const summaries = scan.risk_assessment?.service_results || [];
  const portList = scan.ports || [];
  const list = $("#service-list");
  if (!portList.length) {
    list.innerHTML = '<div class="no-services">No open services were detected.</div>';
    return;
  }

  list.innerHTML = portList.map((port) => {
    const summary = summaries.find((item) => item.port === port.port) || {};
    return `<div class="service-card"><div class="service-card-top"><div><strong>${escapeHtml(port.product || port.service || "Unknown service")}</strong><small>${escapeHtml(port.protocol || "tcp").toUpperCase()} / ${escapeHtml(port.port)} · ${escapeHtml(port.version || "Version not detected")}</small></div>${severityBadge(summary.risk_severity || "UNKNOWN")}</div><div class="service-stat-row"><span class="service-stat">${Number(summary.potential_matches || 0)} potential</span><span class="service-stat">${Number(summary.needs_review || 0)} review</span><span class="service-stat">${Number(summary.verification_required || 0)} to verify</span></div></div>`;
  }).join("");
}

document.addEventListener("click", (event) => {
  const viewControl = event.target.closest("[data-view]");
  if (viewControl) {
    const view = viewControl.dataset.view;
    if (view) {
      setView(view);
      if (view === "history") loadHistory();
    }
  }

  const openControl = event.target.closest("[data-open-scan]");
  if (openControl) openScan(openControl.dataset.openScan);

  const tab = event.target.closest("[data-finding-category]");
  if (tab && state.selectedScan) {
    state.findingCategory = tab.dataset.findingCategory;
    renderFindingTabs(state.selectedScan);
    renderFindingRows(state.selectedScan);
  }
});

$("#scan-form").addEventListener("submit", submitScan);
$("#refresh-dashboard").addEventListener("click", () => {
  loadDashboard();
  loadHealth();
});
$("#history-filter-form").addEventListener("submit", (event) => {
  event.preventDefault();
  loadHistory(true);
});
$("#page-previous").addEventListener("click", () => {
  state.history.offset = Math.max(0, state.history.offset - state.history.limit);
  loadHistory();
});
$("#page-next").addEventListener("click", () => {
  state.history.offset += state.history.limit;
  loadHistory();
});
document.addEventListener("input", (event) => {
  if (event.target.id === "finding-search") {
    state.findingSearch = event.target.value;
    if (state.selectedScan) renderFindingRows(state.selectedScan);
  }
});
document.addEventListener("change", (event) => {
  if (event.target.id === "finding-severity-filter") {
    state.findingSeverity = event.target.value;
    if (state.selectedScan) renderFindingRows(state.selectedScan);
  }
  if (event.target.id === "finding-sort") {
    state.findingSort = event.target.value;
    if (state.selectedScan) renderFindingRows(state.selectedScan);
  }
});

const tiltedCards = new WeakSet();

function initTiltEffects() {
  const canTilt = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!canTilt || reducedMotion) return;

  document.querySelectorAll(".scan-hero, .scope-card, .stat-card, .result-summary-card").forEach((card) => {
    if (tiltedCards.has(card)) return;
    tiltedCards.add(card);
    card.classList.add("tilt-card");

    card.addEventListener("pointermove", (event) => {
      const bounds = card.getBoundingClientRect();
      const x = (event.clientX - bounds.left) / bounds.width;
      const y = (event.clientY - bounds.top) / bounds.height;
      const tiltX = (x - 0.5) * 18;
      const tiltY = (0.5 - y) * 14;
      const depth = 18 + Math.min(1, Math.hypot(x - 0.5, y - 0.5) * 2) * 12;
      card.style.setProperty("--tilt-x", `${tiltX.toFixed(2)}deg`);
      card.style.setProperty("--tilt-y", `${tiltY.toFixed(2)}deg`);
      card.style.setProperty("--mouse-depth", `${depth.toFixed(1)}px`);
      card.style.setProperty("--pointer-x", `${(x * 100).toFixed(1)}%`);
      card.style.setProperty("--pointer-y", `${(y * 100).toFixed(1)}%`);
    });

    card.addEventListener("pointerleave", () => {
      card.style.setProperty("--tilt-x", "0deg");
      card.style.setProperty("--tilt-y", "0deg");
      card.style.removeProperty("--mouse-depth");
    });
  });
}

$("#today-label").textContent = new Intl.DateTimeFormat(undefined, { weekday: "short", month: "short", day: "numeric" }).format(new Date());
initTiltEffects();
activateLiveRoundedSurfaces();
new MutationObserver((changes) => changes.forEach((change) => change.addedNodes.forEach((node) => {
  if (node instanceof Element) activateLiveRoundedSurfaces(node);
}))).observe(document.body, { childList: true, subtree: true });
connectLiveFeed();
loadHealth();
loadDashboard();
window.setInterval(loadHealth, 30_000);
window.setInterval(updateRefreshCountdown, 1000);
window.addEventListener("offline", () => {
  setHealth("api-dot", "api-status-text", false, "Device offline");
});
window.addEventListener("online", () => {
  state.apiConnected = false;
  renderLiveIndicator();
  loadHealth();
  if (state.currentView === "dashboard") loadDashboard();
});
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && state.currentView === "dashboard" && Date.now() >= state.nextRefreshAt) loadDashboard();
});
