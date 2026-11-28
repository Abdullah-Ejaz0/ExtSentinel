// Dashboard: every installed extension with its risk, search/filter/sort, scanning.

import { health } from "../lib/api.js";
import { ALERTS_KEY, alertTitle, checkAlerts, loadAlerts, markRead } from "../lib/alerts.js";
import { openPage, reportUrl, scoreBadge } from "../lib/badge.js";
import { clear, el } from "../lib/dom.js";
import { formatTime, LEVEL_LABELS } from "../lib/format.js";
import { INSTALLED_KEY, loadInstalled, refreshInstalled } from "../lib/installed.js";
import { FILTERS, filterAndSort, LEVELS, SORTS, summarize, toRows } from "../lib/listing.js";
import { isRunning, loadResults, loadScan, pollScan, RESULTS_KEY, SCAN_KEY, startScan } from "../lib/scans.js";
import { showBackendStatus } from "../lib/status.js";

const SOURCE_LABELS = { webstore: "Web Store", unpacked: "Unpacked", other: "Other source" };
const POLL_MS = 1500;
const PREFS_KEY = "extsentinel.dashboard.prefs";

const $ = (id) => document.getElementById(id);
const listNode = $("extension-list");
const summaryNode = $("extension-summary");
const levelSummaryNode = $("level-summary");
const syncNode = $("sync-status");
const scanButton = $("scan-now");
const scanStatusNode = $("scan-status");

const state = { installed: null, results: {}, scan: null, alerts: null, prefs: loadPrefs() };
const MAX_EARLIER_ALERTS = 20;
let pollTimer = null;

// ------------------------------------------------------------------ preferences (per browser, best effort)
function loadPrefs() {
  const defaults = { filter: "all", sort: "risk", showDisabled: true };
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem(PREFS_KEY) ?? "{}") };
  } catch {
    return defaults;
  }
}

function savePrefs() {
  try {
    const { filter, sort, showDisabled } = state.prefs;
    localStorage.setItem(PREFS_KEY, JSON.stringify({ filter, sort, showDisabled }));
  } catch { /* storage unavailable: preferences just are not remembered */ }
}

// ------------------------------------------------------------------ rendering
function render() {
  renderScanBar();
  clear(syncNode);
  const record = state.installed;
  if (!record) {
    summaryNode.textContent = "Reading your extensions…";
    return;
  }
  const { extensions, sync } = record;
  const s = summarize(extensions, state.results);
  summaryNode.textContent = extensions.length === 0
    ? "No other extensions are installed."
    : `${extensions.length} extension${extensions.length === 1 ? "" : "s"} installed · ` +
      `${s.auditable} can be audited · ${extensions.length - s.auditable} cannot` +
      (s.unscanned ? ` · ${s.unscanned} not scanned yet` : "");
  clear(levelSummaryNode).append(...LEVELS.filter((l) => s.counts[l]).flatMap((l, i) => [
    i ? " · " : "", el("span", { className: `level-${l}` }, `${s.counts[l]} ${LEVEL_LABELS[l].toLowerCase()}`)]));

  if (sync && !sync.ok) {
    syncNode.append(el("p", { className: "notice" },
      "The backend's watchlist could not be updated: ", sync.error, " It will be retried automatically."));
  }
  const rows = filterAndSort(toRows(extensions, state.results), state.prefs);
  clear(listNode).append(...rows.map(row));
  $("empty-filter").hidden = rows.length > 0 || extensions.length === 0;
}

function renderScanBar() {
  const { scan } = state;
  scanButton.disabled = isRunning(scan) || !state.installed?.extensions.some((e) => e.auditable);
  if (isRunning(scan)) {
    scanButton.textContent = "Scanning…";
    scanStatusNode.textContent = `${scan.finished} of ${scan.total} done` +
      (scan.lastError ? ` · waiting for the backend: ${scan.lastError}` : "");
  } else {
    scanButton.textContent = "Scan now";
    scanStatusNode.textContent = scan?.status === "error" ? scan.error
      : scan?.finishedAt ? `Last scan ${formatTime(scan.finishedAt)}` : "";
  }
}

function row({ ext, result }) {
  const icon = el("img", { className: "ext-icon", alt: "", width: 32, height: 32 });
  icon.addEventListener("error", () => icon.classList.add("missing"), { once: true });
  if (ext.iconUrl) icon.src = ext.iconUrl;
  else icon.classList.add("missing");

  const tags = [
    el("span", { className: `tag source-${ext.source}` }, SOURCE_LABELS[ext.source]),
    !ext.enabled && el("span", { className: "tag" }, "Disabled"),
  ];
  const done = result?.status === "done";
  const notes = [
    ext.note,
    done && result.version !== ext.version &&
      `The score is for version ${result.version}, the latest on the Web Store; you have ${ext.version}. ` +
      "Only the latest version can be downloaded for auditing; Chrome usually installs updates within a few hours.",
    result?.error && (done ? `Last re-scan failed: ${result.error}` : result.error),
  ].filter(Boolean);

  const name = el("span", { className: "ext-name" }, ext.name);
  let title = name;
  if (done) { // only scanned extensions have a report to open
    title = el("button", { className: "link-button", type: "button", title: "Show the full report" }, name);
    title.addEventListener("click", () => openPage(reportUrl(ext.id)));
  }

  return el("li", { className: `ext-row${ext.enabled ? "" : " disabled"}`, dataset: { id: ext.id } },
    icon,
    el("div", { className: "ext-main" },
      el("div", { className: "ext-title" }, title, el("span", { className: "muted ext-version" }, `v${ext.version}`), ...tags),
      done && result.reasons?.length > 0 && el("ul", { className: "reasons" }, ...result.reasons.map((r) => el("li", {}, r))),
      ...notes.map((n) => el("p", { className: "muted ext-note" }, n))),
    riskCell(ext, result));
}

function riskCell(ext, result) {
  if (!ext.auditable) return el("div", { className: "ext-risk muted" }, "—");
  const itemStatus = isRunning(state.scan) ? state.scan.items[ext.id] : null;
  if (itemStatus === "queued" || itemStatus === "running") {
    return el("div", { className: "ext-risk muted" }, itemStatus === "running" ? "Scanning…" : "Waiting…");
  }
  if (result?.status === "done") return el("div", { className: "ext-risk" }, scoreBadge(result.score, result.level));
  if (result?.status === "error") return el("div", { className: "ext-risk muted" }, "Not scanned");
  return el("div", { className: "ext-risk muted" }, "Not scanned yet");
}

// ------------------------------------------------------------------ alerts
function renderAlerts() {
  const items = state.alerts?.items ?? [];
  const unread = items.filter((a) => !a.read);
  const earlier = items.filter((a) => a.read).slice(0, MAX_EARLIER_ALERTS);
  clear($("alert-list")).append(...unread.map(alertItem));
  clear($("earlier-list")).append(...earlier.map(alertItem));
  $("alerts-section").hidden = items.length === 0;
  $("alert-list").hidden = unread.length === 0;
  $("mark-all-read").hidden = unread.length === 0;
  $("earlier-alerts").hidden = earlier.length === 0;
  $("alerts-title").textContent = unread.length ? `Alerts (${unread.length} new)` : "Alerts";
}

function alertItem(alert) {
  const open = el("button", { className: "button", type: "button" }, "Open report");
  open.addEventListener("click", async () => {
    await markRead([alert.alert_id]);
    await openPage(reportUrl(alert.extension_id));
  });
  const dismiss = !alert.read && el("button", { className: "button", type: "button" }, "Dismiss");
  if (dismiss) dismiss.addEventListener("click", () => markRead([alert.alert_id]));
  return el("li", { className: `alert alert-${alert.level}${alert.read ? " read" : ""}`, dataset: { alert: alert.alert_id } },
    el("div", { className: "alert-head" },
      el("span", { className: "alert-title" }, alertTitle(alert)),
      el("span", { className: "muted small" }, formatTime(alert.created_at))),
    el("ul", {}, ...alert.summary.map((line) => el("li", {}, line))),
    el("div", { className: "alert-actions" }, alert.kind === "update" ? open : null, dismiss));
}

// ------------------------------------------------------------------ controls
function setupControls() {
  const filters = $("filters");
  for (const [key, { label }] of Object.entries(FILTERS)) {
    const b = el("button", { className: "chip", type: "button", "aria-pressed": String(state.prefs.filter === key), dataset: { filter: key } }, label);
    b.addEventListener("click", () => {
      state.prefs.filter = key;
      for (const other of filters.children) other.setAttribute("aria-pressed", String(other === b));
      savePrefs();
      render();
    });
    filters.append(b);
  }
  const sort = $("sort");
  for (const [key, { label }] of Object.entries(SORTS)) sort.append(el("option", { value: key }, label));
  sort.value = state.prefs.sort;
  sort.addEventListener("change", () => { state.prefs.sort = sort.value; savePrefs(); render(); });

  const disabled = $("show-disabled");
  disabled.checked = state.prefs.showDisabled;
  disabled.addEventListener("change", () => { state.prefs.showDisabled = disabled.checked; savePrefs(); render(); });

  $("search").addEventListener("input", (e) => { state.prefs.query = e.target.value; render(); });
  scanButton.addEventListener("click", scanNow);
  $("mark-all-read").addEventListener("click", () => markRead("all"));
  $("open-settings").addEventListener("click", () => chrome.runtime.openOptionsPage());
}

// ------------------------------------------------------------------ scanning
async function scanNow() {
  const ids = state.installed.extensions.filter((e) => e.auditable).map((e) => e.id);
  scanButton.disabled = true;
  try {
    // force: re-score now instead of reusing a recent score (unchanged packages are still not re-analysed)
    state.scan = await startScan(ids, { force: true });
  } catch (err) {
    scanStatusNode.textContent = err.message;
  }
  render();
  followScan();
}

function followScan() {
  if (pollTimer || !isRunning(state.scan)) return;
  pollTimer = setInterval(async () => {
    try { state.scan = await pollScan(); } catch (err) { scanStatusNode.textContent = err.message; }
    if (!isRunning(state.scan)) { clearInterval(pollTimer); pollTimer = null; }
  }, POLL_MS);
}

// ------------------------------------------------------------------ wiring
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes[INSTALLED_KEY]) state.installed = changes[INSTALLED_KEY].newValue;
  if (changes[RESULTS_KEY]) state.results = changes[RESULTS_KEY].newValue ?? {};
  if (changes[SCAN_KEY]) { state.scan = changes[SCAN_KEY].newValue; followScan(); }
  if (changes[ALERTS_KEY]) { state.alerts = changes[ALERTS_KEY].newValue; renderAlerts(); }
  if (changes[INSTALLED_KEY] || changes[RESULTS_KEY] || changes[SCAN_KEY]) render();
});

setupControls();
showBackendStatus($("backend-status"), health);
[state.installed, state.results, state.scan, state.alerts] =
  await Promise.all([loadInstalled(), loadResults(), loadScan(), loadAlerts()]);
render();
renderAlerts();
followScan();
refreshInstalled()
  .then(({ extensions }) => checkAlerts({ installedIds: new Set(extensions.map((e) => e.id)) }))
  .catch((err) => { summaryNode.textContent = `Could not read your extensions or alerts: ${err.message}`; });
