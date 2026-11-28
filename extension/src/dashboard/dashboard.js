import { health } from "../lib/api.js";
import { clear, el } from "../lib/dom.js";
import { INSTALLED_KEY, loadInstalled, refreshInstalled } from "../lib/installed.js";
import { isRunning, loadResults, loadScan, pollScan, RESULTS_KEY, SCAN_KEY, startScan } from "../lib/scans.js";
import { showBackendStatus } from "../lib/status.js";
import { formatTime, LEVEL_LABELS } from "../lib/format.js";

const SOURCE_LABELS = { webstore: "Web Store", unpacked: "Unpacked", other: "Other source" };
const POLL_MS = 1500;

const listNode = document.getElementById("extension-list");
const summaryNode = document.getElementById("extension-summary");
const syncNode = document.getElementById("sync-status");
const scanButton = document.getElementById("scan-now");
const scanStatusNode = document.getElementById("scan-status");

const state = { installed: null, results: {}, scan: null };
let pollTimer = null;

// ------------------------------------------------------------------ rendering
function render() {
  renderScanBar();
  clear(listNode);
  clear(syncNode);
  const record = state.installed;
  if (!record) {
    summaryNode.textContent = "Reading your extensions…";
    return;
  }
  const { extensions, sync } = record;
  const auditable = extensions.filter((e) => e.auditable).length;
  summaryNode.textContent = extensions.length === 0
    ? "No other extensions are installed."
    : `${extensions.length} extension${extensions.length === 1 ? "" : "s"} installed · ` +
      `${auditable} can be audited · ${extensions.length - auditable} cannot`;
  if (sync && !sync.ok) {
    syncNode.append(el("p", { className: "notice" },
      "The backend's watchlist could not be updated: ", sync.error, " It will be retried automatically."));
  }
  listNode.append(...extensions.map(row));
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

function row(ext) {
  const icon = el("img", { className: "ext-icon", alt: "", width: 32, height: 32 });
  icon.addEventListener("error", () => icon.classList.add("missing"), { once: true });
  if (ext.iconUrl) icon.src = ext.iconUrl;
  else icon.classList.add("missing");

  const result = state.results[ext.id];
  const tags = [
    el("span", { className: `tag source-${ext.source}` }, SOURCE_LABELS[ext.source]),
    !ext.enabled && el("span", { className: "tag" }, "Disabled"),
  ];
  const notes = [
    ext.note,
    result?.status === "done" && result.version !== ext.version &&
      `The score is for version ${result.version}, the latest on the Web Store; you have ${ext.version}. ` +
      "Only the latest version can be downloaded for auditing; Chrome usually installs updates within a few hours.",
    result?.error && (result.status === "done" ? `Last re-scan failed: ${result.error}` : result.error),
  ].filter(Boolean);

  return el("li", { className: `ext-row${ext.enabled ? "" : " disabled"}`, dataset: { id: ext.id } },
    icon,
    el("div", { className: "ext-main" },
      el("div", { className: "ext-title" }, el("span", { className: "ext-name" }, ext.name),
        el("span", { className: "muted ext-version" }, `v${ext.version}`), ...tags),
      ...notes.map((n) => el("p", { className: "muted ext-note" }, n))),
    riskCell(ext, result));
}

function riskCell(ext, result) {
  if (!ext.auditable) return el("div", { className: "ext-risk muted" }, "—");
  const itemStatus = isRunning(state.scan) ? state.scan.items[ext.id] : null;
  if (itemStatus === "queued" || itemStatus === "running") {
    return el("div", { className: "ext-risk muted" }, itemStatus === "running" ? "Scanning…" : "Waiting…");
  }
  if (result?.status === "done") {
    return el("div", { className: "ext-risk" },
      el("span", { className: `badge level-${result.level}`, title: `Risk score ${result.score} of 100` },
        el("strong", {}, String(result.score)), " ", LEVEL_LABELS[result.level] ?? result.level));
  }
  if (result?.status === "error") return el("div", { className: "ext-risk muted" }, "Not scanned");
  return el("div", { className: "ext-risk muted" }, "Not scanned yet");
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
    try {
      state.scan = await pollScan();
    } catch (err) {
      scanStatusNode.textContent = err.message;
    }
    if (!isRunning(state.scan)) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }, POLL_MS);
}

// ------------------------------------------------------------------ wiring
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes[INSTALLED_KEY]) state.installed = changes[INSTALLED_KEY].newValue;
  if (changes[RESULTS_KEY]) state.results = changes[RESULTS_KEY].newValue ?? {};
  if (changes[SCAN_KEY]) {
    state.scan = changes[SCAN_KEY].newValue;
    followScan();
  }
  if (changes[INSTALLED_KEY] || changes[RESULTS_KEY] || changes[SCAN_KEY]) render();
});
scanButton.addEventListener("click", scanNow);

showBackendStatus(document.getElementById("backend-status"), health);
[state.installed, state.results, state.scan] = await Promise.all([loadInstalled(), loadResults(), loadScan()]);
render();
followScan();
refreshInstalled().catch((err) => {
  summaryNode.textContent = `Could not read your extensions: ${err.message}`;
});
