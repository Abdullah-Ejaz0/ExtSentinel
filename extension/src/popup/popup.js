// Toolbar popup: a quick summary, the riskiest extensions, and a scan button.

import { health } from "../lib/api.js";
import { openPage, reportUrl, scoreBadge } from "../lib/badge.js";
import { clear, el } from "../lib/dom.js";
import { LEVEL_LABELS } from "../lib/format.js";
import { INSTALLED_KEY, loadInstalled, refreshInstalled } from "../lib/installed.js";
import { LEVELS, summarize } from "../lib/listing.js";
import { isRunning, loadResults, loadScan, pollScan, RESULTS_KEY, SCAN_KEY, startScan } from "../lib/scans.js";
import { showBackendStatus } from "../lib/status.js";

const POLL_MS = 1500;
const countNode = document.getElementById("extension-count");
const levelsNode = document.getElementById("level-counts");
const riskiestSection = document.getElementById("riskiest-section");
const riskiestNode = document.getElementById("riskiest");
const scanButton = document.getElementById("scan-now");
const scanStatusNode = document.getElementById("scan-status");

const state = { installed: null, results: {}, scan: null };
let pollTimer = null;

function render() {
  const extensions = state.installed?.extensions;
  if (!extensions) return;
  const s = summarize(extensions, state.results);
  const total = extensions.length;
  countNode.textContent = `${total} extension${total === 1 ? "" : "s"} installed, ${s.auditable} from the Web Store` +
    (s.unscanned ? ` · ${s.unscanned} not scanned yet` : "");

  clear(levelsNode).append(...LEVELS.map((level) =>
    el("li", { className: `level-${level}` }, el("strong", {}, String(s.counts[level])), el("span", {}, LEVEL_LABELS[level]))));

  clear(riskiestNode).append(...s.riskiest.map(({ ext, result }) => {
    const button = el("button", { className: "link-button", type: "button", title: result.reasons?.[0] ?? "" },
      el("span", { className: "ext-name" }, ext.name), scoreBadge(result.score, result.level));
    button.addEventListener("click", () => openPage(reportUrl(ext.id)).then(() => window.close()));
    return el("li", {}, button);
  }));
  riskiestSection.hidden = s.riskiest.length === 0;

  scanButton.disabled = isRunning(state.scan) || s.auditable === 0;
  scanButton.textContent = isRunning(state.scan) ? `Scanning ${state.scan.finished}/${state.scan.total}…` : "Scan now";
  scanStatusNode.textContent = isRunning(state.scan) && state.scan.lastError ? state.scan.lastError
    : state.scan?.status === "error" ? state.scan.error : "";
}

function followScan() {
  if (pollTimer || !isRunning(state.scan)) return;
  pollTimer = setInterval(async () => {
    try { state.scan = await pollScan(); } catch (err) { scanStatusNode.textContent = err.message; }
    if (!isRunning(state.scan)) { clearInterval(pollTimer); pollTimer = null; }
  }, POLL_MS);
}

scanButton.addEventListener("click", async () => {
  scanButton.disabled = true;
  const ids = state.installed.extensions.filter((e) => e.auditable).map((e) => e.id);
  try {
    state.scan = await startScan(ids, { force: true });
  } catch (err) {
    scanStatusNode.textContent = err.message;
  }
  render();
  followScan();
});

document.getElementById("open-dashboard").addEventListener("click", async () => {
  await openPage(chrome.runtime.getURL("src/dashboard/dashboard.html"));
  window.close();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes[INSTALLED_KEY]) state.installed = changes[INSTALLED_KEY].newValue;
  if (changes[RESULTS_KEY]) state.results = changes[RESULTS_KEY].newValue ?? {};
  if (changes[SCAN_KEY]) { state.scan = changes[SCAN_KEY].newValue; followScan(); }
  render();
});

showBackendStatus(document.getElementById("backend-status"), health);
[state.installed, state.results, state.scan] = await Promise.all([loadInstalled(), loadResults(), loadScan()]);
render();
followScan();
refreshInstalled().catch((err) => { countNode.textContent = err.message; });
