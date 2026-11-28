// Background scans: start a scan job on the backend, follow its progress, keep the results.
//
// State lives in chrome.storage.local (the service worker can be stopped at any time):
//   scan:    the current or last job  {jobId, status, total, finished, items, startedAt, finishedAt, error, lastError}
//   results: latest result per extension  {[id]: {status, score, level, version, name, scannedAt, error, ...}}
//
// Progress is followed by whoever is awake: an open dashboard polls every ~1.5 s, and a
// chrome.alarms alarm polls every 30 s so a scan also finishes with no page open.
// pollScan() is idempotent, so both may run at once.

import * as defaultApi from "./api.js";

export const SCAN_KEY = "scan";
export const RESULTS_KEY = "results";
export const PENDING_KEY = "scanPending"; // {ids: [...], force: bool} waiting for the running scan to end
export const POLL_ALARM = "scan-poll";

const deps = (o = {}) => ({
  api: o.api ?? defaultApi,
  storage: o.storage ?? chrome.storage.local,
  alarms: o.alarms ?? chrome.alarms,
});

export async function loadScan(storage = chrome.storage.local) {
  return (await storage.get(SCAN_KEY))[SCAN_KEY] ?? null;
}

export async function loadResults(storage = chrome.storage.local) {
  return (await storage.get(RESULTS_KEY))[RESULTS_KEY] ?? {};
}

export const isRunning = (scan) => scan?.status === "running";

/**
 * Start scanning these extensions. If a scan is already running, it is returned instead
 * (one job at a time). Returns null when there is nothing to scan.
 */
export async function startScan(ids, options = {}) {
  const { api, storage, alarms } = deps(options);
  const current = await loadScan(storage);
  if (isRunning(current)) return current;
  if (!ids.length) return null;

  const job = await api.startScan(ids, Boolean(options.force));
  const scan = toScanState(job);
  await storage.set({ [SCAN_KEY]: scan });
  await mergeResults(job.items, storage);
  if (isRunning(scan)) await alarms.create(POLL_ALARM, { periodInMinutes: 0.5 });
  return scan;
}

/** Fetch the job's progress once and store it. Safe to call at any time. */
export async function pollScan(options = {}) {
  const { api, storage, alarms } = deps(options);
  const scan = await loadScan(storage);
  if (!isRunning(scan)) {
    await alarms.clear(POLL_ALARM);
    return scan;
  }
  let job;
  try {
    job = await api.getScan(scan.jobId);
  } catch (err) {
    if (err.status === 404) {
      const lost = { ...scan, status: "error", finishedAt: new Date().toISOString(),
        error: "The scan was interrupted because the backend restarted. Start it again." };
      await storage.set({ [SCAN_KEY]: lost });
      await alarms.clear(POLL_ALARM);
      return lost;
    }
    const waiting = { ...scan, lastError: err.message }; // e.g. backend offline: keep trying
    await storage.set({ [SCAN_KEY]: waiting });
    return waiting;
  }
  const next = toScanState(job, scan);
  await mergeResults(job.items, storage);
  await storage.set({ [SCAN_KEY]: next });
  if (!isRunning(next)) await alarms.clear(POLL_ALARM);
  return next;
}

/**
 * Like startScan, but if a scan is already running the IDs wait and are scanned right after it
 * (e.g. an extension updated while a full scan runs). Call startPending() when a scan ends.
 */
export async function requestScan(ids, options = {}) {
  const { storage } = deps(options);
  if (!ids.length) return null;
  if (isRunning(await loadScan(storage))) {
    const pending = (await storage.get(PENDING_KEY))[PENDING_KEY] ?? { ids: [], force: false };
    const next = { ids: [...new Set([...pending.ids, ...ids])], force: pending.force || Boolean(options.force) };
    await storage.set({ [PENDING_KEY]: next });
    return null;
  }
  return startScan(ids, options);
}

/** Start the waiting scan, if there is one and nothing is running. */
export async function startPending(options = {}) {
  const { storage } = deps(options);
  const pending = (await storage.get(PENDING_KEY))[PENDING_KEY];
  if (!pending?.ids.length || isRunning(await loadScan(storage))) return null;
  await storage.remove(PENDING_KEY);
  return startScan(pending.ids, { ...options, force: pending.force });
}

/** Start a scan of auditable extensions that have no result yet. */
export async function scanMissing(extensions, options = {}) {
  const storage = deps(options).storage;
  const results = await loadResults(storage);
  const missing = extensions.filter((e) => e.auditable && !results[e.id]).map((e) => e.id);
  return missing.length ? requestScan(missing, options) : null;
}

/** Keep the dashboard in step when a full report was fetched (e.g. "Re-scan" on the report page). */
export async function storeScored(scored, storage = chrome.storage.local) {
  const r = scored.report;
  const reasons = [...new Set(scored.breakdown.filter((i) => i.rule_id !== "SCORE_FLOOR").map((i) => i.title))].slice(0, 3);
  const results = await loadResults(storage);
  results[r.extension_id] = {
    status: "done", score: scored.score, level: scored.level, reasons, version: r.version, name: r.name,
    newVersion: false, alertId: null, scannedAt: scored.scored_at ?? new Date().toISOString(), error: null,
  };
  await storage.set({ [RESULTS_KEY]: results });
}

function toScanState(job, previous = null) {
  const done = job.status === "done";
  return {
    jobId: job.job_id,
    status: done ? "done" : "running",
    total: job.total,
    finished: job.finished,
    items: Object.fromEntries(job.items.map((i) => [i.extension_id, i.status])),
    startedAt: job.created_at,
    finishedAt: done ? previous?.finishedAt ?? new Date().toISOString() : null,
    error: null,
    lastError: null,
  };
}

/** Store finished items. A failed re-scan keeps the previous good score and only notes the error. */
async function mergeResults(items, storage) {
  const finished = items.filter((i) => i.status === "done" || i.status === "error");
  if (!finished.length) return;
  const results = await loadResults(storage);
  for (const item of finished) {
    const previous = results[item.extension_id];
    if (item.status === "done") {
      results[item.extension_id] = {
        status: "done",
        score: item.score,
        level: item.level,
        reasons: item.reasons ?? [],
        version: item.version,
        name: item.name,
        newVersion: item.new_version,
        alertId: item.alert_id,
        scannedAt: item.finished_at,
        error: null,
      };
    } else if (previous?.status === "done") {
      results[item.extension_id] = { ...previous, error: item.error, errorAt: item.finished_at };
    } else {
      results[item.extension_id] = { status: "error", error: item.error, scannedAt: item.finished_at };
    }
  }
  await storage.set({ [RESULTS_KEY]: results });
}
