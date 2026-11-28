// Client for the ExtSentinel backend. The only module that talks to the network.
// Every call either returns parsed JSON or throws an ApiError with a message
// that can be shown to the user as it is.

import { REQUEST_TIMEOUT_MS } from "./config.js";
import { loadSettings } from "./settings.js";

export class ApiError extends Error {
  constructor(message, { status = null, offline = false } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status; // HTTP status, or null when no answer arrived
    this.offline = offline; // true when the backend could not be reached at all
  }
}

export async function request(path, { method = "GET", body, baseUrl, timeoutMs = REQUEST_TIMEOUT_MS } = {}) {
  baseUrl ??= (await loadSettings()).backendUrl;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetch(baseUrl + path, {
      method,
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
  } catch (err) {
    const reason = err?.name === "AbortError" ? "did not answer in time" : "is not reachable";
    throw new ApiError(`The ExtSentinel backend ${reason} (${baseUrl}). Is it running?`, { offline: true });
  } finally {
    clearTimeout(timer);
  }

  let data = null;
  try {
    data = response.status === 204 ? null : await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    const detail = typeof data?.detail === "string" ? data.detail : `HTTP ${response.status}`;
    throw new ApiError(detail, { status: response.status });
  }
  return data;
}

/** Backend and risk-engine versions plus scheduler status. */
export function health(options) {
  return request("/api/risk/health", options);
}

/** Start a background scan; returns the job at once (status "queued"/"running"). */
export function startScan(extensionIds, force = false, options) {
  return request("/api/scans", { ...options, method: "POST", body: { extension_ids: extensionIds, force } });
}

/** Progress of a background scan job. 404 if the backend no longer knows it (e.g. it restarted). */
export function getScan(jobId, options) {
  return request(`/api/scans/${encodeURIComponent(jobId)}`, options);
}

/**
 * Full scored report of one extension. May wait for an analysis (minutes for very large
 * extensions the first time), so the timeout is long. force: re-score instead of reusing.
 */
export function getScored(extensionId, { force = false, ...options } = {}) {
  return request(`/api/extensions/${encodeURIComponent(extensionId)}/scored?force=${force}`,
    { timeoutMs: 15 * 60 * 1000, ...options });
}

/** What changed between the latest audited version and the one before it (404 if only one). */
export function getDiff(extensionId, options) {
  return request(`/api/extensions/${encodeURIComponent(extensionId)}/diff`, { timeoutMs: 5 * 60 * 1000, ...options });
}

/** Alerts raised by the backend (riskier update, removal from the Web Store), oldest first. */
export function getAlerts(since, options) {
  const query = since ? `?since=${encodeURIComponent(since)}` : "";
  return request(`/api/alerts${query}`, options);
}

/** Make the backend's watchlist exactly these extension IDs (the auditable installed ones). */
export function syncWatchlist(extensionIds, options) {
  return request("/api/watchlist", { ...options, method: "PUT", body: { extension_ids: extensionIds } });
}
