// User settings, kept in chrome.storage.local. Outside Chrome (unit tests) the defaults apply.

import { DEFAULT_BACKEND_URL } from "./config.js";

export const SETTINGS_KEY = "settings";
export const DEFAULT_SETTINGS = Object.freeze({
  backendUrl: DEFAULT_BACKEND_URL,
  notifications: true, // show a Chrome notification for each new alert
  autoScan: true, // scan new and updated extensions without waiting for "Scan now"
});

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1"]);

const defaultStorage = () => globalThis.chrome?.storage?.local ?? null;

export async function loadSettings(storage = defaultStorage()) {
  if (!storage) return { ...DEFAULT_SETTINGS };
  const stored = (await storage.get(SETTINGS_KEY))[SETTINGS_KEY] ?? {};
  return { ...DEFAULT_SETTINGS, ...stored };
}

/** Validate and store some settings; returns the full settings. Throws with a user-facing message. */
export async function saveSettings(changes, storage = defaultStorage()) {
  const next = { ...(await loadSettings(storage)), ...changes };
  next.backendUrl = validateBackendUrl(next.backendUrl);
  next.notifications = Boolean(next.notifications);
  next.autoScan = Boolean(next.autoScan);
  await storage.set({ [SETTINGS_KEY]: next });
  return next;
}

/**
 * The backend must run on this computer: ExtSentinel sends it the list of installed
 * extensions, which should not leave the machine. Returns e.g. "http://localhost:8000".
 */
export function validateBackendUrl(raw) {
  let url;
  try {
    url = new URL(String(raw).trim());
  } catch {
    throw new Error("Enter an address such as http://localhost:8000");
  }
  if (url.protocol !== "http:") throw new Error("Use an http:// address (the backend runs on this computer).");
  if (!LOCAL_HOSTS.has(url.hostname)) {
    throw new Error("The backend must run on this computer (localhost or 127.0.0.1): it receives the list of your extensions.");
  }
  if (url.username || url.password || (url.pathname !== "/" && url.pathname !== "") || url.search || url.hash) {
    throw new Error("Enter only the address and port, for example http://localhost:8000");
  }
  return url.origin;
}
