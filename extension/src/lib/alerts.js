// Alerts: collect them from the backend, keep them, notify the user, show the toolbar badge.
//
// Stored in chrome.storage.local under "alerts":
//   { lastSeen: <created_at of the newest alert fetched>, initialized: bool, items: [alert + {read, receivedAt}] }
// The first fetch only fills the list: old alerts are not pushed as a burst of notifications.

import * as defaultApi from "./api.js";
import { RESULTS_KEY, SCAN_KEY, PENDING_KEY } from "./scans.js";
import { loadSettings } from "./settings.js";

export const ALERTS_KEY = "alerts";
export const ALERT_ALARM = "alerts-check";
export const ALERT_CHECK_MINUTES = 30;
const MAX_ALERTS = 100;
const EMPTY = Object.freeze({ lastSeen: null, initialized: false, items: [] });

const chromeOr = (path) => path.split(".").reduce((o, k) => o?.[k], globalThis.chrome) ?? null;

export async function loadAlerts(storage = chromeOr("storage.local")) {
  return (await storage.get(ALERTS_KEY))[ALERTS_KEY] ?? { ...EMPTY, items: [] };
}

export const unreadCount = (state) => state.items.filter((a) => !a.read).length;

/**
 * Fetch new alerts, keep those about installed extensions, notify, update the badge.
 * @returns {Promise<object[]>} the alerts that are new this time
 */
export async function checkAlerts({
  api = defaultApi,
  storage = chromeOr("storage.local"),
  installedIds = null, // Set of installed extension IDs; null = keep all
  notify = showNotification,
  badge = chromeOr("action"),
  settings = null,
} = {}) {
  const state = await loadAlerts(storage);
  const fetched = await api.getAlerts(state.lastSeen);
  const known = new Set(state.items.map((a) => a.alert_id));
  const now = new Date().toISOString();
  const fresh = fetched
    .filter((a) => !known.has(a.alert_id) && (!installedIds || installedIds.has(a.extension_id)))
    .map((a) => ({ ...a, read: false, receivedAt: now }));

  const newest = fetched.reduce((max, a) => (a.created_at > max ? a.created_at : max), state.lastSeen ?? "");
  const next = {
    lastSeen: newest || state.lastSeen,
    initialized: true,
    items: [...fresh.reverse(), ...state.items].slice(0, MAX_ALERTS), // newest first
  };
  await storage.set({ [ALERTS_KEY]: next });

  const { notifications } = settings ?? (await loadSettings(storage));
  if (state.initialized && notifications) {
    for (const alert of fresh) await notify(alert);
  }
  await updateBadge(next, badge);
  return fresh;
}

/** Mark alerts as read: a list of alert IDs, or "all". */
export async function markRead(ids, { storage = chromeOr("storage.local"), badge = chromeOr("action") } = {}) {
  const state = await loadAlerts(storage);
  const wanted = ids === "all" ? null : new Set(ids);
  state.items = state.items.map((a) => (!wanted || wanted.has(a.alert_id) ? { ...a, read: true } : a));
  await storage.set({ [ALERTS_KEY]: state });
  await updateBadge(state, badge);
}

export async function updateBadge(state, badge = chromeOr("action")) {
  if (!badge) return;
  const unread = unreadCount(state);
  await badge.setBadgeText({ text: unread ? String(Math.min(unread, 99)) : "" });
  if (unread) await badge.setBadgeBackgroundColor({ color: "#b91c1c" });
}

/** Text of an alert as the user sees it (notification title and dashboard heading). */
export function alertTitle(alert) {
  if (alert.kind === "removed") return `${alert.name} was removed from the Chrome Web Store`;
  return `${alert.name} became riskier in version ${alert.to_version}`;
}

export const notificationId = (alert) => `alert:${alert.extension_id}:${alert.alert_id}`;

/** "alert:<extension id>:<alert id>" -> { extensionId, alertId } */
export function parseNotificationId(id) {
  const [prefix, extensionId, alertId] = String(id).split(":");
  return prefix === "alert" && extensionId && alertId ? { extensionId, alertId } : null;
}

async function showNotification(alert) {
  await chrome.notifications.create(notificationId(alert), {
    type: "basic",
    iconUrl: chrome.runtime.getURL("icons/icon128.png"),
    title: alertTitle(alert),
    message: alert.summary.slice(0, 3).join("\n"),
    priority: alert.level === "high" ? 2 : 0,
  });
}

/** Settings page: forget everything stored locally except the settings themselves. */
export async function clearLocalData(storage = chromeOr("storage.local")) {
  await storage.remove([RESULTS_KEY, SCAN_KEY, PENDING_KEY, ALERTS_KEY]);
  await updateBadge({ items: [] });
}
