// Background service worker. Chrome starts it on demand and stops it when idle,
// so it keeps no state in variables: everything lasting goes to chrome.storage.
// Listeners are registered at the top level, as Manifest V3 requires.

import { ALERT_ALARM, ALERT_CHECK_MINUTES, checkAlerts, markRead, parseNotificationId } from "./lib/alerts.js";
import { reportUrl } from "./lib/badge.js";
import { loadInstalled, refreshInstalled } from "./lib/installed.js";
import { loadResults, POLL_ALARM, pollScan, requestScan, SCAN_KEY, scanMissing, startPending } from "./lib/scans.js";
import { loadSettings } from "./lib/settings.js";

const log = (what) => (err) => console.error(`${what} failed:`, err?.message ?? err);

async function refresh(reason, changed = null) {
  try {
    const { extensions } = await refreshInstalled();
    if (!(await loadSettings()).autoScan) return;
    // An extension we already scored was updated: scan it now, the update may have made it riskier.
    const updated = changed && extensions.find((e) => e.id === changed.id && e.auditable);
    if (updated && (await loadResults())[updated.id]) await requestScan([updated.id], { force: true });
    await scanMissing(extensions); // new extensions get a score without waiting for the user
  } catch (err) {
    log(`refresh after "${reason}"`)(err);
  }
}

async function collectAlerts() {
  const installed = await loadInstalled();
  const ids = installed ? new Set(installed.extensions.map((e) => e.id)) : null;
  await checkAlerts({ installedIds: ids });
}

function ensureAlarm() {
  chrome.alarms.create(ALERT_ALARM, { periodInMinutes: ALERT_CHECK_MINUTES });
}

chrome.runtime.onInstalled.addListener(({ reason }) => {
  console.info(`ExtSentinel ${chrome.runtime.getManifest().version} ${reason}`);
  ensureAlarm();
  refresh("ExtSentinel installed or updated").then(() => collectAlerts()).catch(log("first alert check"));
});
chrome.runtime.onStartup.addListener(() => {
  ensureAlarm();
  refresh("browser started").then(() => collectAlerts()).catch(log("alert check at startup"));
});

// Any change to the set of installed extensions updates the list and the backend's watchlist.
chrome.management.onInstalled.addListener((info) => refresh("extension installed or updated", info));
chrome.management.onUninstalled.addListener(() => refresh("extension removed"));
chrome.management.onEnabled.addListener(() => refresh("extension enabled"));
chrome.management.onDisabled.addListener(() => refresh("extension disabled"));

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === POLL_ALARM) pollScan().catch(log("polling the scan"));
  if (alarm.name === ALERT_ALARM) collectAlerts().catch(log("checking alerts"));
});

// When a scan ends (whoever was following it), collect its alerts and start any waiting scan.
chrome.storage.onChanged.addListener((changes, area) => {
  const change = area === "local" ? changes[SCAN_KEY] : null;
  if (change?.oldValue?.status === "running" && change.newValue?.status !== "running") {
    collectAlerts().catch(log("checking alerts after a scan")).finally(() => startPending().catch(log("starting the waiting scan")));
  }
});

chrome.notifications.onClicked.addListener(async (notificationId) => {
  const parsed = parseNotificationId(notificationId);
  if (!parsed) return;
  await markRead([parsed.alertId]);
  await chrome.tabs.create({ url: reportUrl(parsed.extensionId) });
  chrome.notifications.clear(notificationId);
});
