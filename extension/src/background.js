// Background service worker. Chrome starts it on demand and stops it when idle,
// so it keeps no state in variables: everything lasting goes to chrome.storage.
// Listeners are registered at the top level, as Manifest V3 requires.

import { refreshInstalled } from "./lib/installed.js";
import { POLL_ALARM, pollScan, scanMissing } from "./lib/scans.js";

async function refresh(reason) {
  try {
    const { extensions } = await refreshInstalled();
    await scanMissing(extensions); // new extensions get a score without waiting for the user
  } catch (err) {
    console.error(`refresh after "${reason}" failed:`, err.message);
  }
}

chrome.runtime.onInstalled.addListener(({ reason }) => {
  console.info(`ExtSentinel ${chrome.runtime.getManifest().version} ${reason}`);
  refresh("ExtSentinel installed or updated");
});
chrome.runtime.onStartup.addListener(() => refresh("browser started"));

// Any change to the set of installed extensions updates the list and the backend's watchlist.
chrome.management.onInstalled.addListener(() => refresh("extension installed or updated"));
chrome.management.onUninstalled.addListener(() => refresh("extension removed"));
chrome.management.onEnabled.addListener(() => refresh("extension enabled"));
chrome.management.onDisabled.addListener(() => refresh("extension disabled"));

// Follow a running scan even when no ExtSentinel page is open.
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === POLL_ALARM) pollScan().catch((err) => console.error("polling the scan failed:", err.message));
});
