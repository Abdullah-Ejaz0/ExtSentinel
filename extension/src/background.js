// Background service worker. Chrome starts it on demand and stops it when idle,
// so it keeps no state in variables: everything lasting goes to chrome.storage.
// Listeners are registered at the top level, as Manifest V3 requires.

import { refreshInstalled } from "./lib/installed.js";

function refresh(reason) {
  refreshInstalled().catch((err) => console.error(`refreshing installed extensions (${reason}) failed:`, err));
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
