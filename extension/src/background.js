// Background service worker. Chrome starts it on demand and stops it when idle,
// so it keeps no state in variables: everything lasting goes to chrome.storage.
// Later steps add: listing extensions, background scans, alarms and alerts.

chrome.runtime.onInstalled.addListener(({ reason }) => {
  console.info(`ExtSentinel ${chrome.runtime.getManifest().version} ${reason}`);
});
