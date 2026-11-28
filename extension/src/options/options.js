// Settings page.

import { health } from "../lib/api.js";
import { clearLocalData } from "../lib/alerts.js";
import { loadSettings, saveSettings, validateBackendUrl } from "../lib/settings.js";

const $ = (id) => document.getElementById(id);
const url = $("backend-url");

function show(node, text, ok) {
  node.textContent = text;
  node.className = `small ${ok ? "ok" : "error"}`;
}

async function testConnection() {
  let baseUrl;
  try {
    baseUrl = validateBackendUrl(url.value);
  } catch (err) {
    show($("backend-result"), err.message, false);
    return;
  }
  show($("backend-result"), "Connecting…", true);
  try {
    const info = await health({ baseUrl, timeoutMs: 5000 });
    show($("backend-result"), `Connected: engine ${info.riskintel_version}, analyser ${info.analyzer_version}.`, true);
  } catch (err) {
    show($("backend-result"), err.message, false);
  }
}

$("test-connection").addEventListener("click", testConnection);

$("settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const saved = await saveSettings({
      backendUrl: url.value,
      notifications: $("notifications").checked,
      autoScan: $("auto-scan").checked,
    });
    url.value = saved.backendUrl;
    show($("save-result"), "Saved.", true);
  } catch (err) {
    show($("save-result"), err.message, false);
  }
});

$("clear-data").addEventListener("click", async () => {
  await clearLocalData();
  show($("clear-result"), "Deleted. Open the dashboard and scan to fill it again.", true);
});

const settings = await loadSettings();
url.value = settings.backendUrl;
$("notifications").checked = settings.notifications;
$("auto-scan").checked = settings.autoScan;
