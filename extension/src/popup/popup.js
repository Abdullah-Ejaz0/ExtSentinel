import { health } from "../lib/api.js";
import { showBackendStatus } from "../lib/status.js";

document.getElementById("open-dashboard").addEventListener("click", async () => {
  await chrome.tabs.create({ url: chrome.runtime.getURL("src/dashboard/dashboard.html") });
  window.close();
});

showBackendStatus(document.getElementById("backend-status"), health);
