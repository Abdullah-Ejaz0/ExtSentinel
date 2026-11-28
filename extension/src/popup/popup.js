import { health } from "../lib/api.js";
import { loadInstalled, refreshInstalled } from "../lib/installed.js";
import { showBackendStatus } from "../lib/status.js";

const countNode = document.getElementById("extension-count");

document.getElementById("open-dashboard").addEventListener("click", async () => {
  await chrome.tabs.create({ url: chrome.runtime.getURL("src/dashboard/dashboard.html") });
  window.close();
});

function showCount(record) {
  if (!record) return;
  const total = record.extensions.length;
  const auditable = record.extensions.filter((e) => e.auditable).length;
  countNode.textContent = `${total} extension${total === 1 ? "" : "s"} installed, ${auditable} from the Web Store`;
}

showBackendStatus(document.getElementById("backend-status"), health);
showCount(await loadInstalled());
refreshInstalled().then(showCount).catch((err) => { countNode.textContent = err.message; });
