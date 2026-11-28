import { health } from "../lib/api.js";
import { clear, el } from "../lib/dom.js";
import { INSTALLED_KEY, loadInstalled, refreshInstalled } from "../lib/installed.js";
import { showBackendStatus } from "../lib/status.js";

const SOURCE_LABELS = { webstore: "Web Store", unpacked: "Unpacked", other: "Other source" };
const listNode = document.getElementById("extension-list");
const summaryNode = document.getElementById("extension-summary");
const syncNode = document.getElementById("sync-status");

function render(record) {
  clear(listNode);
  clear(syncNode);
  if (!record) {
    summaryNode.textContent = "Reading your extensions…";
    return;
  }
  const { extensions, sync } = record;
  const auditable = extensions.filter((e) => e.auditable).length;
  summaryNode.textContent = extensions.length === 0
    ? "No other extensions are installed."
    : `${extensions.length} extension${extensions.length === 1 ? "" : "s"} installed · ` +
      `${auditable} can be audited · ${extensions.length - auditable} cannot`;
  if (sync && !sync.ok) {
    syncNode.append(el("p", { className: "notice" },
      "The backend's watchlist could not be updated: ", sync.error, " It will be retried automatically."));
  }
  listNode.append(...extensions.map(row));
}

function row(ext) {
  const icon = el("img", { className: "ext-icon", alt: "", width: 32, height: 32 });
  icon.addEventListener("error", () => icon.classList.add("missing"), { once: true });
  if (ext.iconUrl) icon.src = ext.iconUrl;
  else icon.classList.add("missing");

  const tags = [
    el("span", { className: `tag source-${ext.source}` }, SOURCE_LABELS[ext.source]),
    !ext.enabled && el("span", { className: "tag" }, "Disabled"),
  ];
  return el("li", { className: `ext-row${ext.enabled ? "" : " disabled"}`, dataset: { id: ext.id } },
    icon,
    el("div", { className: "ext-main" },
      el("div", { className: "ext-title" }, el("span", { className: "ext-name" }, ext.name),
        el("span", { className: "muted ext-version" }, `v${ext.version}`), ...tags),
      ext.note && el("p", { className: "muted ext-note" }, ext.note)),
    el("div", { className: "ext-risk muted" }, ext.auditable ? "Not scanned yet" : "—"));
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[INSTALLED_KEY]) render(changes[INSTALLED_KEY].newValue);
});

showBackendStatus(document.getElementById("backend-status"), health);
render(await loadInstalled());
refreshInstalled().catch((err) => {
  summaryNode.textContent = `Could not read your extensions: ${err.message}`;
});
