// Shared UI pieces: the score badge and links to an extension's report page.

import { el } from "./dom.js";
import { LEVEL_LABELS } from "./format.js";

export function scoreBadge(score, level, { large = false } = {}) {
  return el("span", { className: `badge level-${level}${large ? " large" : ""}`, title: `Risk score ${score} of 100` },
    el("strong", {}, String(score)), " ", LEVEL_LABELS[level] ?? level);
}

export function reportUrl(extensionId) {
  return chrome.runtime.getURL(`src/report/report.html?id=${encodeURIComponent(extensionId)}`);
}

/** Open (or focus) a page of this extension in a tab. */
export async function openPage(url) {
  await chrome.tabs.create({ url });
}
