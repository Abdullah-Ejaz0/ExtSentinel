// Report page for one extension: report.html?id=<extension id>
//
// Everything shown here comes from the audited extension (names, findings, code
// snippets, URLs), so it is inserted as text only, and URLs are never made clickable.

import { getDiff, getScored, health } from "../lib/api.js";
import { scoreBadge } from "../lib/badge.js";
import { clear, el } from "../lib/dom.js";
import { formatTime } from "../lib/format.js";
import { loadInstalled } from "../lib/installed.js";
import { coverageText, dataWords, formatAge, groupFindings, sortDomains, splitEndpoints, TRUST_LABELS } from "../lib/report-view.js";
import { storeScored } from "../lib/scans.js";
import { showBackendStatus } from "../lib/status.js";

const MAX_LISTED_HOSTS = 100;
const $ = (id) => document.getElementById(id);
const extensionId = new URLSearchParams(location.search).get("id") ?? "";

// ------------------------------------------------------------------ overview and notices
function renderOverview(scored, installedExt, onRescan) {
  const r = scored.report;
  const icon = el("img", { alt: "", width: 48, height: 48 });
  icon.addEventListener("error", () => { icon.style.visibility = "hidden"; }, { once: true });
  if (installedExt?.iconUrl) icon.src = installedExt.iconUrl;
  else icon.style.visibility = "hidden";

  const rescan = el("button", { className: "button", type: "button" }, "Re-scan");
  rescan.addEventListener("click", () => onRescan(rescan));
  const versionNote = installedExt && installedExt.version !== r.version
    ? ` · you have ${installedExt.version}; only the latest Web Store version can be audited` : "";

  clear($("overview")).append(
    icon,
    el("div", {},
      el("h1", {}, r.name),
      el("p", { className: "muted" }, `Version ${r.version}${versionNote}`),
      el("p", { className: "muted small" },
        `Scored ${scored.scored_at ? formatTime(scored.scored_at) : ""} · extension ID `, el("code", {}, r.extension_id))),
    el("div", { className: "side" }, scoreBadge(scored.score, scored.level, { large: true }), rescan));
  document.title = `${r.name} · ExtSentinel report`;
}

function renderNotices(scored) {
  const blocks = [];
  if (scored.warnings?.length) {
    blocks.push(el("div", { className: "notice" }, el("strong", {}, "Keep in mind"),
      el("ul", {}, ...scored.warnings.map((w) => el("li", {}, w)))));
  }
  if (scored.reviewed?.length) {
    blocks.push(el("div", { className: "notice" }, el("strong", {}, "Corrected findings"),
      el("ul", {}, ...scored.reviewed.map((w) => el("li", {}, w)))));
  }
  clear($("notices")).append(...blocks);
  $("notices").hidden = blocks.length === 0;
}

// ------------------------------------------------------------------ why this score
function renderWhy(scored) {
  const node = clear($("why"));
  if (!scored.breakdown.length) {
    node.append(el("p", { className: "muted" }, "No finding adds to the score."));
    return;
  }
  const rows = scored.breakdown.map((item) => el("tr", {},
    el("td", { className: "points" }, `+${item.points.toFixed(1)}`),
    el("td", {}, item.title, el("span", { className: "calc" }, item.note))));
  const capped = scored.raw_points > 100;
  node.append(
    el("p", { className: "muted small" },
      "Every point of the score comes from one of these findings. Points depend on how serious a finding is, ",
      "how sure the analysis is, and whether it is only a permission or actual behaviour."),
    el("table", { className: "breakdown" },
      el("tbody", {}, ...rows),
      el("tfoot", {}, el("tr", {},
        el("td", { className: "points" }, `${scored.raw_points.toFixed(1)}`),
        el("td", {}, capped ? `Total, capped at 100 → score ${scored.score}` : `Total → score ${scored.score}`)))));
}

// ------------------------------------------------------------------ findings
function renderFindings(scored) {
  const node = clear($("findings"));
  const groups = groupFindings(scored);
  if (!groups.length) {
    node.append(el("p", { className: "muted" }, "Nothing was found."));
    return;
  }
  for (const group of groups) {
    node.append(el("h3", {}, `${group.label} (${group.findings.length})`), ...group.findings.map(finding));
  }
}

function finding(f) {
  const evidence = f.evidence?.length ? el("details", {},
    el("summary", {}, `Show evidence (${f.evidence.length} location${f.evidence.length === 1 ? "" : "s"})`),
    el("ul", { className: "evidence" }, ...f.evidence.map((e) => el("li", {},
      e.file && el("code", {}, `${e.file}${e.line ? `:${e.line}` : ""}`),
      e.note && el("span", { className: "muted" }, ` ${e.note}`),
      e.snippet && el("pre", {}, e.snippet))))) : null;
  return el("article", { className: "finding" },
    el("div", { className: "finding-head" },
      el("span", { className: "finding-title" }, f.title),
      el("span", { className: `chip level-${f.severity}` }, f.severity),
      el("span", { className: "chip muted", title: confidenceHelp(f.confidence) }, f.confidence),
      f.occurrences > 1 && el("span", { className: "muted small" }, `×${f.occurrences}`)),
    f.description && el("p", { className: "muted" }, f.description),
    evidence);
}

function confidenceHelp(c) {
  return {
    confirmed: "Traced in the code, or declared in the manifest",
    likely: "The pieces connect only through an assumption",
    possible: "The capability exists; no harmful use was seen",
  }[c] ?? "";
}

// ------------------------------------------------------------------ network
function renderNetwork(scored) {
  const node = clear($("network"));
  const domains = scored.domains ?? [];
  const { receiving, other, listedCount } = splitEndpoints(scored.endpoints);

  if (scored.owner_domains?.length) {
    node.append(el("p", {}, "Publisher's domains: ", ...scored.owner_domains.flatMap((d, i) => [i ? ", " : "", el("code", {}, d)]),
      el("span", { className: "muted" }, ". Data sent there counts less: it is usually how the extension works.")));
  }
  const untrusted = domains.filter((d) => d.trust === "untrusted");
  if (untrusted.length) {
    node.append(el("p", { className: "trust-warning" },
      `${untrusted.length} untrusted destination${untrusted.length === 1 ? "" : "s"}: `,
      ...untrusted.flatMap((d, i) => [i ? "; " : "", el("code", {}, d.domain), ` (${d.trust_reason})`])));
  }
  if (domains.length) {
    node.append(el("div", { className: "table-wrap" }, el("table", { className: "data-table" },
      el("thead", {}, el("tr", {}, ...["Domain", "Trust", "Receives", "Registered", "Reputation", "Checked by"].map((h) => el("th", {}, h)))),
      el("tbody", {}, ...sortDomains(domains).map((d) => el("tr", {},
        el("td", {}, el("code", {}, d.domain), d.hosts.length > 1 || d.hosts[0] !== d.domain
          ? el("div", { className: "muted small" }, d.hosts.join(", ")) : null),
        el("td", { className: `trust-${d.trust ?? "unknown"}`, title: d.trust_reason ?? "" },
          TRUST_LABELS[d.trust] ?? TRUST_LABELS.unknown),
        el("td", {}, d.receives.length ? dataWords(d.receives).join(", ") : el("span", { className: "muted" }, "mentioned only")),
        el("td", {}, d.known_good ? el("span", { className: "muted" }, "well known") : d.age_days != null
          ? `${formatAge(d.age_days)} ago` : el("span", { className: "muted" }, d.checked ? "unknown" : "not checked yet")),
        el("td", { className: `rep-${d.reputation}` }, d.reputation),
        el("td", { className: "muted" }, d.sources.join(", ") || "—")))))));
  } else {
    node.append(el("p", { className: "muted" }, "No web servers were found in the code."));
  }

  const local = receiving.filter((e) => e.kind !== "web");
  if (local.length) {
    node.append(el("p", {}, "Data also goes to: ", ...local.flatMap((e, i) => [i ? ", " : "", el("code", {}, e.host),
      ` (${e.kind === "ip" ? "an IP address" : "this computer or local network"}: ${dataWords(e.receives).join(", ")})`])));
  }
  if (other.length > domains.length) {
    node.append(el("details", {}, el("summary", {}, `All ${other.length + receiving.length} hosts in the code`),
      el("ul", { className: "perm-list" }, ...[...receiving, ...other].slice(0, MAX_LISTED_HOSTS).map((e) => el("li", {}, e.host)))));
  }
  if (listedCount) {
    node.append(el("p", { className: "muted small" },
      `${listedCount} more host${listedCount === 1 ? "" : "s"} appear only in domain lists (for example an ad blocker's filter lists). `,
      "They are entries in a list, not servers it talks to, so they are not checked or scored."));
  }
}

// ------------------------------------------------------------------ permissions, coverage, history
function renderPermissions(report) {
  const list = (items) => items.length ? el("ul", { className: "perm-list" }, ...items.map((p) => el("li", {}, p)))
    : el("p", { className: "muted" }, "None");
  clear($("permissions")).append(
    el("h3", {}, "Permissions"), list(report.permissions),
    el("h3", {}, "Website access"), list(report.host_permissions),
    report.optional_permissions.length ? el("h3", {}, "Can ask for later") : null,
    report.optional_permissions.length ? list(report.optional_permissions) : null);
}

function renderCoverage(report) {
  clear($("coverage")).append(el("p", {}, coverageText(report.coverage)),
    el("p", { className: "muted small" }, "A low score only means nothing risky was found in the code that could be analysed. ",
      "Code downloaded later, or well-hidden logic, cannot be seen by static analysis."));
}

async function renderHistory() {
  const node = $("history");
  try {
    const diff = await getDiff(extensionId);
    clear(node).append(
      el("p", {}, `Version ${diff.from_version} → ${diff.to_version}`,
        diff.alert !== "none" ? el("span", { className: `chip level-${diff.alert === "high" ? "critical" : "medium"}` }, ` ${diff.alert} alert`) : ""),
      el("ul", { className: "change-list" }, ...diff.summary.map((s) => el("li", {}, s))));
  } catch (err) {
    clear(node).append(el("p", { className: "muted" }, err.status === 404
      ? "Only one version has been audited so far. Changes are shown here after the extension updates."
      : `Could not load the version history: ${err.message}`));
  }
}

// ------------------------------------------------------------------ loading
function renderAll(scored, installedExt) {
  renderOverview(scored, installedExt, rescan);
  renderNotices(scored);
  renderWhy(scored);
  renderFindings(scored);
  renderNetwork(scored);
  renderPermissions(scored.report);
  renderCoverage(scored.report);
  $("loading").hidden = true;
  $("report").hidden = false;
}

async function rescan(button) {
  button.disabled = true;
  button.textContent = "Re-scanning…";
  try {
    const scored = await getScored(extensionId, { force: true });
    await storeScored(scored);
    renderAll(scored, await installedEntry());
    renderHistory();
  } catch (err) {
    button.textContent = "Re-scan failed";
    button.title = err.message;
  } finally {
    button.disabled = false;
  }
}

async function installedEntry() {
  return (await loadInstalled())?.extensions.find((e) => e.id === extensionId) ?? null;
}

async function main() {
  showBackendStatus($("backend-status"), health);
  if (!/^[a-p]{32}$/.test(extensionId)) {
    $("loading").textContent = "This page needs a valid extension ID.";
    return;
  }
  const slow = setTimeout(() => {
    $("loading").textContent = "Still working… the first analysis of a large extension can take a few minutes.";
  }, 4000);
  try {
    const scored = await getScored(extensionId);
    await storeScored(scored);
    renderAll(scored, await installedEntry());
    renderHistory();
  } catch (err) {
    $("loading").textContent = `Could not load the report: ${err.message}`;
  } finally {
    clearTimeout(slow);
  }
}

main();
