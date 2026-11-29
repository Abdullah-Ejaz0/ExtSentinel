import assert from "node:assert/strict";
import { test } from "node:test";

import { coverageText, dataWords, formatAge, groupFindings, sortDomains, splitEndpoints, TRUST_LABELS } from "../src/lib/report-view.js";
import { loadResults, storeScored } from "../src/lib/scans.js";

const f = (category, severity, title = `${category} ${severity}`) => ({ category, severity, title, evidence: [] });

test("findings are grouped by category in a fixed order, most severe first, intel included", () => {
  const groups = groupFindings({
    report: { findings: [f("permission", "low"), f("exfiltration", "medium"), f("exfiltration", "critical"), f("weird", "low")] },
    intel_findings: [f("network", "high")],
  });
  assert.deepEqual(groups.map((g) => g.category), ["exfiltration", "network", "permission", "weird"]);
  assert.deepEqual(groups[0].findings.map((x) => x.severity), ["critical", "medium"]);
  assert.equal(groups[0].label, "Sends your data out");
  assert.equal(groups[3].label, "weird"); // unknown categories still show
});

test("formatAge", () => {
  assert.equal(formatAge(0), "today");
  assert.equal(formatAge(1), "1 day");
  assert.equal(formatAge(9), "9 days");
  assert.equal(formatAge(153), "5 months");
  assert.equal(formatAge(5153), "14 years");
  assert.equal(formatAge(null), "unknown");
});

test("endpoints split into data receivers, other servers and list entries", () => {
  const s = splitEndpoints([
    { host: "a.com", receives: ["COOKIES"] }, { host: "b.com", receives: [] },
    { host: "c.com", receives: [], listed_only: true }, { host: "d.com", receives: [], listed_only: true },
  ]);
  assert.deepEqual([s.receiving.length, s.other.length, s.listedCount], [1, 1, 2]);
});

test("data labels become plain words", () => {
  assert.deepEqual(dataWords(["COOKIES", "PAGE_COOKIES", "COOKIES", "NEW_LABEL"]), ["cookies", "website cookies", "new_label"]);
});

test("coverage text", () => {
  assert.equal(coverageText({ parser: "tree-sitter", js_files: 26, parsed_files: 25, fallback_files: ["x"],
    obfuscated_files: [], library_files: ["jq"] }), "Analysed 25 of 26 scripts (tree-sitter) · 1 only partly · 1 known libraries");
});

test("storeScored keeps the dashboard result in step with a fetched report", async () => {
  const data = {};
  const storage = { get: async (k) => ({ [k]: data[k] }), set: async (o) => Object.assign(data, o) };
  await storeScored({
    score: 76, level: "critical", scored_at: "2026-11-29T10:00:00Z",
    report: { extension_id: "a".repeat(32), version: "2.0", name: "X" },
    breakdown: [{ rule_id: "EXFIL_COOKIES", title: "Sends cookies" }, { rule_id: "SCORE_FLOOR", title: "Minimum…" },
      { rule_id: "EXFIL_COOKIES", title: "Sends cookies" }, { rule_id: "PERM", title: "Can read cookies" }],
  }, storage);
  const r = (await loadResults(storage))["a".repeat(32)];
  assert.deepEqual([r.score, r.level, r.version, r.reasons], [76, "critical", "2.0", ["Sends cookies", "Can read cookies"]]);
});

test("domains: untrusted first, then by trust group, data receivers first within a group", () => {
  const sorted = sortDomains([
    { domain: "own.com", trust: "own", receives: [] },
    { domain: "g.com", trust: "trusted", receives: [] },
    { domain: "x.com", trust: "unknown", receives: [] },
    { domain: "y.com", trust: "unknown", receives: ["COOKIES"] },
    { domain: "bad.xyz", trust: "untrusted", receives: [] },
    { domain: "old.com" }, // stored before trust existed: treated as unknown
  ]);
  assert.deepEqual(sorted.map((d) => d.domain), ["bad.xyz", "y.com", "x.com", "old.com", "g.com", "own.com"]);
  assert.equal(TRUST_LABELS.own, "Publisher's own");
});
