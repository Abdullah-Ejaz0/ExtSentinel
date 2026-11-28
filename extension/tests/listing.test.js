import assert from "node:assert/strict";
import { test } from "node:test";

import { filterAndSort, riskRank, summarize, toRows } from "../src/lib/listing.js";

const ext = (id, name, over = {}) => ({ id, name, version: "1", enabled: true, auditable: true, source: "webstore", ...over });
const done = (score, level) => ({ status: "done", score, level, reasons: [] });

const extensions = [
  ext("a", "Alpha"), ext("b", "beta tool"), ext("c", "Gamma", { enabled: false }),
  ext("d", "Delta"), ext("e", "Unpacked dev", { auditable: false, source: "unpacked" }), ext("f", "Zeta"),
];
const results = {
  a: done(12, "low"), b: done(95, "critical"), c: done(60, "high"), d: done(5, "safe"),
  f: { status: "error", error: "download failed" },
};
const names = (rows) => rows.map((r) => r.ext.name);

test("default order is highest risk first; unscanned and non-auditable last", () => {
  assert.deepEqual(names(filterAndSort(toRows(extensions, results))),
    ["beta tool", "Gamma", "Alpha", "Delta", "Zeta", "Unpacked dev"]);
});

test("level beats score: a high 60 ranks above a medium 70", () => {
  assert.ok(riskRank({ ext: ext("x", "x"), result: done(60, "high") }) > riskRank({ ext: ext("y", "y"), result: done(70, "medium") }));
});

test("filters, search and the disabled switch", () => {
  const rows = toRows(extensions, results);
  assert.deepEqual(names(filterAndSort(rows, { filter: "attention" })), ["beta tool", "Gamma"]);
  assert.deepEqual(names(filterAndSort(rows, { filter: "low" })), ["Alpha", "Delta"]);
  assert.deepEqual(names(filterAndSort(rows, { filter: "unscanned" })), ["Zeta", "Unpacked dev"]);
  assert.deepEqual(names(filterAndSort(rows, { query: "  BETA " })), ["beta tool"]);
  assert.deepEqual(names(filterAndSort(rows, { filter: "attention", showDisabled: false })), ["beta tool"]);
  assert.deepEqual(names(filterAndSort(rows, { sort: "name" })), ["Alpha", "beta tool", "Delta", "Gamma", "Unpacked dev", "Zeta"]);
});

test("summary counts scanned levels, unscanned ones, and the riskiest three", () => {
  const s = summarize(extensions, results);
  assert.deepEqual(s.counts, { critical: 1, high: 1, medium: 0, low: 1, safe: 1 });
  assert.equal(s.unscanned, 1); // Zeta failed; the unpacked one is not auditable at all
  assert.equal(s.auditable, 5);
  assert.deepEqual(s.riskiest.map((r) => r.ext.id), ["b", "c", "a"]);
});
