// Counting, sorting and filtering the extension list. Pure functions shared by
// the popup and the dashboard, unit-tested in Node.
//
// A "row" is { ext, result }: ext from installed.js, result from scans.js (or undefined).

export const LEVELS = ["critical", "high", "medium", "low", "safe"];
const LEVEL_RANK = { critical: 5, high: 4, medium: 3, low: 2, safe: 1 };

export const FILTERS = {
  all: { label: "All", test: () => true },
  attention: { label: "Critical & high", test: (r) => ["critical", "high"].includes(scored(r)?.level) },
  medium: { label: "Medium", test: (r) => scored(r)?.level === "medium" },
  low: { label: "Low & safe", test: (r) => ["low", "safe"].includes(scored(r)?.level) },
  unscanned: { label: "Not scanned", test: (r) => !scored(r) },
};

export const SORTS = {
  risk: { label: "Highest risk first", compare: (a, b) => riskRank(b) - riskRank(a) || byName(a, b) },
  name: { label: "Name", compare: byName },
};

/** The scan result if it has a score, else null. */
export function scored(row) {
  return row.result?.status === "done" ? row.result : null;
}

/** Higher = riskier. Level first, then score; unscanned and non-auditable last. */
export function riskRank(row) {
  const r = scored(row);
  if (!r) return row.ext.auditable ? 0 : -1;
  return LEVEL_RANK[r.level] * 1000 + r.score;
}

export function toRows(extensions, results) {
  return extensions.map((ext) => ({ ext, result: results[ext.id] }));
}

export function filterAndSort(rows, { filter = "all", sort = "risk", query = "", showDisabled = true } = {}) {
  const q = query.trim().toLowerCase();
  return rows
    .filter((r) => FILTERS[filter]?.test(r) ?? true)
    .filter((r) => !q || r.ext.name.toLowerCase().includes(q))
    .filter((r) => showDisabled || r.ext.enabled)
    .sort(SORTS[sort]?.compare ?? SORTS.risk.compare);
}

/** Numbers for the popup and the dashboard header. */
export function summarize(extensions, results, top = 3) {
  const rows = toRows(extensions.filter((e) => e.auditable), results);
  const counts = Object.fromEntries(LEVELS.map((l) => [l, 0]));
  let unscanned = 0;
  for (const row of rows) {
    const r = scored(row);
    if (r) counts[r.level] += 1;
    else unscanned += 1;
  }
  const riskiest = rows.filter(scored).sort(SORTS.risk.compare).slice(0, top);
  return { counts, unscanned, auditable: rows.length, riskiest };
}

function byName(a, b) {
  return a.ext.name.localeCompare(b.ext.name, undefined, { sensitivity: "base" });
}
