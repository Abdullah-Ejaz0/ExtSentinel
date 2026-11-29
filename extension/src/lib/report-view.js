// Turning a ScoredReport into what the report page shows. Pure functions, unit-tested in Node.

export const CATEGORY_LABELS = {
  exfiltration: "Sends your data out",
  surveillance: "Watches what you do",
  data_access: "Reads your data",
  code_execution: "Runs code",
  network: "Network destinations",
  obfuscation: "Hidden or obfuscated code",
  host_access: "Website access",
  content_script: "Code inside web pages",
  permission: "Permissions",
  csp: "Security policy",
  manifest: "Other manifest settings",
};
const CATEGORY_ORDER = Object.keys(CATEGORY_LABELS);
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export const DATA_WORDS = {
  KEYSTROKES: "what you type",
  PASSWORD: "passwords",
  FORM_INPUT: "form input",
  COOKIES: "cookies",
  PAGE_COOKIES: "website cookies",
  HISTORY: "browsing history",
  BROWSING: "pages you open",
  PAGE_URL: "page addresses",
  PAGE_CONTENT: "page content",
  SITE_STORAGE: "website storage",
  CLIPBOARD: "clipboard",
  SEARCH_QUERIES: "your searches",
};

export const dataWords = (labels = []) => [...new Set(labels.map((l) => DATA_WORDS[l] ?? l.toLowerCase()))];

/** All findings (backend + threat intel), grouped by category in a fixed order, most severe first. */
export function groupFindings(scored) {
  const all = [...(scored.report?.findings ?? []), ...(scored.intel_findings ?? [])];
  const groups = new Map();
  for (const f of all) {
    if (!groups.has(f.category)) groups.set(f.category, []);
    groups.get(f.category).push(f);
  }
  const rank = (c) => (CATEGORY_ORDER.includes(c) ? CATEGORY_ORDER.indexOf(c) : CATEGORY_ORDER.length);
  return [...groups.entries()]
    .sort(([a], [b]) => rank(a) - rank(b))
    .map(([category, findings]) => ({
      category,
      label: CATEGORY_LABELS[category] ?? category,
      findings: findings.sort((x, y) => SEVERITY_RANK[y.severity] - SEVERITY_RANK[x.severity]),
    }));
}

/** "today", "9 days", "3 months", "14 years". */
export function formatAge(days) {
  if (days === null || days === undefined) return "unknown";
  if (days < 1) return "today";
  if (days < 60) return `${days} day${days === 1 ? "" : "s"}`;
  if (days < 730) return `${Math.round(days / 30.4)} months`;
  return `${Math.round(days / 365.25)} years`;
}

/** Endpoints split into: receiving traced data, other servers, and entries of domain lists. */
export function splitEndpoints(endpoints = []) {
  return {
    receiving: endpoints.filter((e) => e.receives?.length),
    other: endpoints.filter((e) => !e.receives?.length && !e.listed_only),
    listedCount: endpoints.filter((e) => e.listed_only).length,
  };
}

/** Plain-language coverage line, e.g. "Analysed 26 of 26 scripts (tree-sitter)". */
export function coverageText(coverage) {
  if (!coverage) return "";
  const parts = [`Analysed ${coverage.parsed_files} of ${coverage.js_files} scripts (${coverage.parser})`];
  if (coverage.fallback_files?.length) parts.push(`${coverage.fallback_files.length} only partly`);
  if (coverage.obfuscated_files?.length) parts.push(`${coverage.obfuscated_files.length} obfuscated`);
  if (coverage.library_files?.length) parts.push(`${coverage.library_files.length} known libraries`);
  return parts.join(" · ");
}

/** Trust groups of destinations (backend riskintel/trust.py), in plain words. */
export const TRUST_LABELS = {
  untrusted: "Untrusted",
  unknown: "Not linked to the publisher",
  trusted: "Well-known service",
  own: "Publisher's own",
};
const TRUST_ORDER = Object.keys(TRUST_LABELS);

/** Untrusted domains first, then by trust group; within a group, data receivers first. */
export function sortDomains(domains = []) {
  const rank = (d) => { const i = TRUST_ORDER.indexOf(d.trust); return i < 0 ? 1 : i; };
  return [...domains].sort((a, b) => rank(a) - rank(b) || (b.receives?.length ? 1 : 0) - (a.receives?.length ? 1 : 0));
}
