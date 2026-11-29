"""Risk scorer: findings -> score 0-100, level and a per-finding breakdown.

Pure function, no I/O. Every point of the score appears as a line in the
breakdown, so the user can see where the number comes from.

All tunable numbers live in the WEIGHTS section below. Change them there
(and bump SCORING_VERSION) when evaluation shows the scores need calibrating.

How one finding is scored:
    points = SEVERITY_POINTS[severity]
           x CONFIDENCE_FACTOR[confidence]   how sure the backend is
           x CAPABILITY_FACTOR               if it is only a capability (permission, manifest)
           x DESTINATION_FACTOR              data flows: how much the destination is trusted
           x REPEAT_DECAY ** n               n-th repeat of the same rule_id

Destinations (riskintel/trust.py decides the group of each one):
    TRUST_FACTOR      a named host: publisher's own, well-known service, unknown, untrusted
    DYNAMIC_FACTOR    an address built at runtime, judged by the other addresses in the code
Without trust information only DYNAMIC_FACTOR["unknown"] is applied to runtime addresses.
The backend already lowers severity when data goes to a site the extension declares
or to the current page; those are not discounted again (an untrusted declared site
gets its severity restored in trust.review_first_party instead).

Then the findings are combined with diminishing points, so that many small findings
level off instead of adding up to "critical":
    capability findings together give at most CAPABILITY_CAP points (scaled down evenly)
    sorted by points, the n-th finding counts x STACK_DECAY ** (n - 1)
        (1st 100%, 2nd 75%, 3rd 56%, ...)
    total = sum of the weighted points
    if a CONFIRMED critical/high finding exists, total is raised to a minimum
    (SEVERITY_FLOOR) so the level matches the worst proven behaviour; a data flow
    whose destination is discounted (publisher's own, well-known service, runtime
    address without untrusted ones nearby) and a capability (permission) finding
    do not trigger the minimum
    score = min(100, round(total))
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from .core import Category, Confidence, Finding, Severity
from .models import RiskLevel, ScoreItem, ScoreResult

if TYPE_CHECKING:
    from .trust import TrustResult

# ---------------------------------------------------------------- WEIGHTS
SCORING_VERSION = "1.3"

SEVERITY_POINTS = {
    Severity.CRITICAL: 50.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 10.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}

CONFIDENCE_FACTOR = {
    Confidence.CONFIRMED: 1.0,
    Confidence.LIKELY: 0.6,
    Confidence.POSSIBLE: 0.3,
}

# Findings that describe what an extension *could* do (declared in the manifest)
# rather than behaviour traced in its code.
CAPABILITY_CATEGORIES = {
    Category.PERMISSION,
    Category.HOST_ACCESS,
    Category.CONTENT_SCRIPT,
    Category.CSP,
    Category.MANIFEST,
}
CAPABILITY_FACTOR = 0.5

# DESTINATION WEIGHTS for data flows, by trust group of the destination (riskintel/trust.py).
TRUST_FACTOR = {
    "own": 0.3,        # the publisher's own server: usually the extension's purpose
    "trusted": 0.5,    # large well-known service (still data leaving the browser)
    "unknown": 1.0,    # established, but not linked to the publisher
    "untrusted": 1.5,  # flagged, newly registered, data-drop service or bare IP
}
# Destination built at runtime: cannot be followed, judged by the other addresses in the code.
DYNAMIC_FACTOR = {
    "likely_own": 0.5,        # publisher's domain present, nothing untrusted in the code
    "unknown": 0.6,
    "untrusted_nearby": 1.0,  # an untrusted address is in the code: it may be the destination
}
# Data sent to a program installed on the computer (native messaging): the program must be
# installed separately by the user (e.g. a password manager's desktop app).
NATIVE_FACTOR = 0.5
TRUST_WORDS = {"own": "publisher's own domain", "trusted": "well-known service",
               "unknown": "not linked to the publisher", "untrusted": "untrusted destination"}
DYNAMIC_WORDS = {"likely_own": "runtime address, probably the publisher's",
                 "unknown": "unknown destination", "untrusted_nearby": "runtime address, untrusted ones in the code"}

REPEAT_DECAY = 0.5

# Diminishing points: the n-th largest contribution counts x STACK_DECAY ** (n - 1).
STACK_DECAY = 0.75
# Most points that permissions and other capability findings can add together.
CAPABILITY_CAP = 15.0

# A confirmed finding of this severity guarantees at least this score.
SEVERITY_FLOOR = {Severity.CRITICAL: 75, Severity.HIGH: 50}

# (minimum score, level), checked from the top.
LEVEL_THRESHOLDS = [
    (75, RiskLevel.CRITICAL),
    (50, RiskLevel.HIGH),
    (25, RiskLevel.MEDIUM),
    (10, RiskLevel.LOW),
    (0, RiskLevel.SAFE),
]
# ------------------------------------------------------------------------


def score_findings(findings: list[Finding], coverage=None, trust: TrustResult | None = None) -> ScoreResult:
    """Score a list of findings. `coverage` is the backend's AnalysisCoverage, `trust` the
    destination trust of the extension (both optional)."""
    items = _diminish(_cap_capabilities(_score_items(findings, trust)))
    total = sum(i.points for i in items)

    # the minimum applies to behaviour seen in the code, not to permissions, and not to data
    # sent to a discounted destination (publisher's own, well-known service, ...)
    floor_item = _floor_item([f for f in findings if f.category not in CAPABILITY_CATEGORIES
                              and destination_factor(f, trust)[0] >= 1], total)
    if floor_item is not None:
        items.append(floor_item)
        total += floor_item.points

    items = [i for i in items if i.points > 0]
    items.sort(key=lambda i: -i.points)
    score = min(100, round(total))
    return ScoreResult(
        score=score,
        level=level_for(score),
        raw_points=round(total, 1),
        breakdown=items,
        warnings=coverage_warnings(coverage) if coverage is not None else [],
        scoring_version=SCORING_VERSION,
    )


def _cap_capabilities(scored: list[tuple[ScoreItem, bool]]) -> list[ScoreItem]:
    """Scale capability items down evenly so that together they give at most CAPABILITY_CAP."""
    capability_total = sum(item.points for item, is_cap in scored if is_cap)
    if capability_total <= CAPABILITY_CAP:
        return [item for item, _ in scored]
    scale = CAPABILITY_CAP / capability_total
    out = []
    for item, is_cap in scored:
        if is_cap and item.points > 0:
            item = item.model_copy(update={"points": round(item.points * scale, 1),
                                           "note": f"{item.note} x capability cap {scale:.2f}"})
        out.append(item)
    return out


def _diminish(items: list[ScoreItem]) -> list[ScoreItem]:
    """The largest contribution counts in full, each next one STACK_DECAY times less."""
    out = []
    for n, item in enumerate(sorted(items, key=lambda i: -i.points)):
        if n > 0 and item.points > 0:
            weight = STACK_DECAY**n
            item = item.model_copy(update={"points": round(item.points * weight, 1),
                                           "note": f"{item.note} x {_ordinal(n + 1)} finding {weight:.2f}"})
        out.append(item)
    return out


def _ordinal(n: int) -> str:
    suffix = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def level_for(score: int) -> RiskLevel:
    for minimum, level in LEVEL_THRESHOLDS:
        if score >= minimum:
            return level
    return RiskLevel.SAFE


def coverage_warnings(coverage) -> list[str]:
    """Explain when part of the code could not be analysed, so a low score is not read as 'safe'."""
    warnings = []
    unparsed = coverage.js_files - coverage.parsed_files
    if unparsed > 0:
        warnings.append(
            f"{unparsed} of {coverage.js_files} script(s) could not be fully analysed; "
            "a low score does not prove they are safe."
        )
    if coverage.obfuscated_files:
        warnings.append(
            f"{len(coverage.obfuscated_files)} script(s) are obfuscated, so their behaviour may be hidden."
        )
    if coverage.files_with_syntax_errors:
        warnings.append(
            f"{len(coverage.files_with_syntax_errors)} script(s) contain code the parser skipped."
        )
    return warnings


def _score_items(findings: list[Finding], trust: TrustResult | None) -> list[tuple[ScoreItem, bool]]:
    """(item, is capability) per finding, before diminishing points."""
    by_rule: dict[str, list[tuple[float, list[str], Finding]]] = defaultdict(list)
    for f in findings:
        points, notes = _base_points(f, trust)
        by_rule[f.rule_id].append((points, notes, f))

    items = []
    for entries in by_rule.values():
        entries.sort(key=lambda e: -e[0])  # the strongest instance counts in full
        for n, (points, notes, f) in enumerate(entries):
            if n > 0:
                points *= REPEAT_DECAY**n
                notes = notes + [f"repeat #{n + 1} x{REPEAT_DECAY**n:g}"]
            items.append((
                ScoreItem(
                    rule_id=f.rule_id,
                    title=f.title,
                    severity=f.severity.value,
                    confidence=f.confidence.value,
                    points=round(points, 1),
                    note=" x ".join(notes) if len(notes) > 1 else notes[0],
                ),
                f.category in CAPABILITY_CATEGORIES,
            ))
    return items


def _base_points(f: Finding, trust: TrustResult | None = None) -> tuple[float, list[str]]:
    points = SEVERITY_POINTS[f.severity]
    notes = [f"{f.severity.value} {points:g}"]
    if points == 0:
        return 0.0, notes

    factor = CONFIDENCE_FACTOR[f.confidence]
    points *= factor
    notes.append(f"{f.confidence.value} {factor:g}")

    if f.category in CAPABILITY_CATEGORIES:
        points *= CAPABILITY_FACTOR
        notes.append(f"capability only {CAPABILITY_FACTOR:g}")

    factor, why = destination_factor(f, trust)
    if why:
        points *= factor
        notes.append(f"{why} {factor:g}")
    return points, notes


def destination_factor(f: Finding, trust: TrustResult | None) -> tuple[float, str]:
    """(factor, words) for a data flow's destination; (1.0, "") when it does not apply.

    Only the backend's data-flow findings are weighted; threat-intel findings are about the
    destination itself and keep their full points.
    """
    if f.rule_id.startswith("INTEL_") or not any(t.startswith("label:") for t in f.tags):
        return 1.0, ""
    dest_class = _tag_value(f, "dest_class")
    if dest_class == "native":
        return NATIVE_FACTOR, "an installed desktop program"
    if dest_class == "dynamic":
        group = trust.dynamic_trust()[0] if trust else "unknown"
        return DYNAMIC_FACTOR[group], DYNAMIC_WORDS[group]
    host = _tag_value(f, "dest_host")
    if trust is None or not host or dest_class not in ("third_party", "first_party"):
        return 1.0, ""
    group = trust.host_trust(host)[0]
    if dest_class == "first_party" and group != "untrusted":
        return 1.0, ""  # already lowered by the backend
    return TRUST_FACTOR[group], f"{host}: {TRUST_WORDS[group]}"


def _floor_item(findings: list[Finding], total: float) -> ScoreItem | None:
    confirmed = [f for f in findings if f.confidence == Confidence.CONFIRMED and f.severity in SEVERITY_FLOOR]
    if not confirmed:
        return None
    worst = max(confirmed, key=lambda f: f.severity.rank)
    floor = SEVERITY_FLOOR[worst.severity]
    if total >= floor:
        return None
    return ScoreItem(
        rule_id="SCORE_FLOOR",
        title=f"Minimum score for a confirmed {worst.severity.value} finding: {worst.title}",
        severity=worst.severity.value,
        confidence=worst.confidence.value,
        points=round(floor - total, 1),
        note=f"raised to the {worst.severity.value} minimum of {floor}",
    )


def _tag_value(f: Finding, key: str) -> str | None:
    prefix = key + ":"
    for tag in f.tags:
        if tag.startswith(prefix):
            return tag[len(prefix):]
    return None
