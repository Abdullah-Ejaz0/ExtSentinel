"""Risk scorer: findings -> score 0-100, level and a per-finding breakdown.

Pure function, no I/O. Every point of the score appears as a line in the
breakdown, so the user can see where the number comes from.

All tunable numbers live in the WEIGHTS section below. Change them there
(and bump SCORING_VERSION) when evaluation shows the scores need calibrating.

How one finding is scored:
    points = SEVERITY_POINTS[severity]
           x CONFIDENCE_FACTOR[confidence]   how sure the backend is
           x CAPABILITY_FACTOR               if it is only a capability (permission, manifest)
           x DESTINATION_FACTOR              if data goes to an address built at runtime
           x REPEAT_DECAY ** n               n-th repeat of the same rule_id

The backend already lowers severity when data goes to the extension's own
site or to the current page, so destinations are not discounted again here.

Then:
    total = sum of all points
    if a CONFIRMED critical/high finding exists, total is raised to a minimum
    (SEVERITY_FLOOR) so the level matches the worst proven behaviour
    score = min(100, round(total))
"""

from __future__ import annotations

from collections import defaultdict

from .core import Category, Confidence, Finding, Severity
from .models import RiskLevel, ScoreItem, ScoreResult

# ---------------------------------------------------------------- WEIGHTS
SCORING_VERSION = "1.0"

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

# Destination unknown at analysis time: real data flow, but it cannot be shown
# that the data leaves for a foreign server.
DESTINATION_FACTOR = {"dynamic": 0.6}

REPEAT_DECAY = 0.5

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


def score_findings(findings: list[Finding], coverage=None) -> ScoreResult:
    """Score a list of findings. `coverage` is the backend's AnalysisCoverage (optional)."""
    items = _score_items(findings)
    total = sum(i.points for i in items)

    floor_item = _floor_item(findings, total)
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


def _score_items(findings: list[Finding]) -> list[ScoreItem]:
    by_rule: dict[str, list[tuple[float, list[str], Finding]]] = defaultdict(list)
    for f in findings:
        points, notes = _base_points(f)
        by_rule[f.rule_id].append((points, notes, f))

    items = []
    for entries in by_rule.values():
        entries.sort(key=lambda e: -e[0])  # the strongest instance counts in full
        for n, (points, notes, f) in enumerate(entries):
            if n > 0:
                points *= REPEAT_DECAY**n
                notes = notes + [f"repeat #{n + 1} x{REPEAT_DECAY**n:g}"]
            items.append(
                ScoreItem(
                    rule_id=f.rule_id,
                    title=f.title,
                    severity=f.severity.value,
                    confidence=f.confidence.value,
                    points=round(points, 1),
                    note=" x ".join(notes) if len(notes) > 1 else notes[0],
                )
            )
    return items


def _base_points(f: Finding) -> tuple[float, list[str]]:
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

    dest = _tag_value(f, "dest_class")
    if dest in DESTINATION_FACTOR:
        points *= DESTINATION_FACTOR[dest]
        notes.append(f"unknown destination {DESTINATION_FACTOR[dest]:g}")
    return points, notes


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
