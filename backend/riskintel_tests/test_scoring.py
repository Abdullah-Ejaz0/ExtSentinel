from __future__ import annotations

from types import SimpleNamespace

import pytest

from riskintel.core import Category, Confidence, Finding, Severity
from riskintel.models import RiskLevel
from riskintel.scoring import score_findings


def finding(rule="EXFIL_COOKIES", sev=Severity.HIGH, conf=Confidence.CONFIRMED,
            cat=Category.EXFILTRATION, tags=None, title=None) -> Finding:
    return Finding(rule_id=rule, category=cat, severity=sev, confidence=conf,
                   title=title or f"{rule} title", description="", tags=tags or [])


def coverage(js=10, parsed=10, obfuscated=(), syntax=()):
    return SimpleNamespace(js_files=js, parsed_files=parsed,
                           obfuscated_files=list(obfuscated), files_with_syntax_errors=list(syntax))


def test_no_findings_is_safe():
    r = score_findings([])
    assert (r.score, r.level, r.breakdown) == (0, RiskLevel.SAFE, [])


def test_info_findings_add_nothing():
    r = score_findings([finding(sev=Severity.INFO), finding("MINIFIED_CODE", sev=Severity.INFO)])
    assert r.score == 0 and r.breakdown == []


def test_confirmed_critical_reaches_critical_level_through_floor():
    r = score_findings([finding(sev=Severity.CRITICAL)])
    assert r.score == 75 and r.level == RiskLevel.CRITICAL
    floor = [i for i in r.breakdown if i.rule_id == "SCORE_FLOOR"]
    assert len(floor) == 1 and floor[0].points == 25


def test_possible_critical_gets_no_floor():
    r = score_findings([finding(sev=Severity.CRITICAL, conf=Confidence.POSSIBLE)])
    assert r.score == 15 and r.level == RiskLevel.LOW
    assert all(i.rule_id != "SCORE_FLOOR" for i in r.breakdown)


def test_repeats_of_same_rule_decay():
    r = score_findings([finding(sev=Severity.MEDIUM, title="a"), finding(sev=Severity.MEDIUM, title="b"),
                        finding(sev=Severity.MEDIUM, title="c")])
    assert sorted(i.points for i in r.breakdown) == [1.4, 3.8, 10.0]  # 10, 5 x 0.75, 2.5 x 0.56


def test_capability_findings_count_half():
    r = score_findings([finding("HOST_ALL_SITES", sev=Severity.MEDIUM, cat=Category.HOST_ACCESS)])
    assert r.breakdown[0].points == 5.0 and "capability" in r.breakdown[0].note


def test_unknown_destination_is_discounted():
    known = score_findings([finding(sev=Severity.MEDIUM, tags=["dest_class:third_party", "label:COOKIES"])])
    dynamic = score_findings([finding(sev=Severity.MEDIUM, tags=["dest_class:dynamic", "label:COOKIES"])])
    assert known.score == 10 and dynamic.score == 6


def test_score_is_capped_but_raw_points_kept():
    r = score_findings([finding(f"R{i}", sev=Severity.CRITICAL) for i in range(4)])
    assert r.score == 100 and r.raw_points == 136.7  # 50 + 37.5 + 28.1 + 21.1 (diminishing points)


@pytest.mark.parametrize("sev,conf", [(Severity.MEDIUM, Confidence.CONFIRMED), (Severity.HIGH, Confidence.LIKELY),
                                      (Severity.LOW, Confidence.POSSIBLE)])
def test_breakdown_explains_every_point(sev, conf):
    r = score_findings([finding("A", sev=sev, conf=conf), finding("B", sev=Severity.LOW)])
    assert r.score == round(sum(i.points for i in r.breakdown))
    assert all(i.note for i in r.breakdown)


def test_breakdown_sorted_largest_first():
    r = score_findings([finding("L", sev=Severity.LOW), finding("H", sev=Severity.HIGH, conf=Confidence.LIKELY)])
    assert [i.rule_id for i in r.breakdown] == ["H", "L"]


def test_coverage_warnings():
    assert score_findings([], coverage()).warnings == []
    w = score_findings([], coverage(js=10, parsed=7, obfuscated=["a.js"], syntax=["b.js"])).warnings
    assert len(w) == 3 and "3 of 10" in w[0]


def test_many_small_findings_level_off():
    # 20 medium data flows used to add up to 200 (critical); now they level off below "high"
    r = score_findings([finding(f"R{i}", sev=Severity.MEDIUM) for i in range(20)])
    assert r.raw_points < 40 and r.level == RiskLevel.MEDIUM
    assert "2nd finding 0.75" in r.breakdown[1].note and "3rd finding 0.56" in r.breakdown[2].note


def test_capabilities_together_are_capped():
    caps = [finding(f"PERM_{i}", sev=Severity.HIGH, cat=Category.PERMISSION) for i in range(6)]  # 6 x 12.5 = 75
    r = score_findings(caps)
    assert r.raw_points <= 15 and "capability cap 0.20" in r.breakdown[0].note


def test_one_proven_serious_finding_still_reaches_critical():
    noise = [finding(f"R{i}", sev=Severity.LOW) for i in range(10)]
    r = score_findings(noise + [finding("EXFIL_COOKIES", sev=Severity.CRITICAL)])
    assert r.score >= 75 and r.level == RiskLevel.CRITICAL
