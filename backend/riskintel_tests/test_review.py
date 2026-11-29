"""Review of 'runs downloaded code' findings: full weight only for evidence the analyser can follow."""

from __future__ import annotations

from types import SimpleNamespace

from riskintel.core import Category, Confidence, Evidence, Finding, Severity
from riskintel.models import DomainIntel, Endpoint
from riskintel.review import review_findings, review_minified_traces
from riskintel.trust import assess_trust
from riskintel.scoring import score_findings


def code_finding(files, rule="REMOTE_CODE_EXECUTION", kind="eval", sev=Severity.CRITICAL):
    return Finding(rule_id=rule, category=Category.CODE_EXECUTION, severity=sev, confidence=Confidence.CONFIRMED,
                   title="Downloads code from the internet and runs it", description="Data flow traced.",
                   evidence=[Evidence(file=f, line=1, snippet="x", note=None) for f in files], tags=[f"exec:{kind}"])


def file(path, minified=False, library=None):
    return SimpleNamespace(path=path, minified=minified, library=library)


FILES = [file("cs.js"), file("bundle.js", minified=True), file("lib/jquery.js", library="jQuery")]


def test_readable_evidence_keeps_full_weight():
    [f], notes = review_findings([code_finding(["cs.js", "cs.js"])], FILES)
    assert (f.severity, f.confidence, notes) == (Severity.CRITICAL, Confidence.CONFIRMED, [])
    assert score_findings([f]).score == 75  # critical minimum still applies


def test_trace_through_minified_or_library_code_is_unverified():
    for path, words in (("bundle.js", "a minified bundle"), ("lib/jquery.js", "the jQuery library")):
        [f], [note] = review_findings([code_finding(["cs.js", path])], FILES)
        assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.LIKELY)
        assert words in note and "not proof" in f.description
        assert score_findings([f]).score == 15  # 25 x 0.6, no critical minimum


def test_user_scripts_api_is_medium_and_other_rules_untouched():
    [f], [note] = review_findings([code_finding(["bundle.js"], kind="user_script")], FILES)
    assert f.severity == Severity.MEDIUM and "User Scripts API" in note
    untrusted = code_finding(["lib/jquery.js"], rule="UNTRUSTED_CODE_EXECUTION", sev=Severity.HIGH)
    [u], _ = review_findings([untrusted], FILES)
    assert (u.severity, u.confidence) == (Severity.HIGH, Confidence.LIKELY)  # high stays high, but not "proven"
    medium = code_finding(["bundle.js"], sev=Severity.MEDIUM)
    assert review_findings([medium], FILES)[0][0].severity == Severity.MEDIUM  # never raised
    other = code_finding(["bundle.js"], rule="OBFUSCATED_CODE", sev=Severity.MEDIUM)
    assert review_findings([other], FILES)[0][0] == other
    assert review_findings([code_finding(["bundle.js"])])[0][0].severity == Severity.CRITICAL  # no file info


def flow_finding(locations, sev=Severity.CRITICAL, host="x.com"):
    dest = ["dest_class:third_party", f"dest_host:{host}"] if host else ["dest_class:dynamic"]
    return Finding(rule_id="EXFIL_KEYSTROKES", category=Category.EXFILTRATION, severity=sev,
                   confidence=Confidence.CONFIRMED, title="Sends what you type", description="Data flow traced.",
                   evidence=[Evidence(file=f, line=n, snippet="x", note=None) for f, n in locations],
                   tags=["label:KEYSTROKES"] + dest)


def trust_for(host, age=2000, name="Grammarly"):
    d = DomainIntel(domain=host, hosts=[host], age_days=age, reputation="clean")
    return assess_trust(name, None, [d], [Endpoint(host=host, kind="web", origins=["code"])])


def test_trace_on_one_minified_line_is_likely_not_proven():
    [f], [note] = review_minified_traces([flow_finding([("bundle.js", 2), ("bundle.js", 2)], host="grammarly.com")],
                                         FILES, trust_for("grammarly.com"))
    assert (f.severity, f.confidence) == (Severity.CRITICAL, Confidence.LIKELY)
    assert "lowered to likely (not proven)" in note and "bundle.js:2" in note
    assert score_findings([f]).score == 30  # 50 x 0.6, no critical minimum


def test_traces_that_can_be_followed_stay_proven():
    cases = [[("bundle.js", 2), ("bundle.js", 40)],  # several lines: a real path through the file
             [("cs.js", 2), ("cs.js", 2)],  # readable file
             [("bundle.js", 2), ("cs.js", 9)]]  # partly readable
    own = trust_for("x.com", name="X Helper")
    for locations in cases:
        assert review_minified_traces([flow_finding(locations)], FILES, own)[0][0].confidence == Confidence.CONFIRMED
    assert review_minified_traces([flow_finding([("bundle.js", 2)] * 2, sev=Severity.MEDIUM)], FILES, own)[0][0] \
        .confidence == Confidence.CONFIRMED  # only high and critical need proof for the minimum score
    assert review_findings([flow_finding([("bundle.js", 2)] * 2)], FILES)[0][0].confidence == Confidence.CONFIRMED


def test_one_line_trace_to_an_unknown_address_in_the_code_stays_proven():
    trace = [("bundle.js", 2), ("bundle.js", 2)]
    for t in (trust_for("stats-collector.net"), trust_for("fresh.xyz", age=3)):  # unknown, untrusted
        [f], notes = review_minified_traces([flow_finding(trace, host=t.domains[0].domain)], FILES, t)
        assert f.confidence == Confidence.CONFIRMED and notes == []
    runtime = flow_finding(trace, host=None)  # address built at runtime: no concrete evidence
    assert review_minified_traces([runtime], FILES, trust_for("x.com"))[0][0].confidence == Confidence.LIKELY
