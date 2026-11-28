from __future__ import annotations

from datetime import datetime, timezone

from riskintel.core import Category, Confidence, ExtensionReport, Finding, Severity
from riskintel.diff import Snapshot, diff_versions
from riskintel.models import AlertLevel, Endpoint


def report(version, permissions=(), hosts=(), optional=(), findings=()) -> ExtensionReport:
    return ExtensionReport.model_validate({
        "extension_id": "a" * 32, "name": "Helper", "version": version, "manifest_version": 3,
        "source": "webstore", "package_sha256": "0" * 64, "analyzed_at": datetime(2026, 11, 1, tzinfo=timezone.utc),
        "analyzer_version": "0.1.0", "mode": "dataflow", "findings": list(findings),
        "coverage": {"parser": "tree-sitter", "js_files": 1, "parsed_files": 1, "fallback_files": [],
                     "obfuscated_files": [], "library_files": []},
        "permissions": list(permissions), "host_permissions": list(hosts),
        "optional_permissions": list(optional), "files": [],
    })


def finding(rule, title, sev=Severity.MEDIUM, cat=Category.EXFILTRATION) -> Finding:
    return Finding(rule_id=rule, category=cat, severity=sev, confidence=Confidence.CONFIRMED, title=title, description="")


def ep(host, receives=()) -> Endpoint:
    return Endpoint(host=host, kind="web", origins=["code"], receives=list(receives))


def test_identical_versions_raise_no_alert():
    snap = Snapshot(report("1.0", ["storage"], findings=[finding("PERM_X", "x")]), [ep("a.com")], score=5)
    d = diff_versions(snap, Snapshot(report("1.1", ["storage"], findings=[finding("PERM_X", "x")]), [ep("a.com")], score=5))
    assert d.alert == AlertLevel.NONE and d.summary == ["No new permissions, domains or risky behaviour"]


def test_sold_extension_update_is_a_high_alert():
    old = Snapshot(report("3.1", ["storage"], ["https://helper.com/*"]), [ep("helper.com")], score=4)
    cookies = finding("EXFIL_COOKIES", "Sends your browser cookies to stats-hub.xyz", Severity.CRITICAL)
    new = Snapshot(report("3.2", ["storage", "cookies"], ["<all_urls>"], findings=[cookies]),
                   [ep("helper.com"), ep("stats-hub.xyz", ["COOKIES"])], score=88)
    d = diff_versions(old, new)
    assert d.alert == AlertLevel.HIGH and d.gained_all_sites
    assert d.added_permissions == ["cookies"] and d.added_host_permissions == ["<all_urls>"]
    assert d.new_data_destinations == ["stats-hub.xyz"] and d.score_change == 84
    assert d.summary[:2] == ["Can now read and change your data on all websites",
                             "New: Sends your browser cookies to stats-hub.xyz"]
    assert not any(line.startswith("Now sends data to stats-hub.xyz") for line in d.summary)  # already said
    assert "Risk score rose from 4 to 88" in d.summary


def test_all_sites_via_content_script_finding_counts():
    old = Snapshot(report("1"))
    new = Snapshot(report("2", findings=[finding("CONTENT_SCRIPT_ALL_SITES", "Runs its own code inside every website",
                                                 Severity.LOW, Category.CONTENT_SCRIPT)]))
    assert diff_versions(old, new).gained_all_sites


def test_only_new_mentions_are_a_low_alert():
    d = diff_versions(Snapshot(report("1"), [ep("a.com")]), Snapshot(report("2"), [ep("a.com"), ep("cdn.b.com")]))
    assert d.alert == AlertLevel.LOW and d.summary == ["Refers to 1 new domain(s): cdn.b.com"]


def test_existing_host_receiving_new_data_is_flagged():
    d = diff_versions(Snapshot(report("1"), [ep("api.x.com", ["BROWSING"])]),
                      Snapshot(report("2"), [ep("api.x.com", ["BROWSING", "KEYSTROKES"])]))
    assert d.new_data_destinations == ["api.x.com"] and d.alert == AlertLevel.HIGH


def test_severity_increase_counts_as_new_but_same_finding_with_other_number_does_not():
    old = [finding("EXFIL_PAGE_URL", "Sends page URLs", Severity.MEDIUM),
           finding("INTEL_YOUNG_DOMAIN", "Refers to a domain registered 40 days ago (n.com)", Severity.LOW)]
    new = [finding("EXFIL_PAGE_URL", "Sends page URLs", Severity.HIGH),
           finding("INTEL_YOUNG_DOMAIN", "Refers to a domain registered 70 days ago (n.com)", Severity.LOW)]
    d = diff_versions(Snapshot(report("1", findings=old)), Snapshot(report("2", findings=new)))
    assert [(f.rule_id, f.severity) for f in d.new_findings] == [("EXFIL_PAGE_URL", Severity.HIGH)]
    assert d.alert == AlertLevel.HIGH


def test_intel_findings_are_compared_too():
    young = finding("INTEL_NEW_DOMAIN", "Sends your cookies to a domain registered 3 days ago (z.xyz)", Severity.HIGH)
    d = diff_versions(Snapshot(report("1")), Snapshot(report("2"), extra_findings=[young]))
    assert d.new_findings == [young]


def test_removed_things_are_reported_as_good_news():
    old = Snapshot(report("1", ["cookies", "storage"], findings=[finding("EXFIL_COOKIES", "Sends cookies")]),
                   [ep("old.com")], score=60)
    new = Snapshot(report("2", ["storage"]), [], score=10)
    d = diff_versions(old, new)
    assert d.alert == AlertLevel.NONE
    assert d.removed_permissions == ["cookies"] and d.removed_endpoints == ["old.com"]
    assert d.resolved_findings == ["Sends cookies"]
    assert d.summary == ["Risk score fell from 60 to 10", "Removed permissions: cookies"]


def test_info_findings_are_ignored():
    d = diff_versions(Snapshot(report("1")),
                      Snapshot(report("2", findings=[finding("MINIFIED_CODE", "3 minified", Severity.INFO)])))
    assert d.new_findings == [] and d.alert == AlertLevel.NONE
