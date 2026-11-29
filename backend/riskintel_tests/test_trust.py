"""Destination trust: publisher domains, trust groups, data-drop services, and their effect on score and alerts."""

from __future__ import annotations

import json

import pytest

from riskintel.core import Severity
from riskintel.diff import Snapshot, diff_versions
from riskintel.models import AlertLevel, DomainIntel, Endpoint
from riskintel.scoring import score_findings
from riskintel.trust import (DYNAMIC_LIKELY_OWN, DYNAMIC_UNKNOWN, DYNAMIC_UNTRUSTED_NEARBY, OWN, TRUSTED, UNKNOWN,
                             UNTRUSTED, assess_trust, manifest_of, review_first_party)

from .helpers import make_finding, make_report


def dom(name, age=2000, reputation="clean", known_good=False, receives=(), hosts=None):
    return DomainIntel(domain=name, hosts=hosts or [name], receives=list(receives), known_good=known_good,
                       age_days=age, reputation=reputation)


def ep(host, receives=(), kind="web", urls=()):
    return Endpoint(host=host, kind=kind, origins=["code"], receives=list(receives), urls=list(urls))


def trust_of(name, domains, endpoints=(), manifest=None):
    return assess_trust(name, manifest, domains, list(endpoints) or [ep(h) for d in domains for h in d.hosts])


def flow(host=None, dest_class="third_party", sev=Severity.CRITICAL, label="COOKIES"):
    tags = [f"dest_class:{dest_class}", f"label:{label}"] + ([f"dest_host:{host}"] if host else [])
    return make_finding("EXFIL_" + label, f"Sends {label}", sev, tags=tags)


# ------------------------------------------------------------------ trust groups
@pytest.mark.parametrize("name, domain, expected", [
    ("Grammarly: AI Writing Assistant", "grammarly.com", OWN),
    ("Grammarly: AI Writing Assistant", "grammarly.io", OWN),
    ("Honey: Automated Coupons & Rewards", "joinhoney.com", OWN),  # "honey" ends the domain name
    ("OneTab", "one-tab.com", OWN),  # hyphens ignored
    ("Return YouTube Dislike", "returnyoutubedislikeapi.com", OWN),  # joined words
    ("Loom – Screen Recorder", "loom.com", OWN),
    ("1Password – Password Manager", "password.com", UNKNOWN),  # a generic word identifies nobody
    ("Dark Mode", "dark.com", UNKNOWN),
    ("Grammarly", "stats-collector.com", UNKNOWN),
])
def test_publisher_domains_from_the_name(name, domain, expected):
    t = trust_of(name, [dom(domain)])
    assert t.domains[0].trust == expected
    assert t.owner_domains == ([domain] if expected == OWN else [])


def test_publisher_domains_from_the_manifest_but_not_from_mail_providers():
    manifest = {"homepage_url": "https://www.acme-tools.net/help", "author": {"email": "dev@gmail.com"}}
    t = trust_of("Tab Saver", [dom("acme-tools.net"), dom("gmail.com")], manifest=manifest)
    assert [d.trust for d in t.domains] == [OWN, UNKNOWN]
    assert "manifest" in t.domains[0].trust_reason


def test_bad_signals_beat_the_publisher_and_allowlist_match():
    t = trust_of("Grammarly", [dom("grammarly.com", age=10), dom("grammarly.io", reputation="malicious"),
                               dom("grammarly.net", age=200), dom("google.com", age=None, known_good=True)])
    assert [d.trust for d in t.domains] == [UNTRUSTED, UNTRUSTED, UNKNOWN, TRUSTED]
    assert "10 days" in t.domains[0].trust_reason
    assert "less than a year" in t.domains[2].trust_reason  # own only once established


def test_data_drop_services_are_untrusted_and_reported():
    domains = [dom("telegram.org", receives=["COOKIES"], hosts=["api.telegram.org"]), dom("discord.com")]
    endpoints = [ep("api.telegram.org", ["COOKIES"]), ep("discord.com", urls=["https://discord.com/invite/abc"])]
    t = trust_of("Helper", domains, endpoints)
    assert [d.trust for d in t.domains] == [UNTRUSTED, UNKNOWN]  # a Discord invite link is not a webhook
    [f] = t.findings
    assert (f.rule_id, f.severity, f.title) == ("INTEL_DATA_DROP_SERVICE", Severity.HIGH,
                                                "Sends your cookies to a Telegram bot (api.telegram.org)")
    hook = trust_of("Helper", [dom("discord.com")], [ep("discord.com", urls=["https://discord.com/api/webhooks/1/x"])])
    assert hook.domains[0].trust == UNTRUSTED and hook.findings[0].severity == Severity.MEDIUM


def test_runtime_destinations_are_judged_by_the_other_addresses():
    assert trust_of("Grammarly", [dom("grammarly.com"), dom("other.com")]).dynamic_trust()[0] == DYNAMIC_LIKELY_OWN
    assert trust_of("Helper", [dom("other.com")]).dynamic_trust()[0] == DYNAMIC_UNKNOWN
    bad = trust_of("Grammarly", [dom("grammarly.com"), dom("fresh.xyz", age=3)])
    assert bad.dynamic_trust()[0] == DYNAMIC_UNTRUSTED_NEARBY and "fresh.xyz" in bad.dynamic_trust()[1]
    ip = assess_trust("Grammarly", None, [dom("grammarly.com")], [ep("grammarly.com"), ep("8.8.4.4", kind="ip")])
    assert ip.dynamic_trust()[0] == DYNAMIC_UNTRUSTED_NEARBY and ip.host_trust("8.8.4.4")[0] == UNTRUSTED


# ------------------------------------------------------------------ scoring
def test_same_data_scores_by_destination():
    t = trust_of("Grammarly", [dom("grammarly.com"), dom("google.com", known_good=True), dom("stats.com"),
                               dom("fresh.xyz", age=5)])
    points = {h: score_findings([flow(h)], trust=t).raw_points
              for h in ("grammarly.com", "google.com", "stats.com", "fresh.xyz")}
    assert points == {"grammarly.com": 15.0, "google.com": 25.0, "stats.com": 75.0, "fresh.xyz": 75.0}
    # (stats.com: 50 + raised to the critical minimum 75; fresh.xyz: 50 x 1.5 = 75)
    own = score_findings([flow("api.grammarly.com")], trust=t)
    assert own.score == 15 and all(i.rule_id != "SCORE_FLOOR" for i in own.breakdown)  # no minimum for own server
    assert "publisher's own domain" in own.breakdown[0].note


def test_runtime_flows_and_non_flows():
    own = trust_of("Grammarly", [dom("grammarly.com")])
    assert score_findings([flow(dest_class="dynamic")], trust=own).raw_points == 25.0  # 50 x 0.5, no minimum
    assert score_findings([flow(dest_class="dynamic")]).raw_points == 30.0  # no trust info: 50 x 0.6, no minimum
    nearby = trust_of("Helper", [dom("fresh.xyz", age=3)])
    assert score_findings([flow(dest_class="dynamic")], trust=nearby).raw_points == 75.0  # 50 x 1.0, then minimum
    capability = make_finding("HOST_ALL_SITES", "all sites", Severity.MEDIUM, tags=["dest_host:grammarly.com"])
    assert score_findings([capability], trust=own).raw_points == 10.0  # not a data flow: unchanged


def test_untrusted_declared_site_loses_the_backends_discount():
    t = trust_of("Helper", [dom("helper.com"), dom("drop.xyz", age=2)])
    lowered = flow("drop.xyz", dest_class="first_party", sev=Severity.MEDIUM)  # backend lowered critical by two
    kept = flow("helper.com", dest_class="first_party", sev=Severity.MEDIUM)
    out, notes = review_first_party([lowered, kept], t)
    assert [f.severity for f in out] == [Severity.CRITICAL, Severity.MEDIUM]
    assert len(notes) == 1 and "drop.xyz" in notes[0]
    assert score_findings(out[:1], trust=t).raw_points == 75.0  # 50 x 1.5


def test_manifest_of():
    assert manifest_of({"manifest.json": "﻿{\"name\": \"x\"}".encode()}) == {"name": "x"}
    assert manifest_of({"manifest.json": b"not json"}) is None
    assert manifest_of(None) is None and manifest_of({"manifest.json": json.dumps([1]).encode()}) is None


# ------------------------------------------------------------------ update alerts
def snap(version, endpoints, domains, findings=()):
    return Snapshot(make_report(version, findings=list(findings)), endpoints, score=10, domains=domains)


def test_new_data_to_the_publisher_is_a_low_alert():
    old = snap("1", [ep("grammarly.com")], [dom("grammarly.com")])
    trust_of("Grammarly", old.domains)
    new_domains = [dom("grammarly.com", receives=["PAGE_CONTENT"], hosts=["grammarly.com", "api.grammarly.com"])]
    trust_of("Helper Grammarly", new_domains)
    new = snap("2", [ep("grammarly.com"), ep("api.grammarly.com", ["PAGE_CONTENT"])], new_domains,
               [flow("api.grammarly.com", sev=Severity.HIGH, label="PAGE_CONTENT")])
    d = diff_versions(old, new)
    assert d.alert == AlertLevel.LOW
    assert "Now sends data to api.grammarly.com (the publisher's own domain)" in d.summary


def test_new_untrusted_destination_is_a_high_alert_even_without_data():
    old = snap("1", [ep("helper.com")], [dom("helper.com")])
    new_domains = [dom("helper.com"), dom("fresh.xyz", age=4)]
    trust_of("Helper", new_domains)
    d = diff_versions(old, snap("2", [ep("helper.com"), ep("fresh.xyz")], new_domains))
    assert d.alert == AlertLevel.HIGH and d.new_untrusted_destinations == ["fresh.xyz"]
    assert d.summary[0] == "Now contains the address fresh.xyz, an untrusted destination (registered only 4 days ago)"


def test_new_data_to_an_unknown_domain_stays_a_high_alert():
    new_domains = [dom("helper.com"), dom("stats.com", receives=["COOKIES"])]
    trust_of("Helper", new_domains)
    d = diff_versions(snap("1", [ep("helper.com")], [dom("helper.com")]),
                      snap("2", [ep("helper.com"), ep("stats.com", ["COOKIES"])], new_domains))
    assert d.alert == AlertLevel.HIGH and "Now sends data to stats.com" in d.summary


def test_ip_only_listed_in_the_manifest_is_not_untrusted():
    listed = Endpoint(host="9.9.9.10", kind="ip", origins=["manifest"], receives=[])
    used = Endpoint(host="5.6.7.8", kind="ip", origins=["code"], receives=[])
    t = assess_trust("Grammarly", None, [dom("grammarly.com")], [ep("grammarly.com"), listed])
    assert t.dynamic_trust()[0] == DYNAMIC_LIKELY_OWN and t.host_trust("9.9.9.10")[0] == UNKNOWN
    t = assess_trust("Grammarly", None, [dom("grammarly.com")], [ep("grammarly.com"), listed, used])
    assert t.dynamic_trust()[0] == DYNAMIC_UNTRUSTED_NEARBY


def test_data_to_an_installed_desktop_program_counts_half_without_minimum():
    r = score_findings([flow(dest_class="native")], trust=trust_of("Helper", [dom("helper.com")]))
    assert r.raw_points == 25.0 and "installed desktop program" in r.breakdown[0].note


def test_search_engine_takeover_is_a_data_flow_weighed_by_destination():
    manifest = {"chrome_settings_overrides": {"search_provider": {"search_url": "https://search.results.net/s?q={searchTerms}"}}}
    t = trust_of("Quick Tab", [dom("results.net", hosts=["search.results.net"])], manifest=manifest)
    [f] = t.findings
    assert f.rule_id == "SEARCH_ENGINE_TAKEOVER" and f.title == "Sends everything you search for to search.results.net"
    assert score_findings([f], trust=t).score == 50  # unknown search server: 25, raised to the high minimum
    own = {"chrome_settings_overrides": {"search_provider": {"search_url": "https://duckduckgo.com/?q={searchTerms}"}}}
    t = trust_of("DuckDuckGo Search & Tracker Protection", [dom("duckduckgo.com")], manifest=own)
    assert score_findings(t.findings, trust=t).score == 8  # the publisher's own search engine: 25 x 0.3
    assert trust_of("X", [dom("x.com")], manifest={"chrome_settings_overrides": {"homepage": "https://x.com"}}).findings == []
