from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from riskintel.config import RiskSettings
from riskintel.core import Confidence, Severity
from riskintel.intel.checker import IntelChecker
from riskintel.intel.domains import registrable_domain
from riskintel.intel.rdap import parse_registration
from riskintel.intel.reputation import SafeBrowsing, VirusTotal, verdict_from_engine_counts
from riskintel.intel.cache import IntelCache
from riskintel.models import Endpoint
from riskintel.scoring import score_findings

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


def rdap_body(days_old: int) -> dict:
    date = (NOW - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"events": [{"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
                       {"eventAction": "registration", "eventDate": date}]}


BOOTSTRAP = {"services": [[["com", "net"], ["http://old.example/", "https://rdap.registry-a.test/v1/"]],
                          [["xyz"], ["https://rdap.registry-b.test/"]]]}


class FakeNet:
    """Fake internet: IANA bootstrap + registries answering from a {domain: age in days} table."""

    def __init__(self, ages: dict[str, int], fail: set[str] = frozenset(), rate_limit_after: int | None = None):
        self.ages, self.fail, self.rate_limit_after, self.requests = ages, fail, rate_limit_after, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "bootstrap.test":
            return httpx.Response(200, json=BOOTSTRAP)
        self.requests.append(str(request.url))
        if self.rate_limit_after is not None and len(self.requests) > self.rate_limit_after:
            return httpx.Response(429)
        domain = request.url.path.rsplit("/", 1)[-1]
        if domain in self.fail:
            raise httpx.ConnectError("down")
        if domain not in self.ages:
            return httpx.Response(404)
        return httpx.Response(200, json=rdap_body(self.ages[domain]))


def make_checker(tmp_path: Path, net: FakeNet | None, blocklist=(), rdap_limit=25, bootstrap=False) -> IntelChecker:
    (tmp_path / "good.txt").write_text("google.com\ngoogleapis.com\n", encoding="utf-8")
    (tmp_path / "bad.txt").write_text("\n".join(blocklist), encoding="utf-8")
    cfg = RiskSettings(intel_cache_dir=tmp_path / "cache", offline=net is None,
                       known_good_file=tmp_path / "good.txt", blocklist_file=tmp_path / "bad.txt",
                       rdap_bootstrap_url="https://bootstrap.test/dns.json" if bootstrap else "",
                       rdap_fallback_url="https://rdap.test/domain/{domain}", rdap_lookups_per_audit=rdap_limit,
                       safe_browsing_key="", virustotal_key="")
    client = httpx.Client(transport=httpx.MockTransport(net)) if net else None
    return IntelChecker(cfg, client)


def ep(host: str, receives=(), kind="web", occurrences=1) -> Endpoint:
    return Endpoint(host=host, kind=kind, origins=["code"], receives=list(receives), occurrences=occurrences)


@pytest.mark.parametrize("host,expected", [
    ("d.joinhoney.com", "joinhoney.com"), ("news.bbc.co.uk", "bbc.co.uk"),
    ("foo.github.io", "foo.github.io"), ("localhost", None), ("10.0.0.1", None),
])
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


def test_parse_registration_picks_registration_event():
    assert parse_registration(rdap_body(9)) == NOW - timedelta(days=9)
    assert parse_registration({"events": []}) is None


def test_new_domain_receiving_cookies_is_high_and_explained(tmp_path):
    checker = make_checker(tmp_path, FakeNet({"evil-collect.xyz": 9}))
    result = checker.assess([ep("api.evil-collect.xyz", ["COOKIES"])], now=NOW)
    (f,) = result.findings
    assert (f.rule_id, f.severity, f.confidence) == ("INTEL_NEW_DOMAIN", Severity.HIGH, Confidence.CONFIRMED)
    assert f.title == "Sends your cookies to a domain registered 9 days ago (evil-collect.xyz)"
    assert result.domains[0].hosts == ["api.evil-collect.xyz"] and result.domains[0].age_days == 9
    assert score_findings(result.findings).score >= 50  # the scorer's floor for a confirmed high finding


def test_young_mentioned_domain_is_only_low(tmp_path):
    result = make_checker(tmp_path, FakeNet({"newish.com": 100})).assess([ep("newish.com")], now=NOW)
    assert [(f.rule_id, f.severity) for f in result.findings] == [("INTEL_YOUNG_DOMAIN", Severity.LOW)]


def test_old_domain_gives_no_finding(tmp_path):
    result = make_checker(tmp_path, FakeNet({"oldshop.com": 4000})).assess([ep("oldshop.com", ["BROWSING"])], now=NOW)
    assert result.findings == [] and result.domains[0].age_days == 4000


def test_allowlisted_domain_is_never_looked_up(tmp_path):
    net = FakeNet({})
    result = make_checker(tmp_path, net).assess([ep("clients2.google.com", ["BROWSING"])], now=NOW)
    assert net.requests == []
    assert result.domains[0].known_good and result.domains[0].reputation == "clean"


def test_answers_are_cached_between_audits(tmp_path):
    net = FakeNet({"evil-collect.xyz": 9})
    make_checker(tmp_path, net).assess([ep("evil-collect.xyz")], now=NOW)
    make_checker(tmp_path, net).assess([ep("evil-collect.xyz")], now=NOW)
    assert len(net.requests) == 1


def test_lookup_limit_checks_data_receivers_first_and_warns(tmp_path):
    net = FakeNet({"mentioned.com": 5, "receiver.com": 5})
    result = make_checker(tmp_path, net, rdap_limit=1).assess(
        [ep("mentioned.com", occurrences=50), ep("receiver.com", ["COOKIES"])], now=NOW)
    assert net.requests == ["https://rdap.test/domain/receiver.com"]
    assert any("not age-checked yet" in w for w in result.warnings)
    assert {d.domain: d.checked for d in result.domains} == {"receiver.com": True, "mentioned.com": False}


def test_bootstrap_sends_queries_to_the_registry_and_skips_tlds_without_rdap(tmp_path):
    net = FakeNet({"shop.com": 4000, "evil.xyz": 3})
    result = make_checker(tmp_path, net, bootstrap=True).assess(
        [ep("shop.com"), ep("evil.xyz", ["COOKIES"]), ep("startup.io")], now=NOW)
    assert sorted(net.requests) == ["https://rdap.registry-a.test/v1/domain/shop.com",  # https server preferred
                                    "https://rdap.registry-b.test/domain/evil.xyz"]     # .io: no request at all
    assert {d.domain: d.age_days for d in result.domains} == {"evil.xyz": 3, "shop.com": 4000, "startup.io": None}


def test_rate_limit_stops_lookups_and_is_retried_next_audit(tmp_path):
    net = FakeNet({"a.com": 900, "b.com": 900, "c.com": 900}, rate_limit_after=1)
    first = make_checker(tmp_path, net).assess([ep("a.com"), ep("b.com"), ep("c.com")], now=NOW)
    assert len(net.requests) == 2  # one answer, one 429, then no further requests
    assert [d.checked for d in first.domains] == [True, False, False]
    net.rate_limit_after = None
    second = make_checker(tmp_path, net).assess([ep("a.com"), ep("b.com"), ep("c.com")], now=NOW)
    assert all(d.age_days == 900 for d in second.domains)  # the 429s were not cached as failures


def test_listed_only_hosts_are_not_looked_up_or_scored(tmp_path):
    net = FakeNet({"blocked-tracker.com": 2})
    listed = Endpoint(host="blocked-tracker.com", kind="web", origins=["code"], listed_only=True)
    result = make_checker(tmp_path, net, blocklist=["blocked-tracker.com"]).assess([listed], now=NOW)
    assert net.requests == [] and result.domains == [] and result.findings == []


def test_safe_browsing_never_sends_non_web_urls(tmp_path):
    sent = []

    def handler(request):
        sent.extend(e["url"] for e in __import__("json").loads(request.content)["threatInfo"]["threatEntries"])
        return httpx.Response(200, json={})

    sb = SafeBrowsing("key", httpx.Client(transport=httpx.MockTransport(handler)), IntelCache(tmp_path))
    result = sb.check(["z.net"], {"z.net": ["wss://s.z.net/", "https://z.net/a"]})
    assert sent == ["http://z.net/", "https://z.net/a"] and result.error is None


def test_allowlist_covers_subdomains_on_shared_suffixes(tmp_path):
    net = FakeNet({})
    result = make_checker(tmp_path, net).assess([ep("fonts.googleapis.com")], now=NOW)
    assert result.domains[0].known_good and net.requests == []


def test_network_errors_and_unknown_domains_do_not_crash(tmp_path):
    result = make_checker(tmp_path, FakeNet({}, fail={"down.com"})).assess(
        [ep("down.com"), ep("unregistered-name.com")], now=NOW)
    assert result.findings == [] and all(d.age_days is None for d in result.domains)


def test_blocklisted_domain(tmp_path):
    checker = make_checker(tmp_path, None, blocklist=["bad-c2.net"])
    sent = checker.assess([ep("x.bad-c2.net", ["KEYSTROKES"])], now=NOW).findings[0]
    mentioned = checker.assess([ep("x.bad-c2.net")], now=NOW).findings[0]
    assert (sent.rule_id, sent.severity, sent.confidence) == ("INTEL_MALICIOUS_DOMAIN", Severity.CRITICAL, Confidence.CONFIRMED)
    assert sent.title == "Sends what you type to a domain flagged as malicious (bad-c2.net)"
    assert (mentioned.severity, mentioned.confidence) == (Severity.HIGH, Confidence.LIKELY)


def test_offline_mode_warns_and_makes_no_requests(tmp_path):
    result = make_checker(tmp_path, None).assess([ep("anything.com")], now=NOW)
    assert any("offline" in w for w in result.warnings)


def test_ip_destination_and_local_hosts(tmp_path):
    result = make_checker(tmp_path, None).assess(
        [ep("45.9.20.11", ["COOKIES"], kind="ip"), ep("localhost", ["COOKIES"], kind="local")], now=NOW)
    assert [f.rule_id for f in result.findings] == ["INTEL_IP_DESTINATION"]
    assert result.domains == []


@pytest.mark.parametrize("mal,sus,expected", [(0, 0, "clean"), (1, 0, "suspicious"), (0, 2, "suspicious"), (2, 0, "malicious")])
def test_virustotal_verdict_thresholds(mal, sus, expected):
    assert verdict_from_engine_counts(mal, sus) == expected


def test_virustotal_respects_budget_and_cache(tmp_path):
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 3}}}})

    vt = VirusTotal("key", httpx.Client(transport=httpx.MockTransport(handler)), IntelCache(tmp_path), lookups_per_audit=2)
    assert vt.check(["a.com", "b.com", "c.com"]).verdicts == {"a.com": "malicious", "b.com": "malicious"}
    assert len(calls) == 2
    assert vt.check(["a.com"]).verdicts == {"a.com": "malicious"} and len(calls) == 2  # served from cache


def test_safe_browsing_checks_domain_roots_and_code_urls(tmp_path):
    sent = []

    def handler(request):
        entries = [e["url"] for e in __import__("json").loads(request.content)["threatInfo"]["threatEntries"]]
        sent.extend(entries)
        return httpx.Response(200, json={"matches": [
            {"threatType": "SOCIAL_ENGINEERING", "threat": {"url": "http://phish.com/"}},
            {"threatType": "MALWARE", "threat": {"url": "https://files.host.com/s/payload.js"}}]})

    sb = SafeBrowsing("key", httpx.Client(transport=httpx.MockTransport(handler)), IntelCache(tmp_path))
    result = sb.check(["phish.com", "host.com", "fine.com"], {"host.com": ["https://files.host.com/s/payload.js"]})
    assert result.verdicts == {"phish.com": "malicious", "host.com": "malicious", "fine.com": "clean"}
    assert "https://files.host.com/s/payload.js" in sent and result.error is None


def test_safe_browsing_reports_a_bad_key_instead_of_saying_clean(tmp_path):
    def handler(request):
        return httpx.Response(400, json={"error": {"code": 400, "message": "API key not valid."}})

    sb = SafeBrowsing("bad", httpx.Client(transport=httpx.MockTransport(handler)), IntelCache(tmp_path))
    result = sb.check(["a.com"])
    assert result.verdicts == {} and result.error == "HTTP 400 API key not valid."


def test_provider_failure_becomes_a_warning(tmp_path):
    def handler(request):
        if "safebrowsing" in request.url.host:
            return httpx.Response(403, json={"error": {"message": "quota exceeded"}})
        return httpx.Response(404)

    (tmp_path / "good.txt").write_text("", encoding="utf-8")
    cfg = RiskSettings(intel_cache_dir=tmp_path / "c", offline=False, known_good_file=tmp_path / "good.txt",
                       blocklist_file=tmp_path / "none.txt", rdap_bootstrap_url="", safe_browsing_key="k",
                       virustotal_key="")
    result = IntelChecker(cfg, httpx.Client(transport=httpx.MockTransport(handler))).assess([ep("a.com")], now=NOW)
    assert any("'safe_browsing' failed: HTTP 403 quota exceeded" in w for w in result.warnings)
    assert result.domains[0].reputation == "unknown"
