from __future__ import annotations

import pytest

from riskintel.core import Category, Confidence, Evidence, Finding, Severity
from riskintel.endpoints import extract_endpoints, normalize_host


def flow(host: str, label: str = "COOKIES") -> Finding:
    return Finding(rule_id="EXFIL_COOKIES", category=Category.EXFILTRATION, severity=Severity.CRITICAL,
                   confidence=Confidence.CONFIRMED, title="t", description="d",
                   evidence=[Evidence(file="bg.js", line=7)],
                   tags=[f"label:{label}", "dest_class:third_party", f"dest_host:{host}"])


def hosts(files, findings=()):
    return {e.host: e for e in extract_endpoints({k: v.encode() for k, v in files.items()}, list(findings))}


@pytest.mark.parametrize("raw,expected", [
    ("API.Example-Shop.com", "api.example-shop.com"),
    ("cdn.foo.io:8443", "cdn.foo.io"),
    ("*.tracker.net", "tracker.net"),
    ("localhost", "localhost"),
    ("10.0.0.5", "10.0.0.5"),
    ("extensions", None),            # from chrome://extensions
    ("www.w3.org", None),            # namespace, not a server
    ("${host}.evil.com", None),      # template placeholder
    ("file.min.js", "file.min.js"),  # looks like a host; only collected when written as a URL
    ("1.2.3", None),
    ("", None),
])
def test_normalize_host(raw, expected):
    assert normalize_host(raw) == expected


def test_urls_in_code_are_found_with_line_numbers():
    found = hosts({"bg.js": "let a = 1;\nfetch('https://api.stats-collector.com/v1/log?x=1');\n"})
    e = found["api.stats-collector.com"]
    assert (e.file, e.line, e.origins, e.kind) == ("bg.js", 2, ["code"], "web")
    assert e.urls == ["https://api.stats-collector.com/v1/log?x=1"]


def test_mentions_of_one_host_are_merged():
    found = hosts({"a.js": "'https://x.com/1' 'https://x.com/2'", "b.html": "<script src='https://x.com/3'>"})
    assert found["x.com"].occurrences == 3 and len(found["x.com"].urls) == 3


def test_comments_and_noise_are_ignored():
    code = ("/*! license: see https://opensource-licenses.com */\n"
            "// docs at https://docs.somelib.dev\n"
            "el.setAttribute('xmlns', 'http://www.w3.org/2000/svg');\n"
            "chrome.tabs.create({url: 'chrome://extensions'});\n")
    assert hosts({"a.js": code}) == {}


def test_locales_are_skipped_and_manifest_is_marked():
    found = hosts({"_locales/en/messages.json": '"https://help.vendor.com"',
                   "manifest.json": '{"update_url": "https://clients2.google.com/service/update2/crx"}'})
    assert list(found) == ["clients2.google.com"] and found["clients2.google.com"].origins == ["manifest"]


def test_flow_hosts_add_received_data_and_sort_first():
    files = {"bg.js": "'https://popular-cdn.com/a' 'https://popular-cdn.com/b' 'https://collect.bad.io/'"}
    endpoints = extract_endpoints({k: v.encode() for k, v in files.items()}, [flow("collect.bad.io")])
    assert endpoints[0].host == "collect.bad.io"
    assert endpoints[0].receives == ["COOKIES"] and endpoints[0].origins == ["code", "flow"]


def test_flow_only_host_takes_location_from_evidence():
    e = hosts({}, [flow("runtime-built.xyz", "KEYSTROKES")])["runtime-built.xyz"]
    assert (e.file, e.line, e.receives, e.origins) == ("bg.js", 7, ["KEYSTROKES"], ["flow"])


def test_invalid_flow_host_is_dropped():
    assert hosts({}, [flow("extensions")]) == {}


def test_local_destinations_are_kept_and_marked():
    found = hosts({"c.js": "fetch('http://localhost:9999/steal'); fetch('http://192.168.1.4/x');"})
    assert found["localhost"].kind == "local" and found["192.168.1.4"].kind == "local"
