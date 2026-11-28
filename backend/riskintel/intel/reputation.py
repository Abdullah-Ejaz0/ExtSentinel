"""Reputation providers. Each answers: is this domain malicious, suspicious or clean?

A provider only returns verdicts for domains it actually has an answer for;
"no answer" means unknown, never clean. A failure (bad key, quota, network)
is returned as `error`, so the report can say the check did not happen.

To add a service, write a class with `name` and
`check(domains, urls) -> ProviderResult` and register it in build_providers().
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

import httpx

from .. import __version__
from .cache import IntelCache, LookupBudget

MALICIOUS, SUSPICIOUS, CLEAN = "malicious", "suspicious", "clean"
VERDICT_RANK = {"unknown": 0, CLEAN: 1, SUSPICIOUS: 2, MALICIOUS: 3}
REPUTATION_TTL = 86400


@dataclass
class ProviderResult:
    verdicts: dict[str, str] = field(default_factory=dict)
    error: str | None = None


class ReputationProvider(Protocol):
    name: str

    def check(self, domains: list[str], urls: dict[str, list[str]] | None = None) -> ProviderResult: ...


class LocalBlocklist:
    """Domains listed in a local file. Offline; a missing entry says nothing."""

    name = "blocklist"

    def __init__(self, domains: set[str]) -> None:
        self.domains = domains

    def check(self, domains: list[str], urls: dict[str, list[str]] | None = None) -> ProviderResult:
        return ProviderResult({d: MALICIOUS for d in domains if d in self.domains})


class SafeBrowsing:
    """Google Safe Browsing v4 Lookup API (free key; non-commercial use).

    Safe Browsing lists whole sites and also single pages, so for every domain
    we ask about its root and about the example URLs found in the code.
    """

    name = "safe_browsing"
    URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    THREAT_VERDICT = {
        "MALWARE": MALICIOUS,
        "SOCIAL_ENGINEERING": MALICIOUS,
        "UNWANTED_SOFTWARE": SUSPICIOUS,
        "POTENTIALLY_HARMFUL_APPLICATION": SUSPICIOUS,
    }
    MAX_ENTRIES = 500  # API limit per request

    def __init__(self, key: str, client: httpx.Client, cache: IntelCache) -> None:
        self.key, self.client, self.cache = key, client, cache

    def check(self, domains: list[str], urls: dict[str, list[str]] | None = None) -> ProviderResult:
        result = ProviderResult()
        entries: list[tuple[str, str]] = []  # (url to check, domain it belongs to)
        for d in domains:
            cached = self.cache.get(self.name, d, REPUTATION_TTL)
            if cached:
                result.verdicts[d] = cached
                continue
            # Safe Browsing rejects the whole request if any entry is not an http(s) URL (e.g. wss://).
            web_urls = [u for u in (urls or {}).get(d, []) if u.lower().startswith(("http://", "https://"))]
            for url in dict.fromkeys([f"http://{d}/"] + web_urls):
                entries.append((url, d))
        for start in range(0, len(entries), self.MAX_ENTRIES):
            batch = entries[start:start + self.MAX_ENTRIES]
            verdicts, error = self._lookup(batch)
            if error:
                result.error = error
                break
            result.verdicts.update(verdicts)
        return result

    def _lookup(self, batch: list[tuple[str, str]]) -> tuple[dict[str, str], str | None]:
        body = {
            "client": {"clientId": "extsentinel", "clientVersion": __version__},
            "threatInfo": {
                "threatTypes": list(self.THREAT_VERDICT),
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url} for url, _ in batch],
            },
        }
        try:
            resp = self.client.post(self.URL, params={"key": self.key}, json=body)
            data = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            return {}, f"request failed ({type(exc).__name__})"
        if resp.status_code != 200:
            message = data.get("error", {}).get("message", "") if isinstance(data, dict) else ""
            return {}, f"HTTP {resp.status_code} {message}".strip()

        owner = {url: d for url, d in batch}
        verdicts = {d: CLEAN for _, d in batch}
        for m in data.get("matches", []):
            domain = owner.get(m.get("threat", {}).get("url", ""))
            verdict = self.THREAT_VERDICT.get(m.get("threatType"), SUSPICIOUS)
            if domain and VERDICT_RANK[verdict] > VERDICT_RANK[verdicts[domain]]:
                verdicts[domain] = verdict
        for d, v in verdicts.items():
            self.cache.put(self.name, d, v)
        return verdicts, None


class VirusTotal:
    """VirusTotal v3 domain report. Free key: 4 lookups/minute, so a per-audit budget applies."""

    name = "virustotal"
    URL = "https://www.virustotal.com/api/v3/domains/{domain}"

    def __init__(self, key: str, client: httpx.Client, cache: IntelCache, lookups_per_audit: int) -> None:
        self.key, self.client, self.cache, self.lookups_per_audit = key, client, cache, lookups_per_audit

    def check(self, domains: list[str], urls: dict[str, list[str]] | None = None) -> ProviderResult:
        budget = LookupBudget(self.lookups_per_audit)
        result = ProviderResult()
        for d in domains:  # callers pass the most important domains first
            cached = self.cache.get(self.name, d, REPUTATION_TTL)
            if cached:
                result.verdicts[d] = cached
            elif budget.take():
                verdict, error = self._lookup(d)
                if error:
                    result.error = error
                    break
                if verdict:
                    result.verdicts[d] = verdict
        return result

    def _lookup(self, domain: str) -> tuple[str | None, str | None]:
        try:
            resp = self.client.get(self.URL.format(domain=domain), headers={"x-apikey": self.key})
        except httpx.HTTPError as exc:
            return None, f"request failed ({type(exc).__name__})"
        if resp.status_code == 404:
            return None, None  # VirusTotal has never seen the domain
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}"
        try:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        except (ValueError, KeyError, TypeError):
            return None, "unexpected response"
        verdict = verdict_from_engine_counts(stats.get("malicious", 0), stats.get("suspicious", 0))
        self.cache.put(self.name, domain, verdict)
        return verdict, None


def verdict_from_engine_counts(malicious: int, suspicious: int) -> str:
    """One engine alone is often a false alarm, so 'malicious' needs two."""
    if malicious >= 2:
        return MALICIOUS
    if malicious == 1 or suspicious >= 2:
        return SUSPICIOUS
    return CLEAN


def build_providers(cfg, client: httpx.Client | None, cache: IntelCache, blocklist: set[str]) -> list:
    providers: list = [LocalBlocklist(blocklist)]
    if client is not None and cfg.safe_browsing_key:
        providers.append(SafeBrowsing(cfg.safe_browsing_key, client, cache))
    if client is not None and cfg.virustotal_key:
        providers.append(VirusTotal(cfg.virustotal_key, client, cache, cfg.virustotal_lookups_per_audit))
    return providers
