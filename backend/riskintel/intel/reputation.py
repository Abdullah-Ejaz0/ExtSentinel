"""Reputation providers. Each answers: is this domain malicious, suspicious or clean?

A provider only returns verdicts for domains it actually has an answer for;
"no answer" means unknown, never clean. To add a service, write a class with
`name` and `check(domains) -> {domain: verdict}` and register it in build_providers().
"""

from __future__ import annotations

from typing import Protocol

import httpx

from .. import __version__
from .cache import IntelCache, LookupBudget

MALICIOUS, SUSPICIOUS, CLEAN = "malicious", "suspicious", "clean"
VERDICT_RANK = {"unknown": 0, CLEAN: 1, SUSPICIOUS: 2, MALICIOUS: 3}
REPUTATION_TTL = 86400


class ReputationProvider(Protocol):
    name: str

    def check(self, domains: list[str]) -> dict[str, str]: ...


class LocalBlocklist:
    """Domains listed in a local file. Offline; a missing entry says nothing."""

    name = "blocklist"

    def __init__(self, domains: set[str]) -> None:
        self.domains = domains

    def check(self, domains: list[str]) -> dict[str, str]:
        return {d: MALICIOUS for d in domains if d in self.domains}


class SafeBrowsing:
    """Google Safe Browsing v4 Lookup API (free key; non-commercial use)."""

    name = "safe_browsing"
    URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    THREAT_VERDICT = {
        "MALWARE": MALICIOUS,
        "SOCIAL_ENGINEERING": MALICIOUS,
        "UNWANTED_SOFTWARE": SUSPICIOUS,
        "POTENTIALLY_HARMFUL_APPLICATION": SUSPICIOUS,
    }
    MAX_BATCH = 500

    def __init__(self, key: str, client: httpx.Client, cache: IntelCache) -> None:
        self.key, self.client, self.cache = key, client, cache

    def check(self, domains: list[str]) -> dict[str, str]:
        verdicts = {}
        todo = []
        for d in domains:
            cached = self.cache.get(self.name, d, REPUTATION_TTL)
            if cached:
                verdicts[d] = cached
            else:
                todo.append(d)
        for start in range(0, len(todo), self.MAX_BATCH):
            verdicts.update(self._lookup(todo[start:start + self.MAX_BATCH]))
        return verdicts

    def _lookup(self, batch: list[str]) -> dict[str, str]:
        body = {
            "client": {"clientId": "extsentinel", "clientVersion": __version__},
            "threatInfo": {
                "threatTypes": list(self.THREAT_VERDICT),
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": f"http://{d}/"} for d in batch],
            },
        }
        try:
            resp = self.client.post(self.URL, params={"key": self.key}, json=body)
            resp.raise_for_status()
            matches = resp.json().get("matches", [])
        except (httpx.HTTPError, ValueError):
            return {}
        verdicts = {d: CLEAN for d in batch}
        for m in matches:
            host = m.get("threat", {}).get("url", "").split("://", 1)[-1].split("/", 1)[0]
            verdict = self.THREAT_VERDICT.get(m.get("threatType"), SUSPICIOUS)
            if host in verdicts and VERDICT_RANK[verdict] > VERDICT_RANK[verdicts[host]]:
                verdicts[host] = verdict
        for d, v in verdicts.items():
            self.cache.put(self.name, d, v)
        return verdicts


class VirusTotal:
    """VirusTotal v3 domain report. Free key: 4 lookups/minute, so a per-audit budget applies."""

    name = "virustotal"
    URL = "https://www.virustotal.com/api/v3/domains/{domain}"

    def __init__(self, key: str, client: httpx.Client, cache: IntelCache, lookups_per_audit: int) -> None:
        self.key, self.client, self.cache, self.lookups_per_audit = key, client, cache, lookups_per_audit

    def check(self, domains: list[str]) -> dict[str, str]:
        budget = LookupBudget(self.lookups_per_audit)
        verdicts = {}
        for d in domains:  # callers pass the most important domains first
            cached = self.cache.get(self.name, d, REPUTATION_TTL)
            if cached:
                verdicts[d] = cached
            elif budget.take():
                verdict = self._lookup(d)
                if verdict:
                    verdicts[d] = verdict
        return verdicts

    def _lookup(self, domain: str) -> str | None:
        try:
            resp = self.client.get(self.URL.format(domain=domain), headers={"x-apikey": self.key})
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        except (httpx.HTTPError, ValueError, KeyError):
            return None
        verdict = verdict_from_engine_counts(stats.get("malicious", 0), stats.get("suspicious", 0))
        self.cache.put(self.name, domain, verdict)
        return verdict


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
