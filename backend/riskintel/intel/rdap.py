"""Domain registration date through RDAP (the registries' official JSON successor to WHOIS).

Each TLD's registry runs its own RDAP server. IANA publishes which server
handles which TLD (the "bootstrap" file), so we ask the registry directly:
.com -> rdap.verisign.com, .uk -> rdap.nominet.uk, ...
TLDs missing from the bootstrap (.io, .gl, ...) have no RDAP; their age stays unknown.
If the bootstrap file cannot be loaded, the rdap.org redirector is used instead
(it rate-limits after about ten quick requests).

Free, no key. A "429 Too Many Requests" stops RDAP for the rest of the audit;
those domains are retried on the next scan rather than cached as failures.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from .cache import IntelCache, LookupBudget

SOURCE = "rdap"
BOOTSTRAP_TTL = 7 * 86400
TTL = {"found": 30 * 86400, "no_date": 30 * 86400, "no_rdap": 30 * 86400, "not_found": 86400, "error": 3600}


@dataclass
class RdapResult:
    registered_at: datetime | None
    # found | no_date | no_rdap (TLD has no RDAP) | not_found | error | skipped (limit, rate limit, offline)
    status: str


class RdapLookup:
    def __init__(self, client: httpx.Client | None, cache: IntelCache, bootstrap_url: str, fallback_url: str) -> None:
        self.client, self.cache = client, cache
        self.bootstrap_url, self.fallback_url = bootstrap_url, fallback_url
        self._servers: dict[str, str] | None = None

    def registration_date(self, domain: str, budget: LookupBudget) -> RdapResult:
        hit = self.cache.get_with_age(SOURCE, domain)
        if hit is not None:
            value, age = hit
            if age <= TTL.get(value.get("status"), 0):
                return _result(value)
        if self.client is None:
            return RdapResult(None, "skipped")

        url = self._query_url(domain)
        if url is None:
            value = {"status": "no_rdap", "registered_at": None}
        elif not budget.take():
            return RdapResult(None, "skipped")
        else:
            value = self._fetch(url)
            if value is None:  # rate limited
                budget.stop()
                return RdapResult(None, "skipped")
        self.cache.put(SOURCE, domain, value)
        return _result(value)

    def _fetch(self, url: str) -> dict | None:
        try:
            resp = self.client.get(url, follow_redirects=True)
        except httpx.HTTPError:
            return {"status": "error", "registered_at": None}
        if resp.status_code == 429:
            return None
        if resp.status_code == 404:
            return {"status": "not_found", "registered_at": None}
        if resp.status_code != 200:
            return {"status": "error", "registered_at": None}
        try:
            date = parse_registration(resp.json())
        except ValueError:
            return {"status": "error", "registered_at": None}
        return {"status": "found" if date else "no_date", "registered_at": date.isoformat() if date else None}

    def _query_url(self, domain: str) -> str | None:
        servers = self._bootstrap()
        if servers is None:
            return self.fallback_url.format(domain=domain)
        base = servers.get(domain.rsplit(".", 1)[-1])
        return f"{base.rstrip('/')}/domain/{domain}" if base else None

    def _bootstrap(self) -> dict[str, str] | None:
        """TLD -> RDAP base URL, from IANA (cached for a week). None if unavailable."""
        if self._servers is not None:
            return self._servers
        if not self.bootstrap_url:
            return None
        servers = self.cache.get(SOURCE, "_bootstrap", BOOTSTRAP_TTL)
        if servers is None:
            try:
                resp = self.client.get(self.bootstrap_url)
                resp.raise_for_status()
                servers = parse_bootstrap(resp.json())
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                return None  # not cached: retried on the next audit
            self.cache.put(SOURCE, "_bootstrap", servers)
        self._servers = servers
        return servers


def parse_bootstrap(data: dict) -> dict[str, str]:
    """IANA format: {"services": [[["com", "net"], ["https://rdap.verisign.com/com/v1/"]], ...]}"""
    servers = {}
    for tlds, urls in data["services"]:
        https = [u for u in urls if u.startswith("https://")] or urls
        for tld in tlds:
            servers[tld.lower()] = https[0]
    return servers


def parse_registration(rdap: dict) -> datetime | None:
    for event in rdap.get("events", []):
        if event.get("eventAction") == "registration" and event.get("eventDate"):
            try:
                date = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
            except ValueError:
                return None
            return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
    return None


def _result(value: dict) -> RdapResult:
    raw = value.get("registered_at")
    return RdapResult(datetime.fromisoformat(raw) if raw else None, value.get("status", "error"))
