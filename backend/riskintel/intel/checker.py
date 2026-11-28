"""Runs threat intelligence for one extension's endpoints.

Order of work, cheapest and most important first:
  1. group hosts by registrable domain; skip local hosts and IPs
  2. allowlisted domains are marked known-good and never looked up
  3. domains that RECEIVE data are looked up before domains only mentioned
  4. every answer is cached; lookups per audit are capped (rate limits)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from .. import __version__
from ..config import RiskSettings, settings as default_settings
from ..core import Finding
from ..models import DomainIntel, Endpoint
from .cache import IntelCache, LookupBudget
from .domains import load_domain_list, registrable_domain
from .findings import intel_findings
from .rdap import RdapLookup
from .reputation import VERDICT_RANK, build_providers


@dataclass
class IntelResult:
    domains: list[DomainIntel]
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)


class IntelChecker:
    def __init__(self, cfg: RiskSettings = default_settings, client: httpx.Client | None = None) -> None:
        self.cfg = cfg
        self.cache = IntelCache(cfg.intel_cache_dir)
        self.known_good = load_domain_list(cfg.known_good_file)
        if client is None and not cfg.offline:
            client = httpx.Client(timeout=cfg.http_timeout, headers={"User-Agent": f"ExtSentinel/{__version__}"})
        self.client = None if cfg.offline else client
        self.rdap = RdapLookup(self.client, self.cache, cfg.rdap_bootstrap_url, cfg.rdap_fallback_url)
        self.providers = build_providers(cfg, self.client, self.cache, load_domain_list(cfg.blocklist_file))

    def assess(self, endpoints: list[Endpoint], now: datetime | None = None) -> IntelResult:
        now = now or datetime.now(timezone.utc)
        domains = self._group(endpoints)
        to_check = [d for d in domains if not d.known_good]

        rdap_budget = LookupBudget(self.cfg.rdap_lookups_per_audit)
        for d in to_check:
            res = self.rdap.registration_date(d.domain, rdap_budget)
            if res.status == "skipped":
                d.checked = False
            if res.registered_at:
                d.registered_at = res.registered_at
                d.age_days = max(0, (now - res.registered_at).days)
                d.sources.append("rdap")

        by_name = {d.domain: d for d in to_check}
        urls = self._urls_by_domain(endpoints, by_name)
        failures = []
        for provider in self.providers:
            result = provider.check(list(by_name), urls)
            if result.error:
                failures.append(f"Reputation check '{provider.name}' failed: {result.error}")
            for name, verdict in result.verdicts.items():
                d = by_name[name]
                d.sources.append(provider.name)
                if VERDICT_RANK[verdict] > VERDICT_RANK[d.reputation]:
                    d.reputation = verdict

        return IntelResult(domains, intel_findings(domains, endpoints), self._warnings(to_check) + failures)

    @staticmethod
    def _urls_by_domain(endpoints: list[Endpoint], by_name: dict[str, DomainIntel]) -> dict[str, list[str]]:
        urls: dict[str, list[str]] = {}
        for e in endpoints:
            name = registrable_domain(e.host) if e.kind == "web" and not e.listed_only else None
            if name in by_name:
                urls.setdefault(name, []).extend(e.urls)
        return urls

    def _group(self, endpoints: list[Endpoint]) -> list[DomainIntel]:
        grouped: dict[str, DomainIntel] = {}
        weight: dict[str, int] = {}
        for e in endpoints:
            if e.kind != "web" or e.listed_only:
                continue  # local hosts and entries of domain lists are not servers to look up
            name = registrable_domain(e.host)
            if not name:
                continue
            d = grouped.setdefault(name, DomainIntel(domain=name, known_good=self._is_known_good(name)))
            d.hosts.append(e.host)
            d.receives = sorted(set(d.receives) | set(e.receives))
            weight[name] = weight.get(name, 0) + e.occurrences
        for d in grouped.values():
            if d.known_good:
                d.reputation, d.sources = "clean", ["allowlist"]
        # Data receivers first, then the most frequently referenced domains.
        return sorted(grouped.values(), key=lambda d: (not d.receives, -weight[d.domain], d.domain))

    def _is_known_good(self, domain: str) -> bool:
        # Subdomains count too: fonts.googleapis.com stays its own registrable domain
        # (googleapis.com is a shared suffix), but Google runs all of it.
        return any(domain == g or domain.endswith("." + g) for g in self.known_good)

    def _warnings(self, checked: list[DomainIntel]) -> list[str]:
        warnings = []
        if self.client is None:
            warnings.append("Threat-intel lookups are offline; only the local allowlist and blocklist were used.")
        elif len(self.providers) == 1:
            warnings.append("No online reputation service is configured (set RISKINTEL_SAFE_BROWSING_KEY or "
                            "RISKINTEL_VIRUSTOTAL_KEY); reputation used the local blocklist only.")
        pending = [d.domain for d in checked if not d.checked]
        if pending:
            warnings.append(f"{len(pending)} domain(s) were not age-checked yet because of the lookup limit; "
                            "they are checked on later scans.")
        return warnings
