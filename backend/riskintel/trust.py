"""Destination trust: where does an extension's data go, and should that worry the user?

Sending typed text to the publisher's own server is how Grammarly works; sending the
same text to an unknown or freshly registered domain is how data thieves work. So every
domain an extension talks to is put in one trust group, and the scorer weighs data flows
by it (riskintel/scoring.py, DESTINATION WEIGHTS):

    own        the publisher's domain: named in the manifest (homepage_url, author), listed
               as the developer's website or e-mail on the Chrome Web Store page
               (riskintel/intel/publisher.py), or matching the extension's name
               (Grammarly -> grammarly.com, grammarly.io).
               Only if it is not young and has no bad reputation: an attacker can put
               any domain in the manifest, but not a years-old one with a clean record.
    trusted    on the allowlist of large, well-known services (data/known_good.txt)
    unknown    established domain without a link to the publisher
    untrusted  flagged by a reputation service, registered less than YOUNG_DOMAIN_DAYS
               ago, a known data-drop service (Telegram bots, Discord/Slack webhooks,
               request catchers, ...) or a bare public IP address

Data sent to a destination built at runtime cannot be followed statically. It is judged
by the other addresses in the code: no untrusted ones and the publisher's own domain
present -> probably the publisher's server; an untrusted one present -> treated as if
the data could go there.

Pure functions: report, package files, intel domains and endpoints in; trust out.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .core import Category, Confidence, Finding, Severity
from .intel.domains import domain_label, registrable_domain
from .intel.findings import YOUNG_DOMAIN_DAYS, _data_phrase
from .models import DomainIntel, Endpoint

OWN, TRUSTED, UNKNOWN, UNTRUSTED = "own", "trusted", "unknown", "untrusted"
DYNAMIC_LIKELY_OWN, DYNAMIC_UNKNOWN, DYNAMIC_UNTRUSTED_NEARBY = "likely_own", "unknown", "untrusted_nearby"

# A publisher domain must be at least this old to count as "own"; younger ones stay "unknown".
OWN_MIN_AGE_DAYS = 365
MIN_NAME_PART = 4  # shortest name part that can identify a domain ("loom")
MIN_AFFIX = 5  # shortest name part that may be a prefix/suffix of a domain ("joinhoney" <- "honey")

# Single words too common to identify a publisher ("password" must not make password.com "own").
GENERIC_WORDS = {
    "ad", "ads", "adblock", "adblocker", "ai", "and", "app", "apps", "assistant", "auto", "best", "block", "blocker",
    "browser", "calendar", "capture", "checker", "chrome", "clipper", "color", "convert", "coupons", "dark", "dev",
    "developer", "devtools", "download", "downloader", "easy", "edit", "editor", "extension", "free", "for", "grammar",
    "json", "launcher", "light", "lite", "manager", "master", "mode", "new", "note", "notes", "offline", "official",
    "online", "password", "passwords", "pdf", "planner", "plus", "privacy", "pro", "protection", "proxy", "quick",
    "recorder", "refresh", "rewards", "save", "screen", "search", "security", "session", "shopping", "sign", "skip",
    "sticky", "super", "tab", "tabs", "the", "tool", "tools", "tracker", "translate", "translator", "video", "volume",
    "vpn", "web", "with", "writing", "you", "your",
}

# Services that let anyone receive data without running a server: favourites of data thieves.
# (name, host suffix, URL path prefix or None). With a path, a host-only match counts only
# when data is traced to it (the flow tag carries no path).
DATA_DROP_SERVICES = [
    ("a Telegram bot", "api.telegram.org", None),
    ("a Discord webhook", "discord.com", "/api/webhooks"),
    ("a Discord webhook", "discordapp.com", "/api/webhooks"),
    ("a Slack webhook", "hooks.slack.com", None),
    ("a Google Apps Script web app", "script.google.com", "/macros"),
    ("a request-collection service", "webhook.site", None),
    ("a request-collection service", "pipedream.net", None),
    ("a request-collection service", "requestcatcher.com", None),
    ("a request-collection service", "beeceptor.com", None),
    ("a request-collection service", "requestbin.net", None),
    ("a tunnelling service", "ngrok.io", None),
    ("a tunnelling service", "ngrok-free.app", None),
    ("a tunnelling service", "ngrok.app", None),
    ("a paste site", "pastebin.com", None),
]


@dataclass
class TrustResult:
    owner_domains: list[str]
    domains: list[DomainIntel]  # same objects as the input, with trust and trust_reason set
    findings: list[Finding] = field(default_factory=list)  # data-drop services
    untrusted_hosts: set[str] = field(default_factory=set)  # hosts and public IPs in the untrusted group
    _by_domain: dict[str, DomainIntel] = field(default_factory=dict, repr=False)

    @classmethod
    def from_domains(cls, domains: list[DomainIntel], endpoints: list[Endpoint],
                     findings: list[Finding] | None = None) -> TrustResult:
        """Rebuild from domains whose trust is already set (e.g. a stored scored report)."""
        untrusted = {e.host for e in endpoints if _suspicious_ip(e)}
        untrusted |= {h for d in domains if d.trust == UNTRUSTED for h in d.hosts}
        return cls(owner_domains=sorted(d.domain for d in domains if d.trust == OWN), domains=domains,
                   findings=findings or [], untrusted_hosts=untrusted, _by_domain={d.domain: d for d in domains})

    def host_trust(self, host: str) -> tuple[str, str]:
        """(trust group, reason) of one host."""
        if host in self.untrusted_hosts:
            d = self._by_domain.get(registrable_domain(host) or "")
            return UNTRUSTED, d.trust_reason if d and d.trust == UNTRUSTED else "a bare IP address hides who runs the server"
        d = self._by_domain.get(registrable_domain(host) or "")
        if d is None:
            return UNKNOWN, "not checked"
        return d.trust, d.trust_reason

    def dynamic_trust(self) -> tuple[str, str]:
        """How to judge data sent to an address built at runtime."""
        bad = sorted({d.domain for d in self.domains if d.trust == UNTRUSTED}
                     | {h for h in self.untrusted_hosts if registrable_domain(h) is None})
        if bad:
            shown = ", ".join(bad[:3]) + ("…" if len(bad) > 3 else "")
            return DYNAMIC_UNTRUSTED_NEARBY, f"the code also contains untrusted addresses ({shown})"
        if any(d.trust == OWN for d in self.domains):
            return DYNAMIC_LIKELY_OWN, "probably the publisher's own server: its domain is in the code and no untrusted one is"
        return DYNAMIC_UNKNOWN, "the destination is unknown"


def assess_trust(name: str, manifest: dict | None, domains: list[DomainIntel],
                 endpoints: list[Endpoint], publisher: set[str] | frozenset = frozenset()) -> TrustResult:
    """`publisher`: domains of the developer's website and e-mail on the Web Store page."""
    declared = _manifest_domains(manifest or {})
    store = {d for d in publisher if d not in MAIL_PROVIDERS}
    drops = _data_drops(endpoints)
    drop_domains = {registrable_domain(e.host) or e.host: label for e, label in drops}
    name_parts = _name_parts(name)

    for d in domains:
        d.trust, d.trust_reason = _classify(d, declared, name_parts, drop_domains.get(d.domain), store)
    result = TrustResult.from_domains(domains, endpoints, _drop_findings(drops))
    result.findings += _search_findings(manifest or {}, result)
    return result


def _search_findings(manifest: dict, trust: TrustResult) -> list[Finding]:
    """A replaced default search engine sends every search to its server: a data flow like any other.

    The backend reports the override itself as a low manifest finding; this adds the flow, so the
    scorer weighs it by destination (the publisher's own search engine counts little, an unknown
    or untrusted one is high).
    """
    cso = manifest.get("chrome_settings_overrides")
    provider = cso.get("search_provider") if isinstance(cso, dict) else None
    url = provider.get("search_url") if isinstance(provider, dict) else None
    host = urlparse(url).hostname if isinstance(url, str) and "://" in url else None
    if not host:
        return []
    group, reason = trust.host_trust(host)
    return [Finding(
        rule_id="SEARCH_ENGINE_TAKEOVER", category=Category.EXFILTRATION, severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED, title=f"Sends everything you search for to {host}",
        description=(f"The extension replaces your default search engine with {host}, so every search you type in "
                     f"the address bar goes to that server ({reason}). Search hijackers earn money this way."),
        tags=sorted({"label:SEARCH_QUERIES", "dest_class:third_party", f"dest_host:{host}",
                     f"domain:{registrable_domain(host) or host}"}),
    )]


def review_first_party(findings: list[Finding], trust: TrustResult) -> tuple[list[Finding], list[str]]:
    """Undo the backend's 'own site' discount when that site is untrusted.

    The backend lowers a data flow by two severity levels when the destination is a site the
    extension declares (host permissions, homepage). A thief can declare its own drop domain,
    so for an untrusted destination the original severity is restored.
    """
    out, notes = [], []
    for f in findings:
        host = _tag(f, "dest_host")
        if _tag(f, "dest_class") == "first_party" and host and trust.host_trust(host)[0] == UNTRUSTED:
            restored = _raised(f.severity, 2)
            if restored != f.severity:
                reason = (f"{host} is declared by the extension but untrusted ({trust.host_trust(host)[1]}), "
                          f"so the 'own site' discount was removed")
                notes.append(f'"{f.title}" was raised to {restored.value}: {reason}.')
                f = f.model_copy(update={"severity": restored, "description": f"{f.description} Reviewed: {reason}."})
        out.append(f)
    return out, notes


# ------------------------------------------------------------------ classification
def _classify(d: DomainIntel, declared: set[str], name_parts: set[str], drop: str | None,
              store: set[str] = frozenset()) -> tuple[str, str]:
    if d.reputation in ("malicious", "suspicious"):
        return UNTRUSTED, f"flagged as {d.reputation} by {', '.join(s for s in d.sources if s != 'rdap') or 'a feed'}"
    if drop:
        return UNTRUSTED, f"{drop}: anyone can receive data there without running a server"
    if d.age_days is not None and d.age_days < YOUNG_DOMAIN_DAYS:
        return UNTRUSTED, f"registered only {d.age_days} days ago"
    if d.known_good:
        return TRUSTED, "a large, well-known service"
    why = ("named in the manifest" if d.domain in declared
           else "the developer's website on the Chrome Web Store" if d.domain in store
           else "matches the extension's name" if _matches_name(d.domain, name_parts) else None)
    if why:
        if d.age_days is not None and d.age_days < OWN_MIN_AGE_DAYS:
            return UNKNOWN, f"{why}, but registered less than a year ago"
        return OWN, f"the publisher's domain ({why})"
    return UNKNOWN, "not linked to the publisher"


# Mail providers in an "author" e-mail address say nothing about the publisher's servers.
MAIL_PROVIDERS = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
                  "icloud.com", "proton.me", "protonmail.com", "aol.com", "mail.ru", "yandex.ru", "qq.com"}


def _manifest_domains(manifest: dict) -> set[str]:
    found = set()
    for key in ("homepage_url", "author"):
        val = manifest.get(key)
        if isinstance(val, dict):
            val = val.get("email") or val.get("url")
        if not isinstance(val, str):
            continue
        host = urlparse(val).hostname if "://" in val else val.rpartition("@")[2] if "@" in val else None
        dom = registrable_domain(host) if host else None
        if dom and dom not in MAIL_PROVIDERS:
            found.add(dom)
    return found


def _name_parts(name: str) -> set[str]:
    """Words of the name and runs of 2-3 words joined: 'Return YouTube Dislike' -> {..., 'returnyoutubedislike'}."""
    words = [w for w in re.split(r"[^a-z0-9]+", name.lower()) if w]
    parts = {w for w in words if len(w) >= MIN_NAME_PART and w not in GENERIC_WORDS}
    for n in (2, 3):
        parts |= {"".join(words[i:i + n]) for i in range(len(words) - n + 1)}
    return {p for p in parts if len(p) >= MIN_NAME_PART}


def _matches_name(domain: str, parts: set[str]) -> bool:
    label = domain_label(domain).replace("-", "")
    if len(label) < MIN_NAME_PART:
        return False
    return any(label == p or (len(p) >= MIN_AFFIX and (label.startswith(p) or label.endswith(p))) for p in parts)


# ------------------------------------------------------------------ data-drop services
def _data_drops(endpoints: list[Endpoint]) -> list[tuple[Endpoint, str]]:
    found = []
    for e in endpoints:
        if e.kind != "web" or e.listed_only:
            continue
        for label, suffix, path in DATA_DROP_SERVICES:
            if not (e.host == suffix or e.host.endswith("." + suffix)):
                continue
            if path is None or bool(e.receives) or any(urlparse(u).path.startswith(path) for u in e.urls):
                found.append((e, label))
                break
    return found


def _drop_findings(drops: list[tuple[Endpoint, str]]) -> list[Finding]:
    findings = []
    for e, label in drops:
        tags = sorted({f"dest_host:{e.host}", f"domain:{registrable_domain(e.host) or e.host}"}
                      | {f"label:{x}" for x in e.receives})
        if e.receives:
            sev, conf, title = Severity.HIGH, Confidence.CONFIRMED, f"Sends {_data_phrase(e.receives)} to {label} ({e.host})"
        else:
            sev, conf, title = Severity.MEDIUM, Confidence.POSSIBLE, f"Contains the address of {label} ({e.host})"
        findings.append(Finding(
            rule_id="INTEL_DATA_DROP_SERVICE", category=Category.NETWORK, severity=sev, confidence=conf, title=title,
            description=(f"{e.host} belongs to {label}. Such services let anyone collect data without running a "
                         "server, which is why stolen data is often sent there. Normal extensions rarely use them."),
            tags=tags))
    return findings


# ------------------------------------------------------------------ helpers
def _suspicious_ip(e: Endpoint) -> bool:
    """A public IP that receives data or is used in the code. One only listed in the manifest
    (e.g. a DNS-over-HTTPS server among the host permissions) receives nothing by itself."""
    return e.kind == "ip" and not e.listed_only and (bool(e.receives) or bool(set(e.origins) - {"manifest"}))



_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _raised(sev: Severity, steps: int) -> Severity:
    return _ORDER[min(len(_ORDER) - 1, _ORDER.index(sev) + steps)]


def _tag(f: Finding, key: str) -> str | None:
    prefix = key + ":"
    return next((t[len(prefix):] for t in f.tags if t.startswith(prefix)), None)


def manifest_of(files: dict[str, bytes] | None) -> dict | None:
    """The package's manifest as a dict, or None."""
    raw = (files or {}).get("manifest.json")
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None
