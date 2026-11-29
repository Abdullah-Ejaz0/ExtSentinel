"""Turn intel facts into findings the scorer and the UI already understand.

All thresholds and severities of the threat-intel layer are in this file.
A domain that RECEIVES traced data is judged more strictly than one that is
only mentioned in the code (a link, an image, a store page).
"""

from __future__ import annotations

from ..core import Category, Confidence, Finding, Severity
from ..models import DomainIntel, Endpoint

NEW_DOMAIN_DAYS = 30
YOUNG_DOMAIN_DAYS = 180

#                      (if it receives data)                      (if only mentioned)
MALICIOUS = ((Severity.CRITICAL, Confidence.CONFIRMED), (Severity.HIGH, Confidence.LIKELY))
SUSPICIOUS = ((Severity.HIGH, Confidence.LIKELY), (Severity.MEDIUM, Confidence.POSSIBLE))
NEW_DOMAIN = ((Severity.HIGH, Confidence.CONFIRMED), (Severity.MEDIUM, Confidence.POSSIBLE))
YOUNG_DOMAIN = ((Severity.MEDIUM, Confidence.CONFIRMED), (Severity.LOW, Confidence.POSSIBLE))
IP_DESTINATION = (Severity.MEDIUM, Confidence.CONFIRMED)

# Plain words for the backend's data labels; unknown labels fall back to "data".
DATA_WORDS = {
    "KEYSTROKES": "what you type",
    "PASSWORD": "passwords",
    "FORM_INPUT": "what you enter in forms",
    "COOKIES": "your cookies",
    "PAGE_COOKIES": "website cookies",
    "HISTORY": "your browsing history",
    "BROWSING": "the pages you open",
    "PAGE_URL": "the pages you visit",
    "PAGE_CONTENT": "page content",
    "SITE_STORAGE": "website storage",
    "CLIPBOARD": "your clipboard",
    "SEARCH_QUERIES": "everything you search for",
}


def intel_findings(domains: list[DomainIntel], endpoints: list[Endpoint]) -> list[Finding]:
    findings = []
    for d in domains:
        receives = bool(d.receives)
        subject = f"Sends {_data_phrase(d.receives)} to" if receives else "Refers to"
        tags = [f"domain:{d.domain}"] + [f"dest_host:{h}" for h in d.hosts] + [f"label:{x}" for x in d.receives]

        if d.reputation in ("malicious", "suspicious"):
            table = MALICIOUS if d.reputation == "malicious" else SUSPICIOUS
            sev, conf = table[0] if receives else table[1]
            findings.append(_finding(
                f"INTEL_{d.reputation.upper()}_DOMAIN", sev, conf,
                f"{subject} a domain flagged as {d.reputation} ({d.domain})",
                f"{d.domain} is listed as {d.reputation} by: {', '.join(d.sources)}.",
                tags + [f"source:{s}" for s in d.sources],
            ))

        if d.age_days is not None and d.age_days < YOUNG_DOMAIN_DAYS:
            new = d.age_days < NEW_DOMAIN_DAYS
            sev, conf = (NEW_DOMAIN if new else YOUNG_DOMAIN)[0 if receives else 1]
            findings.append(_finding(
                "INTEL_NEW_DOMAIN" if new else "INTEL_YOUNG_DOMAIN", sev, conf,
                f"{subject} a domain registered {_age_phrase(d.age_days)} ({d.domain})",
                f"{d.domain} was registered on {d.registered_at:%Y-%m-%d}. Malicious extensions often send data "
                "to freshly registered domains, which have no history to be judged by.",
                tags + [f"age_days:{d.age_days}"],
            ))

    for e in endpoints:
        if e.kind == "ip" and e.receives:
            sev, conf = IP_DESTINATION
            findings.append(_finding(
                "INTEL_IP_DESTINATION", sev, conf,
                f"Sends {_data_phrase(e.receives)} directly to an IP address ({e.host})",
                "The data goes to a bare IP address rather than a named website, which hides who runs the server.",
                [f"dest_host:{e.host}"] + [f"label:{x}" for x in e.receives],
            ))
    return findings


def _finding(rule_id, severity, confidence, title, description, tags) -> Finding:
    return Finding(rule_id=rule_id, category=Category.NETWORK, severity=severity, confidence=confidence,
                   title=title, description=description, tags=sorted(set(tags)))


def _data_phrase(labels: list[str]) -> str:
    words = list(dict.fromkeys(DATA_WORDS.get(label, "data") for label in labels))
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def _age_phrase(days: int) -> str:
    if days < 1:
        return "today"
    return f"{days} day{'s' if days != 1 else ''} ago"
