"""Host -> registrable domain, and the plain-text domain lists."""

from __future__ import annotations

from pathlib import Path

import tldextract

# Uses the public-suffix list bundled with tldextract: no network access.
# Private suffixes are included so that user sites on shared hosting
# (foo.github.io, bar.blogspot.com) stay separate domains with separate owners.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def registrable_domain(host: str) -> str | None:
    """d.joinhoney.com -> joinhoney.com; None for IPs, localhost and bare suffixes."""
    return _extract(host).top_domain_under_public_suffix or None


def load_domain_list(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    domains = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = line.split("#", 1)[0].strip().lower()
        if entry:
            domains.add(entry)
    return domains


def domain_label(domain: str) -> str:
    """The name part of a domain without its suffix: joinhoney.com -> joinhoney, a.b.co.uk -> b."""
    return _extract(domain).domain or ""
