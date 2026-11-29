"""The publisher's own domains, from the extension's Chrome Web Store page.

The "Developer" section of the store page lists the publisher's website and e-mail address,
for example SponsorBlock -> sponsor.ajay.app and dev@ajay.app. Their domains are treated like
domains named in the manifest (riskintel/trust.py: "own", if established and clean).

The page is fetched in English and read with a narrow pattern around the "Developer" heading.
When Google changes the page the lookup returns nothing and trust falls back to the manifest
and the extension's name, so a broken parser can only make scores stricter, never laxer.
Answers are cached for a week (the publisher rarely changes).
"""

from __future__ import annotations

import html
import re
from urllib.parse import urlparse

import httpx

from .cache import IntelCache
from .domains import registrable_domain

STORE_PAGE = "https://chromewebstore.google.com/detail/{id}?hl=en"
CACHE_SECONDS = 7 * 24 * 3600
SECTION_CHARS = 3000  # how far after the "Developer" heading the website and e-mail appear

_DEVELOPER_RE = re.compile(r">\s*Developer\s*</div>")
_WEBSITE_RE = re.compile(r'<a\s[^>]*href="(https?://[^"]+)"[^>]*>\s*Website\s*</a>')
_EMAIL_RE = re.compile(r">\s*Email\s*</summary>\s*<div[^>]*>\s*([^<\s@]+@[^<\s]+?)\s*</div>")
_ICON_RE = re.compile(r"<svg[\s>].*?</svg>", re.DOTALL)


def parse_publisher(page: str) -> dict:
    """{"website": url or None, "email": address or None} from a store page."""
    for m in _DEVELOPER_RE.finditer(page):
        section = _ICON_RE.sub("", page[m.end(): m.end() + SECTION_CHARS])
        site = _WEBSITE_RE.search(section)
        mail = _EMAIL_RE.search(section)
        if site or mail:
            return {"website": html.unescape(site.group(1)) if site else None,
                    "email": html.unescape(mail.group(1)) if mail else None}
    return {"website": None, "email": None}


def publisher_domains(info: dict) -> set[str]:
    found = set()
    if info.get("website"):
        host = urlparse(info["website"]).hostname
        if host and (d := registrable_domain(host)):
            found.add(d)
    if info.get("email"):
        if d := registrable_domain(info["email"].rpartition("@")[2]):
            found.add(d)
    return found


class PublisherLookup:
    def __init__(self, client: httpx.Client | None, cache: IntelCache) -> None:
        self.client = client
        self.cache = cache

    def lookup(self, ext_id: str) -> dict:
        """The Developer section of the store page; empty values when offline or unavailable."""
        cached = self.cache.get("publisher", ext_id, CACHE_SECONDS)
        if cached is not None:
            return cached
        if self.client is None:
            return {"website": None, "email": None}
        try:
            resp = self.client.get(STORE_PAGE.format(id=ext_id), follow_redirects=True)
        except httpx.HTTPError:
            return {"website": None, "email": None}  # not cached: try again next scan
        info = parse_publisher(resp.text) if resp.status_code == 200 else {"website": None, "email": None}
        if resp.status_code in (200, 404):
            self.cache.put("publisher", ext_id, info)
        return info
