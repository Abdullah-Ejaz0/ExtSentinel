"""Endpoint extraction: every network host an extension refers to.

Two sources are merged per host:
  * text   - absolute http(s)/ws(s) URLs written in scripts, pages, styles and the manifest
  * flows  - `dest_host:` tags on the backend's data-flow findings, which also tell
             us WHAT data reaches the host (`label:` tags)

Pure function: files and findings in, endpoints out. Nothing is fetched or stored.

Limits (by design, documented for the security analysis):
  * Hosts assembled at runtime ("https://" + a + ".com") are not visible as text;
    the data-flow findings report those as "address built at runtime".
  * Bare host names without a scheme ("api.example.com") are not collected from
    text, because version numbers and file names look the same. Flow findings
    still supply them when they carry data.
"""

from __future__ import annotations

import bisect
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from .core import Finding
from .models import Endpoint

SCANNED_EXTENSIONS = (".js", ".mjs", ".cjs", ".html", ".htm", ".css", ".json")
SKIPPED_DIRS = ("_locales/", "_metadata/")  # translations and Web Store signatures, not code
MAX_EXAMPLE_URLS = 3

# Hosts that appear as XML/JSON namespaces, schema ids or documentation examples.
# They are identifiers, not servers the extension talks to.
NOISE_DOMAINS = {
    "w3.org", "example.com", "example.org", "example.net", "json-schema.org", "purl.org",
    "xmlsoap.org", "schemas.microsoft.com", "ns.adobe.com", "xmlns.com", "schema.org", "ogp.me",
}

URL_RE = re.compile(r"""\b(?:https?|wss?)://[^\s"'`<>()\\{}|^\[\]]+""", re.IGNORECASE)
# License headers and JSDoc blocks that start a line. Block comments elsewhere are
# left alone: in minified code "/*" also occurs inside strings such as "*/*".
LEADING_BLOCK_COMMENT_RE = re.compile(r"^[ \t]*/\*.*?\*/", re.MULTILINE | re.DOTALL)
LINE_COMMENT_RE = re.compile(r"^[ \t]*//[^\n]*", re.MULTILINE)
HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


@dataclass
class _Acc:
    host: str
    kind: str
    origins: set[str] = field(default_factory=set)
    receives: set[str] = field(default_factory=set)
    urls: list[str] = field(default_factory=list)
    file: str | None = None
    line: int | None = None
    occurrences: int = 0


def extract_endpoints(files: Mapping[str, bytes], findings: list[Finding] = ()) -> list[Endpoint]:
    """All hosts in the package. Hosts that receive traced data come first."""
    acc: dict[str, _Acc] = {}

    for path in sorted(files):
        if not _should_scan(path):
            continue
        origin = "manifest" if path.lower() == "manifest.json" else "code"
        text = _strip_comments(files[path].decode("utf-8", errors="replace"))
        newlines = [m.start() for m in re.finditer("\n", text)]
        for m in URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;:")
            host = normalize_host(_host_of(url))
            if host is None:
                continue
            entry = _entry(acc, host)
            entry.origins.add(origin)
            entry.occurrences += 1
            if url not in entry.urls and len(entry.urls) < MAX_EXAMPLE_URLS:
                entry.urls.append(url)
            if entry.file is None:
                entry.file, entry.line = path, bisect.bisect_left(newlines, m.start()) + 1

    for f in findings:
        labels = {t[6:] for t in f.tags if t.startswith("label:")}
        for tag in f.tags:
            if tag.startswith("dest_host:"):
                host = normalize_host(tag[len("dest_host:"):])
                if host is None:
                    continue
                entry = _entry(acc, host)
                entry.origins.add("flow")
                entry.receives |= labels
                if entry.file is None and f.evidence:
                    entry.file, entry.line = f.evidence[-1].file, f.evidence[-1].line

    endpoints = [
        Endpoint(
            host=a.host,
            kind=a.kind,
            origins=sorted(a.origins),
            receives=sorted(a.receives),
            urls=a.urls,
            file=a.file,
            line=a.line,
            occurrences=max(a.occurrences, 1),
        )
        for a in acc.values()
    ]
    endpoints.sort(key=lambda e: (not e.receives, -e.occurrences, e.host))
    return endpoints


def normalize_host(raw: str | None, drop_noise: bool = True) -> str | None:
    """Lower-case host without port/wildcard, or None if it is not a real network host.

    drop_noise=False keeps namespace/example domains: use it to ask only
    "is this syntactically a network host?".
    """
    if not raw:
        return None
    host = raw.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if host.startswith("[") or "${" in host or "%" in host:
        return None  # IPv6 literals, template placeholders, encoded junk
    host = host.split(":", 1)[0]
    if host == "localhost" or _ip(host) is not None:
        return host
    labels = host.split(".")
    if len(labels) < 2 or not all(HOST_LABEL_RE.match(label) for label in labels):
        return None  # single words such as "extensions" (from chrome://extensions) are not hosts
    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        return None  # last label must be a real top-level domain such as "com"
    if drop_noise and any(host == d or host.endswith("." + d) for d in NOISE_DOMAINS):
        return None
    return host


def host_kind(host: str) -> str:
    ip = _ip(host)
    if ip is None:
        local = host == "localhost" or host.endswith((".local", ".localhost", ".internal"))
        return "local" if local else "web"
    return "local" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "ip"


def _entry(acc: dict[str, _Acc], host: str) -> _Acc:
    if host not in acc:
        acc[host] = _Acc(host=host, kind=host_kind(host))
    return acc[host]


def _host_of(url: str) -> str:
    rest = url.split("://", 1)[1]
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return authority.rsplit("@", 1)[-1]  # drop user:password@


def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _should_scan(path: str) -> bool:
    lower = path.lower()
    return lower.endswith(SCANNED_EXTENSIONS) and not lower.startswith(SKIPPED_DIRS)


def _strip_comments(text: str) -> str:
    """Blank out comments while keeping every newline, so line numbers stay correct."""
    blank = lambda m: re.sub(r"[^\n]", " ", m.group(0))  # noqa: E731
    return LINE_COMMENT_RE.sub(blank, LEADING_BLOCK_COMMENT_RE.sub(blank, text))
