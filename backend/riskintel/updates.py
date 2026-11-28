"""Cheap "is there a new version?" check against the Chrome Web Store update service.

Asks the same service Chrome uses for auto-updates, without downloading the
package (about 1 KB and 1 s). The answer also contains the package's SHA-256,
so a different package published under the same version number is noticed too.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass

import httpx

UPDATE_URL = "https://clients2.google.com/service/update2/crx"
_NS = "{http://www.google.com/update2/response}"


@dataclass
class LatestVersion:
    status: str  # ok | not_found (removed, private or never published) | error (could not check)
    version: str | None = None
    sha256: str | None = None


def latest_version(ext_id: str, client: httpx.Client | None, chrome_version: str) -> LatestVersion:
    if client is None:
        return LatestVersion("error")
    params = {"response": "updatecheck", "prodversion": chrome_version, "acceptformat": "crx2,crx3",
              "x": f"id={ext_id}&uc"}
    try:
        resp = client.get(UPDATE_URL, params=params)
        if resp.status_code != 200:
            return LatestVersion("error")
        return parse_update_response(resp.text, ext_id)
    except httpx.HTTPError:
        return LatestVersion("error")


def parse_update_response(xml_text: str, ext_id: str) -> LatestVersion:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return LatestVersion("error")
    for app in root.iter(f"{_NS}app"):
        if app.get("appid") != ext_id:
            continue
        check = app.find(f"{_NS}updatecheck")
        if app.get("status") != "ok" or check is None or check.get("status") != "ok" or not check.get("version"):
            return LatestVersion("not_found")
        return LatestVersion("ok", check.get("version"), check.get("hash_sha256") or None)
    return LatestVersion("error")
