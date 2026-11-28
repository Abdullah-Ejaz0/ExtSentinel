"""On-disk cache of intel lookups, and the per-audit lookup budget.

Layout: <cache dir>/<source>/<domain>.json  =  {"saved_at": <unix time>, "value": ...}
One file per answer, so parallel audits never write the same file at once.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from pathlib import Path

_SAFE = re.compile(r"[^a-z0-9.-]")


class IntelCache:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def get(self, source: str, domain: str, max_age_seconds: float):
        """Cached value, or None when missing or older than max_age_seconds."""
        hit = self.get_with_age(source, domain)
        if hit is None or hit[1] > max_age_seconds:
            return None
        return hit[0]

    def get_with_age(self, source: str, domain: str):
        """(value, age in seconds), or None when missing. For callers whose expiry depends on the value."""
        try:
            entry = json.loads(self._path(source, domain).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return entry.get("value"), time.time() - entry.get("saved_at", 0)

    def put(self, source: str, domain: str, value) -> None:
        path = self._path(source, domain)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{uuid.uuid4().hex}.tmp")
        tmp.write_text(json.dumps({"saved_at": time.time(), "value": value}), encoding="utf-8")
        tmp.replace(path)

    def _path(self, source: str, domain: str) -> Path:
        return self.root / _SAFE.sub("_", source.lower()) / f"{_SAFE.sub('_', domain.lower())}.json"


class LookupBudget:
    """How many network lookups one service may make during one audit."""

    def __init__(self, limit: int) -> None:
        self.remaining = limit
        self.exhausted = False

    def take(self) -> bool:
        if self.remaining <= 0:
            self.exhausted = True
            return False
        self.remaining -= 1
        return True

    def stop(self) -> None:
        """The service asked us to slow down: no more lookups this audit."""
        self.remaining = 0
        self.exhausted = True
