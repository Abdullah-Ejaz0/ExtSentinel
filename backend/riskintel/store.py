"""On-disk storage of the risk engine (separate from the backend's packages/ and reports/).

Layout under <store dir>:
    scored/<extension id>/<version>.json   latest ScoredReport per version
    watchlist.json                         extensions re-scanned regularly
    alerts.json                            alerts, newest last (capped)

Writes are atomic (temp file + rename) and the shared JSON files are guarded
by a lock, so background workers and API requests can use one store safely.
"""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from pydantic import TypeAdapter

from .models import Alert, ScoredReport, WatchEntry

MAX_ALERTS = 500
_SAFE = re.compile(r"[^A-Za-z0-9._-]")
_WATCHLIST = TypeAdapter(list[WatchEntry])
_ALERTS = TypeAdapter(list[Alert])


def _safe(part: str) -> str:
    cleaned = _SAFE.sub("_", part)[:100]
    return cleaned if cleaned.strip(".") else "_"


def _now() -> datetime:
    return datetime.now(timezone.utc)


class RiskStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._lock = threading.RLock()

    # ------------------------------------------------------------ scored reports
    def save_scored(self, scored: ScoredReport) -> None:
        r = scored.report
        self._write(self.root / "scored" / _safe(r.extension_id) / f"{_safe(r.version)}.json", scored.model_dump_json())

    def load_scored(self, ext_id: str, version: str) -> ScoredReport | None:
        return self._read_scored(self.root / "scored" / _safe(ext_id) / f"{_safe(version)}.json")

    def recent_scored(self, ext_id: str, max_age_seconds: float) -> ScoredReport | None:
        """The most recently saved scored report of this extension, if younger than max_age_seconds."""
        folder = self.root / "scored" / _safe(ext_id)
        files = sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True) if folder.is_dir() else []
        if not files or time.time() - files[0].stat().st_mtime > max_age_seconds:
            return None
        return self._read_scored(files[0])

    # ------------------------------------------------------------ watchlist
    def watchlist(self) -> list[WatchEntry]:
        with self._lock:
            return self._read_list(self.root / "watchlist.json", _WATCHLIST)

    def watch_entry(self, ext_id: str) -> WatchEntry | None:
        return next((e for e in self.watchlist() if e.extension_id == ext_id), None)

    def watch(self, ext_ids: list[str]) -> None:
        """Add extensions to the watchlist (already watched ones are kept as they are)."""
        with self._lock:
            entries = self.watchlist()
            known = {e.extension_id for e in entries}
            entries += [WatchEntry(extension_id=i, added_at=_now()) for i in dict.fromkeys(ext_ids) if i not in known]
            self._save_watchlist(entries)

    def sync_watchlist(self, ext_ids: list[str]) -> list[WatchEntry]:
        """Make the watchlist exactly these extensions (e.g. the ones installed in the browser)."""
        with self._lock:
            wanted = list(dict.fromkeys(ext_ids))
            old = {e.extension_id: e for e in self.watchlist()}
            entries = [old.get(i) or WatchEntry(extension_id=i, added_at=_now()) for i in wanted]
            self._save_watchlist(entries)
            return entries

    def unwatch(self, ext_id: str) -> bool:
        with self._lock:
            entries = self.watchlist()
            kept = [e for e in entries if e.extension_id != ext_id]
            self._save_watchlist(kept)
            return len(kept) != len(entries)

    def update_watch(self, ext_id: str, **changes) -> None:
        """Record the outcome of a scan. Does nothing if the extension is not watched."""
        with self._lock:
            entries = self.watchlist()
            for i, e in enumerate(entries):
                if e.extension_id == ext_id:
                    entries[i] = e.model_copy(update=changes)
                    self._save_watchlist(entries)
                    return

    # ------------------------------------------------------------ alerts
    def add_alert(self, alert: Alert) -> None:
        with self._lock:
            alerts = (self.alerts() + [alert])[-MAX_ALERTS:]
            self._write(self.root / "alerts.json", _ALERTS.dump_json(alerts).decode())

    def alerts(self, since: datetime | None = None, ext_id: str | None = None) -> list[Alert]:
        with self._lock:
            alerts = self._read_list(self.root / "alerts.json", _ALERTS)
        return [a for a in alerts if (since is None or a.created_at > since) and (ext_id is None or a.extension_id == ext_id)]

    # ------------------------------------------------------------ helpers
    def _save_watchlist(self, entries: list[WatchEntry]) -> None:
        self._write(self.root / "watchlist.json", _WATCHLIST.dump_json(entries).decode())

    @staticmethod
    def _read_list(path: Path, adapter: TypeAdapter) -> list:
        try:
            return adapter.validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []

    @staticmethod
    def _read_scored(path: Path) -> ScoredReport | None:
        try:
            return ScoredReport.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None  # missing, or written by an older incompatible version: it will be recomputed

    @staticmethod
    def _write(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{uuid.uuid4().hex}.tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)


def new_id() -> str:
    return uuid.uuid4().hex[:12]
