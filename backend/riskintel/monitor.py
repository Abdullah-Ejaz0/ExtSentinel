"""One scan of one extension, plus the alerts it may raise.

Every scan (an API request, a background job, the scheduler) goes through
Monitor.scan(), so all of them update the watchlist and raise alerts the same way:
  * update  - a version never seen before is riskier than the previous one
  * removed - a watched extension disappeared from the Web Store
              (Google often removes extensions found to be malicious)

Scans of the same extension never run at the same time (per-extension lock).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone

from . import core
from .models import Alert, AlertLevel, ScoredReport
from .pipeline import RiskEngine
from .store import RiskStore, new_id


@dataclass
class ScanOutcome:
    scored: ScoredReport
    new_version: bool
    alert: Alert | None


class Monitor:
    def __init__(self, engine: RiskEngine, store: RiskStore) -> None:
        self.engine, self.store = engine, store
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def scan(self, ext_id: str, force: bool = False) -> ScanOutcome:
        ext_id = core.validate_extension_id(ext_id)
        with self._lock_for(ext_id):
            before = core.versions(ext_id)
            try:
                scored = self.engine.current(ext_id, force)
            except core.ExtensionNotFound:
                self._removed(ext_id, before)
                raise
            except Exception as exc:
                self.store.update_watch(ext_id, last_checked=_now(), last_error=core.http_error(exc).detail)
                raise

            version = scored.report.version
            new_version = version not in before
            alert = self._update_alert(ext_id, before[-1], version) if new_version and before else None
            self.store.update_watch(
                ext_id, name=scored.report.name, last_checked=_now(), last_version=version,
                last_score=scored.score, last_level=scored.level, last_error=None, removed_from_store=False,
            )
            return ScanOutcome(scored, new_version, alert)

    def _update_alert(self, ext_id: str, old_version: str, new_version: str) -> Alert | None:
        diff = self.engine.diff(ext_id, old_version, new_version)
        if diff.alert == AlertLevel.NONE:
            return None
        alert = Alert(alert_id=new_id(), created_at=_now(), extension_id=ext_id, name=diff.name, kind="update",
                      level=diff.alert, from_version=old_version, to_version=new_version, summary=diff.summary)
        self.store.add_alert(alert)
        return alert

    def _removed(self, ext_id: str, versions_seen: list[str]) -> None:
        """Not on the Web Store. Only an extension we saw there before counts as removed."""
        entry = self.store.watch_entry(ext_id)
        if not versions_seen:
            self.store.update_watch(ext_id, last_checked=_now(), removed_from_store=False, last_error=(
                "Not available on the Chrome Web Store (unpublished, private or installed from elsewhere)"))
            return
        message = "No longer available on the Chrome Web Store"
        if entry is not None and not entry.removed_from_store:
            name = entry.name or ext_id
            self.store.add_alert(Alert(
                alert_id=new_id(), created_at=_now(), extension_id=ext_id, name=name, kind="removed",
                level=AlertLevel.HIGH, from_version=entry.last_version, summary=[
                    f"{name} was removed from the Chrome Web Store",
                    "Google often removes extensions found to be malicious; consider uninstalling it",
                ]))
        self.store.update_watch(ext_id, last_checked=_now(), last_error=message, removed_from_store=True)

    def _lock_for(self, ext_id: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(ext_id, threading.Lock())


def _now() -> datetime:
    return datetime.now(timezone.utc)
