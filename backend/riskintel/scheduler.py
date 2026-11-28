"""Regular re-scans of watched extensions.

Every `tick_seconds` the scheduler looks for watched extensions not checked
within `interval_hours` and submits them as one background job. A re-scan
first asks the Web Store for the latest version, so it is cheap unless the
extension was updated; an update is then analysed, compared with the
previous version, and raises an alert if it is riskier.

The scheduler only runs while the server runs; checks missed while it was
off are done on the first tick after start (their last_checked is old).
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from .jobs import ScanManager
from .models import ScanJob
from .store import RiskStore

log = logging.getLogger("riskintel.scheduler")


class Scheduler:
    def __init__(self, store: RiskStore, manager: ScanManager, interval_hours: float, tick_seconds: float) -> None:
        self.store, self.manager = store, manager
        self.interval = timedelta(hours=interval_hours)
        self.tick_seconds = tick_seconds
        self.last_run: datetime | None = None
        self.last_job_id: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def due(self, now: datetime | None = None) -> list[str]:
        now = now or datetime.now(timezone.utc)
        busy = self.manager.active_ids()
        return [
            e.extension_id for e in self.store.watchlist()
            if e.extension_id not in busy and (e.last_checked is None or now - e.last_checked >= self.interval)
        ]

    def run_due(self, now: datetime | None = None) -> ScanJob | None:
        """One scheduler pass; returns the job it started, if any."""
        self.last_run = now or datetime.now(timezone.utc)
        ids = self.due(self.last_run)
        if not ids:
            return None
        job = self.manager.submit(ids, force=False, trigger="schedule")
        self.last_job_id = job.job_id
        return job

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="riskintel-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def status(self) -> dict:
        return {
            "running": self.running,
            "interval_hours": self.interval.total_seconds() / 3600,
            "tick_seconds": self.tick_seconds,
            "last_run": self.last_run,
            "last_job_id": self.last_job_id,
            "watched": len(self.store.watchlist()),
        }

    def _loop(self) -> None:
        while True:
            try:
                self.run_due()
            except Exception:  # noqa: BLE001 - a failed pass must not kill the scheduler; retried next tick
                log.exception("scheduler pass failed")
            if self._stop.wait(self.tick_seconds):
                return
