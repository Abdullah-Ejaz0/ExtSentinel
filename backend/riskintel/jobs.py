"""Background scans: submit a list of extensions, get a job ID at once, poll for progress.

Analysis can take minutes for large extensions, so the UI never waits on one
HTTP request. Scans run in worker pools of their own, separate from the
backend's pool that serves interactive requests:
  * requested scans (the user pressed "Scan now") use `workers` threads
  * scheduled re-scans use one thread of their own, so routine re-checks of
    large extensions never hold up a scan the user is waiting for

Jobs live in memory (the most recent MAX_JOBS); their results are persisted
by the monitor (scored reports, watchlist, alerts), so a restart loses only
the progress view.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import core
from .models import ScanItem, ScanJob
from .monitor import Monitor
from .store import new_id

MAX_JOBS = 100


class ScanManager:
    def __init__(self, monitor: Monitor, workers: int) -> None:
        self.monitor = monitor
        self._pool = ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="scan")
        self._schedule_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scheduled-scan")
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def submit(self, ext_ids: list[str], force: bool = False, trigger: str = "request") -> ScanJob:
        ids = list(dict.fromkeys(i.strip().lower() for i in ext_ids))
        job = ScanJob(job_id=new_id(), created_at=_now(), trigger=trigger, status="queued", total=len(ids),
                      items=[ScanItem(extension_id=i) for i in ids])
        valid = []
        for item in job.items:
            try:
                core.validate_extension_id(item.extension_id)
                valid.append(item.extension_id)
            except core.InvalidExtensionId as exc:
                item.status, item.error, item.finished_at = "error", str(exc), _now()
                job.finished += 1
        if job.finished == job.total:
            job.status = "done"
        self.monitor.store.watch(valid)
        with self._lock:
            self._jobs[job.job_id] = job
            for old in list(self._jobs)[:-MAX_JOBS]:
                del self._jobs[old]
        pool = self._schedule_pool if trigger == "schedule" else self._pool
        for index, item in enumerate(job.items):
            if item.status == "queued":
                pool.submit(self._run, job.job_id, index, item.extension_id, force)
        return self.get(job.job_id)

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.model_copy(deep=True) if job else None

    def active_ids(self) -> set[str]:
        """Extensions queued or being scanned right now."""
        with self._lock:
            return {i.extension_id for j in self._jobs.values() for i in j.items if i.status in ("queued", "running")}

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
        self._schedule_pool.shutdown(wait=False, cancel_futures=True)

    def _run(self, job_id: str, index: int, ext_id: str, force: bool) -> None:
        self._update(job_id, index, status="running")
        try:
            outcome = self.monitor.scan(ext_id, force)
        except Exception as exc:  # noqa: BLE001 - every failure is reported on the item
            self._update(job_id, index, status="error", error=core.http_error(exc).detail, finished=True)
            return
        r = outcome.scored
        self._update(job_id, index, status="done", name=r.report.name, version=r.report.version, score=r.score,
                     level=r.level, reasons=top_reasons(r), new_version=outcome.new_version,
                     alert_id=outcome.alert.alert_id if outcome.alert else None, finished=True)

    def _update(self, job_id: str, index: int, finished: bool = False, **changes) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            item = job.items[index]
            for key, value in changes.items():
                setattr(item, key, value)
            if finished:
                item.finished_at = _now()
                job.finished += 1
            job.status = "done" if job.finished == job.total else "running"


def top_reasons(scored, limit: int = 3) -> list[str]:
    """Titles of the findings that add the most points (the score floor is a rule, not a reason)."""
    titles = [i.title for i in scored.breakdown if i.rule_id != "SCORE_FLOOR"]
    return list(dict.fromkeys(titles))[:limit]


def _now() -> datetime:
    return datetime.now(timezone.utc)
