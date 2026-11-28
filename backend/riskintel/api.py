"""HTTP entry point: the backend's API plus the risk-engine routes.

Run:  uvicorn riskintel.api:app --port 8000

Our routes are added to the backend's app through a router, so its own
endpoints, CORS policy and docs stay exactly as Abdullah defined them.
The scheduler starts and stops with the server (wrapped lifespan).
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from . import __version__, core
from .config import RiskSettings, settings
from .jobs import ScanManager
from .models import Alert, ScanJob, ScoredReport, VersionDiff, WatchEntry
from .monitor import Monitor
from .pipeline import RiskEngine, VersionNotFound
from .scheduler import Scheduler
from .store import RiskStore

MAX_BATCH = 50


@dataclass
class Services:
    engine: RiskEngine
    monitor: Monitor
    scans: ScanManager
    scheduler: Scheduler
    cfg: RiskSettings


def build_services(cfg: RiskSettings = settings, engine: RiskEngine | None = None) -> Services:
    store = RiskStore(cfg.store_dir)
    engine = engine or RiskEngine(cfg, store=store)
    monitor = Monitor(engine, engine.store)
    scans = ScanManager(monitor, cfg.scan_workers)
    scheduler = Scheduler(engine.store, scans, cfg.scan_interval_hours, cfg.scheduler_tick_seconds)
    return Services(engine, monitor, scans, scheduler, cfg)


services = build_services()


class IdsRequest(BaseModel):
    extension_ids: list[str] = Field(min_length=1, max_length=MAX_BATCH)
    force: bool = False


class WatchlistSync(BaseModel):
    extension_ids: list[str] = Field(max_length=500)


class ScoredBatchResponse(BaseModel):
    reports: list[ScoredReport]
    errors: dict[str, str] = Field(description="extension id -> reason it could not be scored")


router = APIRouter(prefix="/api", tags=["risk engine"])


@router.get("/risk/health")
async def risk_health() -> dict:
    return {"status": "ok", "riskintel_version": __version__, "analyzer_version": core.analyzer_version,
            "scheduler": services.scheduler.status()}


# ------------------------------------------------------------------ scoring
@router.get("/extensions/{ext_id}/scored", response_model=ScoredReport)
async def scored(ext_id: str, force: bool = False) -> ScoredReport:
    """Score one Web Store extension. Waits for the analysis; prefer /scans for many or large extensions."""
    try:
        return (await core.run_in_worker(services.monitor.scan, ext_id, force)).scored
    except Exception as exc:
        raise core.http_error(exc) from exc


@router.post("/analyze/scored", response_model=ScoredBatchResponse)
async def scored_batch(req: IdsRequest) -> ScoredBatchResponse:
    ids = list(dict.fromkeys(i.strip().lower() for i in req.extension_ids))
    results = await asyncio.gather(*(core.run_in_worker(services.monitor.scan, i, req.force) for i in ids),
                                   return_exceptions=True)
    reports, errors = [], {}
    for ext_id, res in zip(ids, results):
        if isinstance(res, Exception):
            errors[ext_id] = core.http_error(res).detail
        else:
            reports.append(res.scored)
    return ScoredBatchResponse(reports=reports, errors=errors)


@router.post("/analyze/upload/scored", response_model=ScoredReport)
async def scored_upload(file: UploadFile = File(...)) -> ScoredReport:
    """Score a .crx or .zip that is not on the Web Store (e.g. our own test extensions)."""
    limit = core.max_upload_bytes()
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"file exceeds {limit} bytes")
    try:
        return await core.run_in_worker(services.engine.scored_upload, data)
    except Exception as exc:
        raise core.http_error(exc) from exc


@router.get("/extensions/{ext_id}/diff", response_model=VersionDiff)
async def diff(ext_id: str, from_version: str | None = Query(None), to_version: str | None = Query(None)) -> VersionDiff:
    """What changed between two audited versions (default: the latest and the one before it)."""
    try:
        return await core.run_in_worker(services.engine.diff, ext_id, from_version, to_version)
    except VersionNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except Exception as exc:
        raise core.http_error(exc) from exc


# ------------------------------------------------------------------ background scans
@router.post("/scans", response_model=ScanJob, status_code=202)
async def start_scan(req: IdsRequest) -> ScanJob:
    """Start a background scan and return at once; poll GET /api/scans/{job_id}. Scanned IDs are watched."""
    return services.scans.submit(req.extension_ids, req.force)


@router.get("/scans/{job_id}", response_model=ScanJob)
async def scan_status(job_id: str) -> ScanJob:
    job = services.scans.get(job_id)
    if job is None:
        raise HTTPException(404, "unknown or expired scan job")
    return job


# ------------------------------------------------------------------ regular scans
@router.get("/watchlist", response_model=list[WatchEntry])
async def get_watchlist() -> list[WatchEntry]:
    return services.engine.store.watchlist()


@router.put("/watchlist", response_model=list[WatchEntry])
async def sync_watchlist(req: WatchlistSync) -> list[WatchEntry]:
    """Replace the watchlist, e.g. with the extensions currently installed in the browser."""
    try:
        ids = [core.validate_extension_id(i) for i in req.extension_ids]
    except core.InvalidExtensionId as exc:
        raise HTTPException(400, str(exc)) from exc
    return services.engine.store.sync_watchlist(ids)


@router.delete("/watchlist/{ext_id}", status_code=204)
async def unwatch(ext_id: str) -> None:
    if not services.engine.store.unwatch(ext_id.strip().lower()):
        raise HTTPException(404, "extension is not on the watchlist")


@router.get("/alerts", response_model=list[Alert])
async def alerts(since: datetime | None = None, extension_id: str | None = None) -> list[Alert]:
    """Alerts, oldest first. Pass `since` (the newest created_at you have) to get only new ones."""
    return services.engine.store.alerts(since, extension_id)


app = core.analysis_app
app.include_router(router)

_backend_lifespan = app.router.lifespan_context


@asynccontextmanager
async def _lifespan(application):
    if services.cfg.scheduler_enabled:
        services.scheduler.start()
    try:
        async with _backend_lifespan(application) as state:
            yield state
    finally:
        services.scheduler.stop()
        services.scans.shutdown()
        core.shutdown_analysis_processes()


app.router.lifespan_context = _lifespan
