"""HTTP entry point: the backend's API plus the risk-engine routes.

Run:  uvicorn riskintel.api:app --port 8000

Our routes are added to the backend's app through a router, so its own
endpoints, CORS policy and docs stay exactly as Abdullah defined them.
Blocking work runs in the backend's thread pool, so both share one CPU limit.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from . import __version__, core
from .models import ScoredReport, VersionDiff
from .pipeline import RiskEngine, VersionNotFound

MAX_BATCH = 50
engine = RiskEngine()


class ScoredBatchRequest(BaseModel):
    extension_ids: list[str] = Field(min_length=1, max_length=MAX_BATCH)
    force: bool = False


class ScoredBatchResponse(BaseModel):
    reports: list[ScoredReport]
    errors: dict[str, str] = Field(description="extension id -> reason it could not be scored")


router = APIRouter(prefix="/api", tags=["risk engine"])


@router.get("/risk/health")
async def risk_health() -> dict:
    return {"status": "ok", "riskintel_version": __version__, "analyzer_version": core.analyzer_version}


@router.get("/extensions/{ext_id}/scored", response_model=ScoredReport)
async def scored(ext_id: str, force: bool = False) -> ScoredReport:
    """Analyse (or reuse the cached analysis of) one Web Store extension and score it."""
    try:
        return await core.run_in_worker(engine.scored, ext_id, force)
    except Exception as exc:
        raise core.http_error(exc) from exc


@router.post("/analyze/scored", response_model=ScoredBatchResponse)
async def scored_batch(req: ScoredBatchRequest) -> ScoredBatchResponse:
    ids = list(dict.fromkeys(i.strip().lower() for i in req.extension_ids))
    results = await asyncio.gather(*(core.run_in_worker(engine.scored, i, req.force) for i in ids),
                                   return_exceptions=True)
    reports, errors = [], {}
    for ext_id, res in zip(ids, results):
        if isinstance(res, Exception):
            errors[ext_id] = core.http_error(res).detail
        else:
            reports.append(res)
    return ScoredBatchResponse(reports=reports, errors=errors)


@router.get("/extensions/{ext_id}/diff", response_model=VersionDiff)
async def diff(ext_id: str, from_version: str | None = Query(None), to_version: str | None = Query(None)) -> VersionDiff:
    """What changed between two audited versions (default: the latest and the one before it)."""
    try:
        return await core.run_in_worker(engine.diff, ext_id, from_version, to_version)
    except VersionNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except Exception as exc:
        raise core.http_error(exc) from exc


@router.post("/analyze/upload/scored", response_model=ScoredReport)
async def scored_upload(file: UploadFile = File(...)) -> ScoredReport:
    """Score a .crx or .zip that is not on the Web Store (e.g. our own test extensions)."""
    limit = core.max_upload_bytes()
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"file exceeds {limit} bytes")
    try:
        return await core.run_in_worker(engine.scored_upload, data)
    except Exception as exc:
        raise core.http_error(exc) from exc


app = core.analysis_app
app.include_router(router)
