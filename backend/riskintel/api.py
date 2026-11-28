"""HTTP entry point: the backend's API plus the risk-engine routes.

Run:  uvicorn riskintel.api:app --port 8000

Our routes are added to the backend's app through a router, so its own
endpoints, CORS policy and docs stay exactly as Abdullah defined them.
"""

from __future__ import annotations

from fastapi import APIRouter

from . import __version__
from .core import analysis_app, analyzer_version

router = APIRouter(prefix="/api/risk", tags=["risk engine"])


@router.get("/health")
async def risk_health() -> dict:
    return {"status": "ok", "riskintel_version": __version__, "analyzer_version": analyzer_version}


app = analysis_app
app.include_router(router)
