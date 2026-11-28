"""Guards for the separation between riskintel and the analysis backend.

If one of these fails after the backend changes, update riskintel/core.py
(the only file that talks to the backend), not the rest of riskintel.
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from riskintel import core
from riskintel.api import app

RISKINTEL_DIR = Path(__file__).resolve().parent.parent / "riskintel"
IMPORT_BACKEND = re.compile(r"^\s*(from|import)\s+extsentinel\b", re.MULTILINE)


def test_only_core_imports_backend():
    offenders = [
        str(p.relative_to(RISKINTEL_DIR))
        for p in RISKINTEL_DIR.rglob("*.py")
        if p.name != "core.py" and IMPORT_BACKEND.search(p.read_text(encoding="utf-8"))
    ]
    assert offenders == [], f"import extsentinel through riskintel.core instead: {offenders}"


def test_backend_contract_fields_still_exist():
    """The backend fields riskintel reads. A rename in the backend shows up here first."""
    report_fields = set(core.ExtensionReport.model_fields)
    assert {"extension_id", "name", "version", "findings", "coverage", "permissions", "host_permissions"} <= report_fields
    finding_fields = set(core.Finding.model_fields)
    assert {"rule_id", "category", "severity", "confidence", "title", "description", "evidence", "tags"} <= finding_fields
    assert [s.value for s in core.Severity] == ["info", "low", "medium", "high", "critical"]
    assert {c.value for c in core.Confidence} == {"confirmed", "likely", "possible"}


def test_backend_routes_and_risk_routes_are_served():
    client = TestClient(app)
    assert client.get("/api/health").json()["status"] == "ok"
    body = client.get("/api/risk/health").json()
    assert body["status"] == "ok" and body["analyzer_version"] == core.analyzer_version


def test_unknown_version_returns_none():
    assert core.load_report("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0.0.0") is None
    assert core.load_package("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0.0.0") is None
