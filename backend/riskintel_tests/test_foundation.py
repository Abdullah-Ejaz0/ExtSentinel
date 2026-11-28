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


def test_analysis_runs_in_a_child_process_and_errors_come_back(tmp_path, monkeypatch):
    import io
    import json
    import zipfile

    import pytest

    monkeypatch.setenv("EXTSENTINEL_DATA_DIR", str(tmp_path))  # the child process stores data here
    core.shutdown_analysis_processes()  # so the pool starts with this environment
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("manifest.json", json.dumps({"manifest_version": 3, "name": "Tiny", "version": "1.0",
                                                "permissions": ["cookies"]}))
    try:
        report = core.audit_upload(buf.getvalue())
        assert report.name == "Tiny" and "cookies" in report.permissions
        assert any(tmp_path.rglob("*.json"))  # written by the child, not into the real data folder
        with pytest.raises(Exception) as err:
            core.audit_upload(b"not a zip at all")
        assert core.http_error(err.value).status_code == 422  # the backend's own error type survived
    finally:
        core.shutdown_analysis_processes()


def test_shutdown_stops_busy_analysis_processes():
    import time

    pool = core._analysis_pool()
    pool.submit(time.sleep, 60)  # a "long analysis" keeps one worker busy
    time.sleep(1.5)
    workers = list(pool._processes.values())
    assert any(p.is_alive() for p in workers)
    core.shutdown_analysis_processes()
    for p in workers:
        p.join(5)
    assert not any(p.is_alive() for p in workers)


def test_unknown_version_returns_none():
    assert core.load_report("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0.0.0") is None
    assert core.load_package("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0.0.0") is None
