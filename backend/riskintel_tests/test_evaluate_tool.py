"""The evaluation tool (tools/evaluate.py): test set checks, auditing via a fake backend, metrics, output."""

import csv
import importlib.util
import json
from pathlib import Path

import httpx
import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "evaluate.py"
_spec = importlib.util.spec_from_file_location("evaluate_tool", TOOL)
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)

A, B, C = "a" * 32, "b" * 32, "c" * 32


def test_the_real_test_set_is_valid():
    entries = ev.load_testset(ev.DEFAULT_TESTSET)
    assert len(entries) >= 30
    assert {e["expected"] for e in entries} <= set(ev.LABELS)
    samples = [e for e in entries if "folder" in e]
    assert len(samples) >= 5 and any(e["expected"] == "malicious" for e in samples)


def test_samples_are_zipped_and_uploaded(tmp_path):
    (tmp_path / "s" / "js").mkdir(parents=True)
    (tmp_path / "s" / "manifest.json").write_text("{}")
    (tmp_path / "s" / "js" / "a.js").write_text("1")
    (tmp_path / "t.json").write_text(json.dumps({"extensions": [{"sample": "s", "name": "S", "expected": "malicious"}]}))
    [entry] = ev.load_testset(tmp_path / "t.json")
    assert entry["id"] == "sample:s"
    import zipfile, io
    assert sorted(zipfile.ZipFile(io.BytesIO(ev.zip_folder(entry["folder"]))).namelist()) == ["js/a.js", "manifest.json"]

    def backend(request):
        assert request.url.path == "/api/analyze/upload/scored" and b"manifest.json" in request.read()
        return httpx.Response(200, json={"score": 95, "level": "critical", "report": {"version": "1.0", "findings": []}})
    with httpx.Client(base_url="http://b", transport=httpx.MockTransport(backend)) as client:
        row = ev.audit_one(client, entry, fresh=False)
    assert (row["status"], row["score"], row["flagged"]) == ("ok", 95, True)


@pytest.mark.parametrize("entry, message", [
    ({"id": "x" * 32, "name": "n", "expected": "benign"}, "invalid extension ID"),
    ({"id": A, "name": "n", "expected": "fine"}, "'expected' must be"),
])
def test_bad_test_sets_are_refused(tmp_path, entry, message):
    path = tmp_path / "t.json"
    path.write_text(json.dumps({"extensions": [entry]}))
    with pytest.raises(ValueError, match=message):
        ev.load_testset(path)
    path.write_text(json.dumps({"extensions": [{"id": A, "name": "n", "expected": "benign"}] * 2}))
    with pytest.raises(ValueError, match="twice"):
        ev.load_testset(path)


def _fake_backend(request: httpx.Request) -> httpx.Response:
    ext_id = request.url.path.split("/")[3]
    if ext_id == C:
        return httpx.Response(404, json={"detail": "not available on the Chrome Web Store"})
    level, score = ("critical", 90) if ext_id == B else ("low", 12)
    assert request.url.params["force"] == "true"
    return httpx.Response(200, json={
        "score": score, "level": level,
        "report": {"version": "1.0", "findings": [{}, {}]},
        "intel_findings": [{}],
        "endpoints": [{"host": "a.com"}, {"host": "list.com", "listed_only": True}],
        "breakdown": [{"rule_id": "SCORE_FLOOR", "title": "floor"}, {"rule_id": "R1", "title": "Sends cookies"},
                      {"rule_id": "R1", "title": "Sends cookies"}, {"rule_id": "R2", "title": "Runs remote code"}],
    })


def test_audit_one_reads_the_scored_report_and_errors():
    entries = [{"id": A, "name": "Good", "expected": "benign", "category": "dev"},
               {"id": B, "name": "Bad", "expected": "malicious", "category": "dev"},
               {"id": C, "name": "Gone", "expected": "benign", "category": "dev"}]
    with httpx.Client(base_url="http://backend", transport=httpx.MockTransport(_fake_backend)) as client:
        good, bad, gone = (ev.audit_one(client, e, fresh=True) for e in entries)
    assert (good["status"], good["score"], good["flagged"], good["findings"], good["endpoints"]) == ("ok", 12, False, 3, 1)
    assert good["top_reasons"] == ["Sends cookies", "Runs remote code"]  # no floor, no duplicates
    assert bad["flagged"] is True
    assert (gone["status"], gone["error"]) == ("error", "not available on the Chrome Web Store")


def _row(expected, score, level, category="x", status="ok"):
    return {"id": A, "name": "n", "category": category, "expected": expected, "installed": False,
            "status": status, "version": "1", "score": score if status == "ok" else None, "level": level,
            "flagged": level in ev.FLAGGED, "findings": 1, "endpoints": 0, "seconds": 2.0,
            "top_reasons": ["r1", "r2"], "error": "" if status == "ok" else "boom"}


def test_summary_rates():
    rows = [_row("benign", 5, "safe"), _row("benign", 30, "medium"), _row("benign", 60, "high"),
            _row("benign", 0, "", status="error"), _row("malicious", 95, "critical"), _row("malicious", 20, "low"),
            _row("unknown", 100, "critical")]
    s = ev.summarize(rows)
    assert (s["audited"], s["errors"]) == (6, 1)
    assert s["false_alarm_rate"] == pytest.approx(1 / 3, abs=0.001)
    assert s["detection_rate"] == 0.5
    assert s["by_expected"]["benign"]["levels"] == {"safe": 1, "low": 0, "medium": 1, "high": 1, "critical": 0}
    assert s["by_expected"]["unknown"]["flagged"] == 1  # listed, but not part of either rate
    assert "questionable" not in s["by_expected"]
    assert ev.summarize([_row("benign", 1, "safe")])["detection_rate"] is None


def test_results_are_written_as_json_and_csv(tmp_path):
    rows = [_row("benign", 5, "safe"), _row("benign", 60, "high")]
    json_path, csv_path = ev.write_results(tmp_path, rows, ev.summarize(rows), {"engine_version": "x"})
    assert json.loads(json_path.read_text())["meta"]["engine_version"] == "x"
    lines = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    assert [r["score"] for r in lines] == ["60", "5"]  # riskiest first
    assert lines[0]["top_reasons"] == "r1 | r2"
