"""Background scans, regular re-scans, version checks and alerts (fake Web Store, no network)."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from riskintel import api, core
from riskintel.core import Severity
from riskintel.models import Alert, AlertLevel
from riskintel.store import RiskStore
from riskintel.updates import parse_update_response

from .fake_store import FakeWebStore
from .helpers import EXT_ID, make_finding, make_settings

OTHER_ID = "b" * 32
COOKIE_THEFT = make_finding("EXFIL_COOKIES", "Sends your cookies to stats-hub.xyz", Severity.CRITICAL,
                            tags=["label:COOKIES", "dest_class:third_party", "dest_host:stats-hub.xyz"])


@pytest.fixture
def web(monkeypatch):
    return FakeWebStore(monkeypatch)


@pytest.fixture
def svc(tmp_path, web):
    services = api.build_services(make_settings(tmp_path, recheck_minutes=0))
    services.monitor.retry_delay_seconds = 0
    yield services
    services.scans.shutdown()


def wait_for(svc, job_id, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = svc.scans.get(job_id)
        if job.status == "done":
            return job
        time.sleep(0.02)
    raise AssertionError("scan job did not finish")


# ------------------------------------------------------------------ version check (pipeline.current)
def test_unchanged_version_is_not_downloaded_or_analysed_again(svc, web):
    web.publish(EXT_ID, "1.0")
    svc.engine.current(EXT_ID)
    svc.engine.current(EXT_ID)
    svc.engine.current(EXT_ID, force=True)
    assert web.audits == [(EXT_ID, True)] and web.version_checks == 3


def test_new_version_is_analysed(svc, web):
    web.publish(EXT_ID, "1.0")
    svc.engine.current(EXT_ID)
    web.publish(EXT_ID, "1.1")
    assert svc.engine.current(EXT_ID).report.version == "1.1" and len(web.audits) == 2


def test_republished_package_with_same_version_is_analysed(svc, web):
    web.publish(EXT_ID, "1.0")
    svc.engine.current(EXT_ID)
    report, files = web.published[EXT_ID]["1.0"]
    web.published[EXT_ID]["1.0"] = (report.model_copy(update={"package_sha256": "f" * 64}), files)
    svc.engine.current(EXT_ID)
    assert len(web.audits) == 2


def test_recent_score_is_reused_without_any_network(tmp_path, web):
    svc = api.build_services(make_settings(tmp_path, recheck_minutes=30))
    web.publish(EXT_ID, "1.0")
    first = svc.engine.current(EXT_ID)
    again = svc.engine.current(EXT_ID)
    assert web.version_checks == 1 and again.score == first.score
    svc.engine.current(EXT_ID, force=True)
    assert web.version_checks == 2


def test_failed_version_check_falls_back_to_the_backend(svc, web, monkeypatch):
    from riskintel.updates import LatestVersion
    web.publish(EXT_ID, "1.0")
    monkeypatch.setattr("riskintel.pipeline.latest_version", lambda *a: LatestVersion("error"))
    assert svc.engine.current(EXT_ID).report.version == "1.0" and web.audits == [(EXT_ID, False)]


def test_parse_update_response():
    ok = ('<gupdate xmlns="http://www.google.com/update2/response"><app appid="%s" status="ok">'
          '<updatecheck status="ok" version="4.9.135" hash_sha256="ab"/></app></gupdate>') % EXT_ID
    gone = ('<gupdate xmlns="http://www.google.com/update2/response">'
            '<app appid="%s" status="error-unknownApplication"/></gupdate>') % EXT_ID
    assert parse_update_response(ok, EXT_ID).version == "4.9.135"
    assert parse_update_response(gone, EXT_ID).status == "not_found"
    assert parse_update_response("<not xml", EXT_ID).status == "error"


# ------------------------------------------------------------------ monitor and alerts
def test_riskier_update_raises_an_alert_and_updates_the_watchlist(svc, web):
    svc.engine.store.watch([EXT_ID])
    web.publish(EXT_ID, "1.0", permissions=["storage"], name="Helper")
    first = svc.monitor.scan(EXT_ID)
    assert first.new_version and first.alert is None  # first sighting: nothing to compare with

    web.publish(EXT_ID, "1.1", permissions=["storage", "cookies"], hosts=["<all_urls>"], findings=[COOKIE_THEFT])
    second = svc.monitor.scan(EXT_ID)
    assert second.alert is not None and second.alert.level == AlertLevel.HIGH
    assert (second.alert.from_version, second.alert.to_version) == ("1.0", "1.1")
    assert "Can now read and change your data on all websites" in second.alert.summary
    entry = svc.engine.store.watch_entry(EXT_ID)
    assert (entry.last_version, entry.name, entry.last_level.value) == ("1.1", "Helper", "critical")


def test_harmless_update_raises_no_alert(svc, web):
    web.publish(EXT_ID, "1.0", permissions=["storage", "cookies"])
    svc.monitor.scan(EXT_ID)
    web.publish(EXT_ID, "1.1", permissions=["storage"])
    assert svc.monitor.scan(EXT_ID).alert is None and svc.engine.store.alerts() == []


def test_removal_from_the_store_alerts_once(svc, web):
    svc.engine.store.watch([EXT_ID])
    web.publish(EXT_ID, "1.0", name="Helper")
    svc.monitor.scan(EXT_ID)
    web.remove(EXT_ID)
    for _ in range(2):
        with pytest.raises(core.ExtensionNotFound):
            svc.monitor.scan(EXT_ID)
    alerts = svc.engine.store.alerts()
    assert [(a.kind, a.level) for a in alerts] == [("removed", AlertLevel.HIGH)]
    assert alerts[0].summary[0] == "Helper was removed from the Chrome Web Store"
    assert svc.engine.store.watch_entry(EXT_ID).removed_from_store


def test_extension_never_on_the_store_is_not_called_removed(svc, web):
    svc.engine.store.watch([EXT_ID])  # e.g. an unpacked extension the browser reported
    with pytest.raises(core.ExtensionNotFound):
        svc.monitor.scan(EXT_ID)
    entry = svc.engine.store.watch_entry(EXT_ID)
    assert not entry.removed_from_store and "Not available" in entry.last_error
    assert svc.engine.store.alerts() == []


def test_scores_from_an_older_engine_version_are_recomputed(svc, web, monkeypatch):
    web.publish(EXT_ID, "1.0")
    first = svc.engine.current(EXT_ID)
    assert first.engine_version and first.scored_at is not None
    monkeypatch.setattr("riskintel.pipeline.__version__", "9.9.9")
    again = svc.engine.current(EXT_ID)
    assert again.engine_version == "9.9.9" and len(web.audits) == 1  # rescored, not re-analysed


# ------------------------------------------------------------------ background jobs
def test_background_job_returns_at_once_and_reports_each_extension(svc, web):
    web.publish(EXT_ID, "1.0", findings=[COOKIE_THEFT])
    job = svc.scans.submit([EXT_ID, "bad id", "c" * 32])
    assert job.total == 3 and job.items[1].status == "error"
    done = wait_for(svc, job.job_id)
    by_id = {i.extension_id: i for i in done.items}
    assert by_id[EXT_ID].status == "done" and by_id[EXT_ID].score >= 75 and by_id[EXT_ID].new_version
    assert by_id[EXT_ID].reasons == ["Sends your cookies to stats-hub.xyz"]  # the floor line is not a reason
    assert by_id["c" * 32].status == "error" and "not available" in by_id["c" * 32].error
    assert done.finished == 3
    assert {e.extension_id for e in svc.engine.store.watchlist()} == {EXT_ID, "c" * 32}  # valid IDs are watched


def test_unknown_job_is_none(svc):
    assert svc.scans.get("nope") is None


def test_temporary_download_failure_is_retried(svc, web):
    web.publish(EXT_ID, "1.0")
    web.fail_next[EXT_ID] = [core.FetchError("download failed: peer closed connection")]
    assert svc.monitor.scan(EXT_ID).scored.report.version == "1.0"
    web.fail_next[EXT_ID] = [core.FetchError("timeout"), core.FetchError("timeout again")]
    web.publish(EXT_ID, "1.1")
    with pytest.raises(core.FetchError):  # gives up after two attempts
        svc.monitor.scan(EXT_ID)


def test_not_on_store_is_not_retried(svc, web, monkeypatch):
    calls = []
    real = svc.engine.current
    monkeypatch.setattr(svc.engine, "current", lambda *a: (calls.append(a), real(*a))[1])
    with pytest.raises(core.ExtensionNotFound):
        svc.monitor.scan("c" * 32)
    assert len(calls) == 1


def test_scan_now_is_not_held_up_by_scheduled_rescans(svc, web):
    import threading
    for ext in (EXT_ID, OTHER_ID):
        web.publish(ext, "1.0")
    web.hold[EXT_ID] = threading.Event()  # the scheduled scan of EXT_ID is very slow
    svc.engine.store.watch([EXT_ID])
    scheduled = svc.scheduler.run_due(datetime.now(timezone.utc))
    requested = svc.scans.submit([OTHER_ID])  # the user presses "Scan now" meanwhile
    assert wait_for(svc, requested.job_id).items[0].status == "done"
    assert svc.scans.get(scheduled.job_id).status != "done"  # still busy, and did not block the user
    web.hold[EXT_ID].set()
    assert wait_for(svc, scheduled.job_id).items[0].status == "done"


# ------------------------------------------------------------------ scheduler
def test_scheduler_rescans_only_extensions_that_are_due(svc, web):
    web.publish(EXT_ID, "1.0")
    web.publish(OTHER_ID, "1.0")
    svc.engine.store.watch([EXT_ID, OTHER_ID])
    now = datetime.now(timezone.utc)
    svc.engine.store.update_watch(EXT_ID, last_checked=now - timedelta(hours=1))
    svc.engine.store.update_watch(OTHER_ID, last_checked=now - timedelta(hours=13))
    job = svc.scheduler.run_due(now)
    assert job.trigger == "schedule" and [i.extension_id for i in job.items] == [OTHER_ID]
    wait_for(svc, job.job_id)
    assert svc.scheduler.run_due(datetime.now(timezone.utc)) is None  # both are fresh now


def test_scheduler_catches_an_update_and_alerts(svc, web):
    web.publish(EXT_ID, "1.0")
    wait_for(svc, svc.scans.submit([EXT_ID]).job_id)
    web.publish(EXT_ID, "1.1", findings=[COOKIE_THEFT])
    job = svc.scheduler.run_due(datetime.now(timezone.utc) + timedelta(hours=13))
    item = wait_for(svc, job.job_id).items[0]
    assert item.new_version and item.alert_id is not None
    assert svc.engine.store.alerts()[0].to_version == "1.1"


def test_scheduler_thread_starts_and_stops(svc, web):
    svc.scheduler.tick_seconds = 0.05
    svc.scheduler.start()
    assert svc.scheduler.running
    svc.scheduler.stop()
    assert not svc.scheduler.running


# ------------------------------------------------------------------ store
def test_store_watchlist_sync_and_unwatch(tmp_path):
    store = RiskStore(tmp_path)
    store.watch([EXT_ID, OTHER_ID])
    store.update_watch(EXT_ID, last_version="1.0")
    kept = store.sync_watchlist([EXT_ID, "c" * 32])
    assert [e.extension_id for e in kept] == [EXT_ID, "c" * 32] and kept[0].last_version == "1.0"
    assert store.unwatch(EXT_ID) and not store.unwatch(EXT_ID)


def test_store_alerts_since_and_corrupt_files(tmp_path):
    store = RiskStore(tmp_path)
    t0 = datetime(2026, 11, 1, tzinfo=timezone.utc)
    for i in range(3):
        store.add_alert(Alert(alert_id=str(i), created_at=t0 + timedelta(days=i), extension_id=EXT_ID, name="n",
                              kind="update", level=AlertLevel.LOW, summary=["s"]))
    assert [a.alert_id for a in store.alerts(since=t0)] == ["1", "2"]
    (tmp_path / "watchlist.json").write_text("{broken", encoding="utf-8")
    assert store.watchlist() == []  # a damaged file never crashes a scan


# ------------------------------------------------------------------ HTTP routes
@pytest.fixture
def client(svc, monkeypatch):
    monkeypatch.setattr(api, "services", svc)
    return TestClient(api.app)


def test_scan_routes(client, svc, web):
    web.publish(EXT_ID, "1.0")
    resp = client.post("/api/scans", json={"extension_ids": [EXT_ID]})
    assert resp.status_code == 202
    job_id = resp.json()["job_id"]
    wait_for(svc, job_id)
    assert client.get(f"/api/scans/{job_id}").json()["items"][0]["status"] == "done"
    assert client.get("/api/scans/unknown").status_code == 404


def test_watchlist_routes(client):
    assert client.put("/api/watchlist", json={"extension_ids": [EXT_ID, OTHER_ID]}).status_code == 200
    assert [e["extension_id"] for e in client.get("/api/watchlist").json()] == [EXT_ID, OTHER_ID]
    assert client.delete(f"/api/watchlist/{EXT_ID}").status_code == 204
    assert client.delete(f"/api/watchlist/{EXT_ID}").status_code == 404
    assert client.put("/api/watchlist", json={"extension_ids": ["bad"]}).status_code == 400


def test_alert_route_filters_by_time(client, svc, web):
    web.publish(EXT_ID, "1.0")
    svc.monitor.scan(EXT_ID)
    web.publish(EXT_ID, "1.1", findings=[COOKIE_THEFT])
    svc.monitor.scan(EXT_ID)
    alerts = client.get("/api/alerts").json()
    assert len(alerts) == 1 and alerts[0]["kind"] == "update"
    since = alerts[0]["created_at"]
    assert client.get("/api/alerts", params={"since": since}).json() == []


def test_server_lifespan_starts_and_stops_the_scheduler(tmp_path, web, monkeypatch):
    svc = api.build_services(make_settings(tmp_path, scheduler_enabled=True, scheduler_tick_seconds=60))
    monkeypatch.setattr(api, "services", svc)
    with TestClient(api.app) as client:
        assert client.get("/api/risk/health").json()["scheduler"]["running"] is True
    assert not svc.scheduler.running
