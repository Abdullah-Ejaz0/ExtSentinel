"""The update test (tools/update_test.py): two versions of a real sample, analysed and compared."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from riskintel.models import AlertLevel
from riskintel.pipeline import RiskEngine
from riskintel.store import RiskStore

from .helpers import make_settings

TOOL = Path(__file__).resolve().parent.parent / "tools" / "update_test.py"
_spec = importlib.util.spec_from_file_location("update_tool", TOOL)
ut = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ut)


def test_malicious_update_raises_a_high_alert_and_can_be_shown(tmp_path):
    cfg = make_settings(tmp_path)
    engine = RiskEngine(cfg)
    diff = ut.compare(ut.SAMPLES / "update_v1", ut.SAMPLES / "update_v2", engine)
    assert (diff.from_version, diff.to_version, diff.alert) == ("1.0.0", "1.1.0", AlertLevel.HIGH)
    assert diff.added_permissions == ["cookies"] and diff.added_host_permissions == ["<all_urls>"]
    assert any("sync.page-notes-cloud.example-sync.net" in line for line in diff.summary)
    assert diff.new_score - diff.old_score >= 50

    store = RiskStore(cfg.store_dir)
    alert = ut.store_alert(diff, "b" * 32, store)
    assert store.alerts()[-1].alert_id == alert.alert_id and alert.name == "[test] Page Notes"


def test_same_version_twice_raises_no_alert(tmp_path):
    diff = ut.compare(ut.SAMPLES / "update_v1", ut.SAMPLES / "update_v1", RiskEngine(make_settings(tmp_path)))
    assert diff.alert == AlertLevel.NONE
