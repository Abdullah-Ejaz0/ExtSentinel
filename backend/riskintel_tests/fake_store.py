"""A fake Chrome Web Store + backend for testing scans, monitoring and the API.

Tests "publish" versions and "remove" extensions; the fake then behaves like
the real backend: an audit downloads the latest version and stores it.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

from riskintel import core
from riskintel.updates import LatestVersion

from .helpers import make_report


class FakeWebStore:
    def __init__(self, monkeypatch) -> None:
        self.published: dict[str, dict[str, tuple]] = {}  # ext -> version -> (report, files)
        self.latest: dict[str, str] = {}
        self.stored: dict[str, dict[str, object]] = {}  # ext -> version -> report as analysed at download time
        self.audits: list[tuple[str, bool]] = []  # (ext_id, force) per real analysis
        self.version_checks = 0
        self.fail_next: dict[str, list[Exception]] = {}  # ext -> errors the next audits raise, in order
        self.hold: dict[str, object] = {}  # ext -> threading.Event an audit waits for (a slow download)
        monkeypatch.setattr(core, "audit", self.audit)
        monkeypatch.setattr(core, "audit_upload", lambda data, mode="dataflow": self._upload(data))
        monkeypatch.setattr(core, "load_report", self.load_report)
        monkeypatch.setattr(core, "load_package", self.load_package)
        monkeypatch.setattr(core, "versions", lambda e: sorted(self.stored.get(e, [])))
        monkeypatch.setattr("riskintel.pipeline.latest_version", self.latest_version)

    # -------------------------------------------------- test controls
    def publish(self, ext_id: str, version: str, *, permissions=(), hosts=(), findings=(), files=None, name="Helper"):
        report = make_report(version, permissions, hosts, findings=findings, ext_id=ext_id)
        report = report.model_copy(update={"name": name, "package_sha256": hashlib.sha256(
            f"{ext_id}{version}".encode()).hexdigest()})
        self.published.setdefault(ext_id, {})[version] = (report, files or {})
        self.latest[ext_id] = version

    def remove(self, ext_id: str) -> None:
        self.latest.pop(ext_id, None)

    # -------------------------------------------------- fakes of the backend
    def latest_version(self, ext_id, client, chrome_version) -> LatestVersion:
        self.version_checks += 1
        if ext_id not in self.latest:
            return LatestVersion("not_found")
        version = self.latest[ext_id]
        return LatestVersion("ok", version, self.published[ext_id][version][0].package_sha256)

    def audit(self, ext_id, force=False, mode="dataflow"):
        ext_id = core.validate_extension_id(ext_id)
        if ext_id not in self.latest:
            raise core.ExtensionNotFound(f"{ext_id} is not available on the Chrome Web Store")
        if self.fail_next.get(ext_id):
            raise self.fail_next[ext_id].pop(0)
        if ext_id in self.hold:
            self.hold[ext_id].wait(10)
        self.audits.append((ext_id, force))
        version = self.latest[ext_id]
        report = self.published[ext_id][version][0]
        self.stored.setdefault(ext_id, {})[version] = report  # like the backend: re-analysis overwrites
        return report

    def load_report(self, ext_id, version, mode="dataflow"):
        return self.stored.get(ext_id, {}).get(version)

    def load_package(self, ext_id, version):
        entry = self.published.get(ext_id, {}).get(version)
        return SimpleNamespace(files=entry[1]) if entry and version in self.stored.get(ext_id, []) else None

    def _upload(self, data):
        return make_report("9.9", ext_id="local-" + hashlib.sha256(data).hexdigest()[:16])
