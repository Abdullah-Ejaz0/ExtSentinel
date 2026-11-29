"""The risk pipeline: one place that runs every step in order.

    backend report ─► review ─► endpoints ─► threat intel ─► destination trust ─► score ─► ScoredReport
    two stored versions ─► (pipeline each) ─► diff ─► VersionDiff

Each step is its own module; this file only wires them together. To change
a step, edit its module; to change the order or add a step, edit this file.

Getting the current report is kept cheap:
  1. a scored report saved in the last few minutes is reused as it is
  2. otherwise the Web Store is asked for the latest version (about 1 KB)
  3. the package is downloaded and analysed only if that version (or its
     SHA-256, or the analyser version) differs from what is stored
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from . import __version__, core
from .config import RiskSettings, settings as default_settings
from .core import ExtensionReport
from .diff import Snapshot, diff_versions
from .endpoints import extract_endpoints
from .intel.checker import IntelChecker
from .intel.publisher import PublisherLookup, publisher_domains
from .models import ScoredReport, VersionDiff
from .review import review_findings, review_minified_traces
from .scoring import SCORING_VERSION, score_findings
from .store import RiskStore
from .trust import assess_trust, manifest_of, review_first_party
from .updates import latest_version


class VersionNotFound(LookupError):
    """The requested version (or a version to compare with) has not been audited."""


class RiskEngine:
    def __init__(self, cfg: RiskSettings = default_settings, intel: IntelChecker | None = None,
                 store: RiskStore | None = None, client: httpx.Client | None = None) -> None:
        self.cfg = cfg
        self.intel = intel or IntelChecker(cfg)
        self.store = store or RiskStore(cfg.store_dir)
        if client is None and not cfg.offline:
            client = httpx.Client(timeout=cfg.http_timeout, headers={"User-Agent": f"ExtSentinel/{__version__}"})
        self.client = None if cfg.offline else client
        self.publisher = PublisherLookup(self.intel.client, self.intel.cache)

    # ------------------------------------------------------------ current state
    def current(self, ext_id: str, force: bool = False) -> ScoredReport:
        """Scored report of the latest Web Store version. force=True skips the reuse window."""
        ext_id = core.validate_extension_id(ext_id)
        if not force and self.cfg.recheck_minutes > 0:
            recent = self.store.recent_scored(ext_id, self.cfg.recheck_minutes * 60)
            if recent is not None and self._still_valid(recent):
                return recent
        report = self._current_report(ext_id)
        if not force:
            saved = self.store.load_scored(ext_id, report.version)
            if saved is not None and self._still_valid(saved, report):
                return saved
        return self._score_and_save(report)

    def _current_report(self, ext_id: str) -> ExtensionReport:
        latest = latest_version(ext_id, self.client, core.chrome_version())
        if latest.status == "not_found":
            raise core.ExtensionNotFound(f"{ext_id} is not available on the Chrome Web Store")
        if latest.status == "ok":
            stored = core.load_report(ext_id, latest.version) if latest.version in core.versions(ext_id) else None
            if stored is not None and stored.analyzer_version == core.analyzer_version and (
                    latest.sha256 is None or stored.package_sha256 == latest.sha256):
                return stored  # nothing changed: no download, no re-analysis
            return core.audit(ext_id, force=True)
        return core.audit(ext_id, force=False)  # version check failed: the backend's own cache decides

    @staticmethod
    def _still_valid(scored: ScoredReport, report: ExtensionReport | None = None) -> bool:
        """Saved scores are reused only if produced by this engine version from the same analysis."""
        same_analysis = report is None or (scored.report.package_sha256 == report.package_sha256
                                           and scored.report.analyzer_version == report.analyzer_version)
        same_engine = scored.scoring_version == SCORING_VERSION and scored.engine_version == __version__
        return same_engine and same_analysis

    def scored_upload(self, data: bytes) -> ScoredReport:
        return self._score_and_save(core.audit_upload(data))

    def _score_and_save(self, report: ExtensionReport) -> ScoredReport:
        scored = self.score_report(report)
        self.store.save_scored(scored)
        return scored

    # ------------------------------------------------------------ scoring
    def score_report(self, report: ExtensionReport) -> ScoredReport:
        findings, reviewed = review_findings(report.findings, report.files)
        package = core.load_package(report.extension_id, report.version)
        warnings = [] if package else ["The package was not stored; endpoints come from traced data flows only."]

        endpoints = extract_endpoints(package.files if package else {}, findings)
        intel = self.intel.assess(endpoints)
        publisher = publisher_domains(self.publisher.lookup(report.extension_id)) if report.source == "webstore" else set()
        trust = assess_trust(report.name, manifest_of(package.files if package else None), intel.domains, endpoints,
                             publisher)
        findings, restored = review_first_party(findings, trust)
        findings, unproven = review_minified_traces(findings, report.files, trust)
        extra = intel.findings + trust.findings
        result = score_findings(findings + extra, report.coverage, trust)

        return ScoredReport(
            report=report.model_copy(update={"findings": findings}),
            score=result.score,
            level=result.level,
            raw_points=result.raw_points,
            breakdown=result.breakdown,
            reviewed=reviewed + restored + unproven,
            intel_findings=extra,
            endpoints=endpoints,
            domains=trust.domains,
            owner_domains=trust.owner_domains,
            warnings=result.warnings + intel.warnings + warnings,
            scoring_version=result.scoring_version,
            engine_version=__version__,
            scored_at=datetime.now(timezone.utc),
        )

    # ------------------------------------------------------------ versions
    def diff(self, ext_id: str, from_version: str | None = None, to_version: str | None = None) -> VersionDiff:
        """Compare two audited versions; by default the latest with the one before it."""
        ext_id = core.validate_extension_id(ext_id)
        known = core.versions(ext_id)
        to_version = to_version or (known[-1] if known else None)
        if to_version not in known:
            raise VersionNotFound(f"version {to_version} of {ext_id} has not been audited" if to_version
                                  else f"{ext_id} has not been audited yet")
        if from_version is None:
            index = known.index(to_version)
            if index == 0:
                raise VersionNotFound(f"only one version of {ext_id} has been audited; "
                                      "a comparison is available after its next update")
            from_version = known[index - 1]
        elif from_version not in known:
            raise VersionNotFound(f"version {from_version} of {ext_id} has not been audited")
        return diff_versions(self._snapshot(ext_id, from_version), self._snapshot(ext_id, to_version))

    def _snapshot(self, ext_id: str, version: str) -> Snapshot:
        report = core.load_report(ext_id, version)
        if report is None:
            raise VersionNotFound(f"no stored report for version {version} of {ext_id}")
        s = self.store.load_scored(ext_id, version)
        if s is None or not self._still_valid(s, report):
            s = self._score_and_save(report)
        return Snapshot(s.report, s.endpoints, s.intel_findings, s.score, s.domains)
