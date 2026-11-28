"""The risk pipeline: one place that runs every step in order.

    backend report ─► review ─► endpoints ─► threat intel ─► score ─► ScoredReport
    two stored versions ─► (pipeline each) ─► diff ─► VersionDiff

Each step is its own module; this file only wires them together. To change
a step, edit its module; to change the order or add a step, edit this file.
"""

from __future__ import annotations

from . import core
from .core import ExtensionReport
from .diff import Snapshot, diff_versions
from .endpoints import extract_endpoints
from .intel.checker import IntelChecker
from .models import ScoredReport, VersionDiff
from .review import review_findings
from .scoring import score_findings


class VersionNotFound(LookupError):
    """The requested version (or a version to compare with) has not been audited."""


class RiskEngine:
    def __init__(self, intel: IntelChecker | None = None) -> None:
        self.intel = intel or IntelChecker()

    def scored(self, ext_id: str, force: bool = False) -> ScoredReport:
        """Audit a Web Store extension (cached by the backend) and score it."""
        return self.score_report(core.audit(ext_id, force))

    def scored_upload(self, data: bytes) -> ScoredReport:
        return self.score_report(core.audit_upload(data))

    def score_report(self, report: ExtensionReport) -> ScoredReport:
        findings, reviewed = review_findings(report.findings)
        package = core.load_package(report.extension_id, report.version)
        warnings = [] if package else ["The package was not stored; endpoints come from traced data flows only."]

        endpoints = extract_endpoints(package.files if package else {}, findings)
        intel = self.intel.assess(endpoints)
        result = score_findings(findings + intel.findings, report.coverage)

        return ScoredReport(
            report=report.model_copy(update={"findings": findings}),
            score=result.score,
            level=result.level,
            raw_points=result.raw_points,
            breakdown=result.breakdown,
            reviewed=reviewed,
            intel_findings=intel.findings,
            endpoints=endpoints,
            domains=intel.domains,
            warnings=result.warnings + intel.warnings + warnings,
            scoring_version=result.scoring_version,
        )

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
        s = self.score_report(report)
        return Snapshot(s.report, s.endpoints, s.intel_findings, s.score)
