"""Builders for fake reports and findings shared by the riskintel tests."""

from __future__ import annotations

from datetime import datetime, timezone

from riskintel.config import RiskSettings
from riskintel.core import Category, Confidence, ExtensionReport, Finding, Severity, analyzer_version

EXT_ID = "a" * 32


def make_settings(tmp_path, **overrides) -> RiskSettings:
    """Offline settings with all storage inside the test's temporary folder."""
    values = dict(offline=True, store_dir=tmp_path / "store", intel_cache_dir=tmp_path / "intel",
                  scheduler_enabled=False, scan_workers=2)
    values.update(overrides)
    return RiskSettings(**values)


def make_report(version="1.0", permissions=(), hosts=(), optional=(), findings=(), ext_id=EXT_ID) -> ExtensionReport:
    return ExtensionReport.model_validate({
        "extension_id": ext_id, "name": "Helper", "version": version, "manifest_version": 3,
        "source": "webstore", "package_sha256": "0" * 64, "analyzed_at": datetime(2026, 11, 1, tzinfo=timezone.utc),
        "analyzer_version": analyzer_version, "mode": "dataflow", "findings": list(findings),
        "coverage": {"parser": "tree-sitter", "js_files": 1, "parsed_files": 1, "fallback_files": [],
                     "obfuscated_files": [], "library_files": []},
        "permissions": list(permissions), "host_permissions": list(hosts),
        "optional_permissions": list(optional), "files": [],
    })


def make_finding(rule="EXFIL_COOKIES", title="t", sev=Severity.MEDIUM, cat=Category.EXFILTRATION,
                 conf=Confidence.CONFIRMED, tags=()) -> Finding:
    return Finding(rule_id=rule, category=cat, severity=sev, confidence=conf, title=title, description="d",
                   tags=list(tags))
