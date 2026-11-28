"""The only bridge between riskintel and Abdullah's analysis backend (`extsentinel`).

Rule: no other riskintel module imports `extsentinel` directly. Everything we
need from it is re-exported or wrapped here. If the backend renames, moves or
changes something, this is the only file that has to be updated.
"""

from __future__ import annotations

from extsentinel import __version__ as analyzer_version
from extsentinel.api import _http_error, _run
from extsentinel.api import app as analysis_app
from extsentinel.api import auditor as _auditor
from extsentinel.fetcher import ExtensionNotFound, InvalidExtensionId, validate_extension_id
from extsentinel.models import (
    Category,
    Confidence,
    Evidence,
    ExtensionReport,
    Finding,
    Severity,
)
from extsentinel.manifest import is_all_hosts
from extsentinel.package import ExtensionPackage, unpack

__all__ = [
    "Category",
    "Confidence",
    "Evidence",
    "ExtensionNotFound",
    "ExtensionPackage",
    "ExtensionReport",
    "Finding",
    "InvalidExtensionId",
    "Severity",
    "analysis_app",
    "analyzer_version",
    "audit",
    "audit_upload",
    "chrome_version",
    "data_dir",
    "http_error",
    "is_all_hosts",
    "load_package",
    "load_report",
    "max_upload_bytes",
    "run_in_worker",
    "validate_extension_id",
    "versions",
]

# The backend's own helpers, so our routes behave exactly like its routes:
http_error = _http_error  # backend exception -> HTTPException with the right status code
run_in_worker = _run  # run blocking analysis in the backend's thread pool (shared CPU limit)


def audit(ext_id: str, force: bool = False, mode: str = "dataflow") -> ExtensionReport:
    """Analyse a Chrome Web Store extension; the backend caches recent results."""
    return _auditor.audit_webstore(ext_id, force, mode)


def audit_upload(data: bytes, mode: str = "dataflow") -> ExtensionReport:
    """Analyse an uploaded .crx/.zip (e.g. our own test extensions). Stored as local-<hash>."""
    return _auditor.audit_upload(data, mode)


def max_upload_bytes() -> int:
    return _auditor.cfg.max_download_bytes


def chrome_version() -> str:
    """Browser version the backend reports to the Web Store; version checks use the same."""
    return _auditor.cfg.chrome_version


def versions(ext_id: str) -> list[str]:
    """Versions of this extension downloaded so far, oldest first."""
    return _auditor.store.versions(ext_id)


def load_report(ext_id: str, version: str, mode: str = "dataflow") -> ExtensionReport | None:
    """Stored report for one version, or None if that version was never analysed."""
    return _auditor.store.load_report(ext_id, version, mode)


def load_package(ext_id: str, version: str) -> ExtensionPackage | None:
    """Unpacked files of a stored version, or None if the package was not kept."""
    # The backend has no public "load package" call, so we use its storage path.
    # If the storage layout changes, only this function needs updating.
    path = _auditor.store._pkg_path(ext_id, version)
    if not path.is_file():
        return None
    return unpack(path.read_bytes(), _auditor.cfg)


def data_dir():
    """Root data folder shared with the backend (packages/, reports/, ...)."""
    return _auditor.store.root
