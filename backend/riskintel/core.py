"""The only bridge between riskintel and Abdullah's analysis backend (`extsentinel`).

Rule: no other riskintel module imports `extsentinel` directly. Everything we
need from it is re-exported or wrapped here. If the backend renames, moves or
changes something, this is the only file that has to be updated.
"""

from __future__ import annotations

import os
import threading
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

from extsentinel import __version__ as analyzer_version
from extsentinel.api import _http_error, _run
from extsentinel.api import app as analysis_app
from extsentinel.api import auditor as _auditor
from extsentinel.fetcher import ExtensionNotFound, FetchError, InvalidExtensionId, validate_extension_id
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
    "FetchError",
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
    "shutdown_analysis_processes",
    "validate_extension_id",
    "versions",
]

# The backend's own helpers, so our routes behave exactly like its routes:
http_error = _http_error  # backend exception -> HTTPException with the right status code
run_in_worker = _run  # run blocking work in the backend's thread pool (shared limit)


# ---------------------------------------------------------------- analysis in child processes
# The analysis spends long stretches in C code (the JavaScript parser) that holds Python's
# global interpreter lock. Run in a thread, it froze the web server for 1-10 s at a time
# (measured), long enough for clients to time out and the server to stop accepting
# connections. In a separate process it has its own interpreter and lock, so the server
# stays responsive. Size: RISKINTEL_ANALYSIS_PROCESSES (default 3 = 2 requested scans
# + 1 scheduled scan running at once).
_pool: ProcessPoolExecutor | None = None
_pool_lock = threading.Lock()


def _analysis_pool() -> ProcessPoolExecutor:
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = ProcessPoolExecutor(max_workers=int(os.environ.get("RISKINTEL_ANALYSIS_PROCESSES", "3")))
        return _pool


def _in_child_process(fn, *args) -> ExtensionReport:
    global _pool
    try:
        report_json = _analysis_pool().submit(fn, *args).result()
    except BrokenProcessPool as exc:
        with _pool_lock:  # a child died (e.g. out of memory): start a fresh pool next time
            _pool = None
        raise RuntimeError("the analysis process crashed") from exc
    return ExtensionReport.model_validate_json(report_json)


def _audit_webstore_child(ext_id: str, force: bool, mode: str) -> str:  # runs in a child process
    return _auditor.audit_webstore(ext_id, force, mode).model_dump_json()


def _audit_upload_child(data: bytes, mode: str) -> str:  # runs in a child process
    return _auditor.audit_upload(data, mode).model_dump_json()


def shutdown_analysis_processes() -> None:
    """Stop the analysis processes, including busy ones (a large analysis can take minutes)."""
    global _pool
    with _pool_lock:
        if _pool is None:
            return
        pool, _pool = _pool, None
    # Python 3.11 has no public way to stop busy workers (3.14 adds terminate_workers()).
    workers = list((getattr(pool, "_processes", None) or {}).values())
    pool.shutdown(wait=False, cancel_futures=True)
    for process in workers:
        if process.is_alive():
            process.terminate()


def audit(ext_id: str, force: bool = False, mode: str = "dataflow") -> ExtensionReport:
    """Analyse a Chrome Web Store extension (in a child process); the backend caches recent results."""
    return _in_child_process(_audit_webstore_child, ext_id, force, mode)


def audit_upload(data: bytes, mode: str = "dataflow") -> ExtensionReport:
    """Analyse an uploaded .crx/.zip (in a child process). Stored as local-<hash>."""
    return _in_child_process(_audit_upload_child, data, mode)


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
