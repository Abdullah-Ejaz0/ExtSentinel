"""Corrections applied to backend findings before scoring.

Each correction is explicit and visible: the finding is kept, its severity is
lowered and the reason is appended to its description. The backend's report
objects are never modified (copies are made). Remove a rule here once the
backend no longer produces that false positive.
"""

from __future__ import annotations

from .core import Finding, Severity
from .endpoints import normalize_host


def review_findings(findings: list[Finding]) -> tuple[list[Finding], list[str]]:
    """(findings to use, notes describing each correction)."""
    reviewed, notes = [], []
    for f in findings:
        fixed = _not_a_network_host(f)
        if fixed is not None:
            notes.append(f'"{f.title}" was lowered to info: {fixed[1]}')
            f = fixed[0]
        reviewed.append(f)
    return reviewed, notes


def _not_a_network_host(f: Finding) -> tuple[Finding, str] | None:
    """A flow whose only destinations are not real hosts, e.g. 'extensions' from chrome://extensions."""
    hosts = [t.split(":", 1)[1] for t in f.tags if t.startswith("dest_host:")]
    if not hosts or f.severity == Severity.INFO or any(normalize_host(h, drop_noise=False) for h in hosts):
        return None
    reason = (f"its destination ({', '.join(hosts)}) is not a network host, so no data leaves the browser "
              "(for example a chrome:// settings page).")
    return f.model_copy(update={"severity": Severity.INFO, "description": f"{f.description} Reviewed: {reason}"}), reason
