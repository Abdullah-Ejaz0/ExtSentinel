"""Corrections applied to backend findings before scoring.

Each correction is explicit and visible: the finding is kept, its severity (or confidence)
is lowered and the reason is appended to its description. The backend's report objects
are never modified (copies are made). Remove a rule here once the backend no longer
produces that false positive.

Rules:
  * a data flow whose destination is not a network host (chrome://extensions) -> info
  * "runs downloaded code" whose trace passes through minified or library code -> at most high, likely
    (full weight only when the path from download to execution is in code the analyser
    can follow; in minified bundles and libraries such as jQuery's script loader it
    links unrelated code, which caused most false alarms in the evaluation)
  * code run through Chrome's User Scripts API -> medium (the user must switch the API on)
  * a confirmed trace that lies entirely on one line of a minified file (per file) -> likely
    (minified code reuses one-letter names everywhere, so a trace from source to sink
    inside one line is not proof; severity is kept, but no "proven" minimum score).
    Runs after destination trust (review_minified_traces): a trace that ends at an address
    written in the code which is neither the publisher's nor a well-known service stays
    proven, because that address is concrete evidence of where the data goes.
"""

from __future__ import annotations

from .core import Confidence, Finding, Severity
from .endpoints import normalize_host

CODE_RULES = {"REMOTE_CODE_EXECUTION", "UNTRUSTED_CODE_EXECUTION"}
UNVERIFIED_CODE = (Severity.HIGH, Confidence.LIKELY)
USER_SCRIPTS_SEVERITY = Severity.MEDIUM


def review_findings(findings: list[Finding], files=None) -> tuple[list[Finding], list[str]]:
    """(findings to use, notes describing each correction). `files` is the report's file list."""
    by_path = {f.path: f for f in files or []}
    reviewed, notes = [], []
    for f in findings:
        for rule in (_not_a_network_host, _user_scripts, lambda x: _unverified_code(x, by_path)):
            fixed = rule(f)
            if fixed is not None:
                notes.append(f'"{f.title}" was lowered to {fixed[0].severity.value}: {fixed[1]}')
                f = fixed[0]
                break
        reviewed.append(f)
    return reviewed, notes


def _lowered(f: Finding, reason: str, severity: Severity, confidence: Confidence | None = None):
    update = {"severity": severity, "description": f"{f.description} Reviewed: {reason}"}
    if confidence is not None:
        update["confidence"] = confidence
    return f.model_copy(update=update), reason


def _not_a_network_host(f: Finding):
    """A flow whose only destinations are not real hosts, e.g. 'extensions' from chrome://extensions."""
    hosts = [t.split(":", 1)[1] for t in f.tags if t.startswith("dest_host:")]
    if not hosts or f.severity == Severity.INFO or any(normalize_host(h, drop_noise=False) for h in hosts):
        return None
    return _lowered(f, f"its destination ({', '.join(hosts)}) is not a network host, so no data leaves the browser "
                       "(for example a chrome:// settings page).", Severity.INFO)


def _user_scripts(f: Finding):
    if f.rule_id not in CODE_RULES or "exec:user_script" not in f.tags or f.severity.rank <= USER_SCRIPTS_SEVERITY.rank:
        return None
    return _lowered(f, "the code runs through Chrome's User Scripts API, which only works after the user switches it "
                       "on for this extension (a user-script manager does this by design).", USER_SCRIPTS_SEVERITY)


def _unverified_code(f: Finding, files: dict):
    sev, conf = UNVERIFIED_CODE
    if f.rule_id not in CODE_RULES or (f.severity.rank <= sev.rank and f.confidence != Confidence.CONFIRMED):
        return None  # already at most high and not claimed as proven
    unclear = []
    for e in f.evidence:
        info = files.get(e.file)
        if info is not None and (info.library or info.minified):
            kind = f"the {info.library} library" if info.library else "a minified bundle"
            unclear.append(f"{e.file} ({kind})")
    if not unclear:
        return None
    shown = ", ".join(dict.fromkeys(unclear))
    return _lowered(f, f"the traced path runs through {shown}, where static analysis cannot follow data precisely, "
                       "so it is not proof that downloaded code runs.", min(f.severity, sev, key=lambda x: x.rank), conf)


def review_minified_traces(findings: list[Finding], files, trust) -> tuple[list[Finding], list[str]]:
    """Second review pass, after destination trust is known (see the module docstring)."""
    by_path = {f.path: f for f in files or []}
    out, notes = [], []
    for f in findings:
        fixed = None if _ends_at_suspicious_host(f, trust) else _one_line_minified_trace(f, by_path)
        if fixed is not None:
            notes.append(f'"{f.title}" was lowered to likely (not proven): {fixed[1]}')
            f = fixed[0]
        out.append(f)
    return out, notes


def _ends_at_suspicious_host(f: Finding, trust) -> bool:
    host = next((t.split(":", 1)[1] for t in f.tags if t.startswith("dest_host:")), None)
    dest_class = next((t.split(":", 1)[1] for t in f.tags if t.startswith("dest_class:")), None)
    if trust is None or not host or dest_class not in ("third_party", "first_party"):
        return False
    return trust.host_trust(host)[0] in ("unknown", "untrusted")


def _one_line_minified_trace(f: Finding, files: dict):
    """A confirmed trace whose every step sits on the same line of one minified file (per file)."""
    if f.confidence != Confidence.CONFIRMED or f.severity.rank < Severity.HIGH.rank or len(f.evidence) < 2:
        return None
    lines: dict[str, set[int]] = {}
    for e in f.evidence:
        info = files.get(e.file)
        if info is None or not info.minified:
            return None
        lines.setdefault(e.file, set()).add(e.line)
    if any(len(v) > 1 for v in lines.values()):
        return None
    where = ", ".join(f"{file}:{next(iter(v))}" for file, v in lines.items())
    reason = (f"the whole trace lies on one line of minified code ({where}), where one-letter names are reused "
              "everywhere, so the link from source to destination is likely but not proven.")
    return f.model_copy(update={"confidence": Confidence.LIKELY, "description": f"{f.description} Reviewed: {reason}"}), reason
