"""Update diffing: what became riskier between two audited versions of one extension.

Catches the "sold extension" attack: a trusted extension changes hands and an
update quietly adds permissions, new servers or data collection.

Pure function: two snapshots in, a VersionDiff out. Loading stored versions
is the caller's job.

Findings are matched across versions by rule_id + title with numbers masked,
so "registered 9 days ago" and "registered 40 days ago" count as the same finding.

Destinations are judged by trust (riskintel/trust.py): a new address of the publisher's
own domain or a well-known service is a low alert; a new unknown one receiving data, or
any new untrusted address, is a high alert.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .core import ExtensionReport, Finding, Severity, is_all_hosts
from .models import AlertLevel, DomainIntel, Endpoint, VersionDiff
from .scoring import destination_factor
from .trust import OWN, TRUSTED, UNTRUSTED, TrustResult

# ---------------------------------------------------------------- ALERT RULES
HIGH_ALERT_SEVERITY = Severity.HIGH  # a new finding at least this severe -> high alert
HIGH_ALERT_SCORE_JUMP = 25  # score rising by at least this much -> high alert
ALL_SITES_RULES = {"HOST_ALL_SITES", "CONTENT_SCRIPT_ALL_SITES"}
MAX_HOSTS_IN_SUMMARY = 5
# ---------------------------------------------------------------------------


@dataclass
class Snapshot:
    """Everything known about one version."""

    report: ExtensionReport
    endpoints: list[Endpoint] = field(default_factory=list)
    extra_findings: list[Finding] = field(default_factory=list)  # e.g. threat-intel findings
    score: int | None = None
    domains: list[DomainIntel] = field(default_factory=list)  # with trust groups; empty for old snapshots

    @property
    def findings(self) -> list[Finding]:
        return list(self.report.findings) + list(self.extra_findings)


def diff_versions(old: Snapshot, new: Snapshot) -> VersionDiff:
    o, n = old.report, new.report
    old_hosts = {e.host: e for e in old.endpoints}
    new_hosts = {e.host: e for e in new.endpoints}

    new_findings, resolved = _compare_findings(old.findings, new.findings)
    new_data_destinations = [
        e.host for e in new.endpoints
        if set(e.receives) - set(old_hosts[e.host].receives if e.host in old_hosts else [])
    ]
    score_change = (new.score - old.score) if old.score is not None and new.score is not None else None
    trust = TrustResult.from_domains(new.domains, new.endpoints) if new.domains else None
    added = sorted(set(new_hosts) - set(old_hosts))
    untrusted_new = [h for h in added if trust and trust.host_trust(h)[0] == UNTRUSTED]
    # data now going to the publisher's own servers or a well-known service is not a high alert
    risky_destinations = [h for h in new_data_destinations
                          if not trust or trust.host_trust(h)[0] not in (OWN, TRUSTED)]
    high_findings = [f for f in new_findings
                     if f.severity.rank >= HIGH_ALERT_SEVERITY.rank and destination_factor(f, trust)[0] >= 1]

    diff = VersionDiff(
        extension_id=n.extension_id,
        name=n.name,
        from_version=o.version,
        to_version=n.version,
        alert=AlertLevel.NONE,
        gained_all_sites=_all_sites(new) and not _all_sites(old),
        added_permissions=_added(o.permissions, n.permissions),
        removed_permissions=_added(n.permissions, o.permissions),
        added_host_permissions=_added(o.host_permissions, n.host_permissions),
        removed_host_permissions=_added(n.host_permissions, o.host_permissions),
        added_optional_permissions=_added(o.optional_permissions, n.optional_permissions),
        added_endpoints=added,
        removed_endpoints=sorted(set(old_hosts) - set(new_hosts)),
        new_data_destinations=new_data_destinations,
        new_untrusted_destinations=untrusted_new,
        new_findings=new_findings,
        resolved_findings=resolved,
        old_score=old.score,
        new_score=new.score,
        score_change=score_change,
    )
    diff.alert = _alert(diff, risky_destinations, high_findings)
    diff.summary = _summary(diff, trust)
    return diff


def _compare_findings(old: list[Finding], new: list[Finding]) -> tuple[list[Finding], list[str]]:
    """Non-info findings that are new or more severe, and titles of those that disappeared."""
    old_by_key = {}
    for f in old:
        if f.severity != Severity.INFO:
            k = _key(f)
            if k not in old_by_key or f.severity.rank > old_by_key[k].severity.rank:
                old_by_key[k] = f
    new_keys = set()
    added = []
    for f in new:
        if f.severity == Severity.INFO:
            continue
        k = _key(f)
        new_keys.add(k)
        before = old_by_key.get(k)
        if before is None or f.severity.rank > before.severity.rank:
            added.append(f)
    added.sort(key=lambda f: -f.severity.rank)
    resolved = [f.title for k, f in old_by_key.items() if k not in new_keys]
    return added, resolved


def _key(f: Finding) -> tuple[str, str]:
    return f.rule_id, re.sub(r"\d+", "#", f.title)


def _all_sites(s: Snapshot) -> bool:
    return any(is_all_hosts(h) for h in s.report.host_permissions) or any(
        f.rule_id in ALL_SITES_RULES for f in s.report.findings
    )


def _added(before: list[str], after: list[str]) -> list[str]:
    return sorted(set(after) - set(before))


def _alert(d: VersionDiff, risky_destinations: list[str], high_findings: list[Finding]) -> AlertLevel:
    if (
        d.gained_all_sites
        or risky_destinations
        or d.new_untrusted_destinations
        or high_findings
        or (d.score_change or 0) >= HIGH_ALERT_SCORE_JUMP
    ):
        return AlertLevel.HIGH
    if (
        d.added_permissions or d.added_host_permissions or d.added_optional_permissions
        or d.added_endpoints or d.new_findings or d.new_data_destinations or (d.score_change or 0) > 0
    ):
        return AlertLevel.LOW
    return AlertLevel.NONE


def _summary(d: VersionDiff, trust: TrustResult | None = None) -> list[str]:
    lines = []
    for host in d.new_untrusted_destinations:
        verb = "Now sends data to" if host in d.new_data_destinations else "Now contains the address"
        lines.append(f"{verb} {host}, an untrusted destination ({trust.host_trust(host)[1]})")
    if d.gained_all_sites:
        lines.append("Can now read and change your data on all websites")
    for f in d.new_findings:
        if f.severity.rank >= Severity.MEDIUM.rank:
            lines.append(f"New: {f.title}")
    mentioned = " ".join(lines)
    for host in d.new_data_destinations:
        if host not in mentioned:
            group = trust.host_trust(host)[0] if trust else None
            note = {OWN: " (the publisher's own domain)", TRUSTED: " (a well-known service)"}.get(group, "")
            lines.append(f"Now sends data to {host}{note}")
    if d.added_permissions:
        lines.append("New permissions: " + ", ".join(d.added_permissions))
    if d.added_host_permissions:
        lines.append("New website access: " + ", ".join(d.added_host_permissions))
    if d.added_optional_permissions:
        lines.append("Can now ask for: " + ", ".join(d.added_optional_permissions))
    quiet_hosts = [h for h in d.added_endpoints
                   if h not in d.new_data_destinations and h not in d.new_untrusted_destinations]
    if quiet_hosts:
        shown = ", ".join(quiet_hosts[:MAX_HOSTS_IN_SUMMARY])
        more = f" and {len(quiet_hosts) - MAX_HOSTS_IN_SUMMARY} more" if len(quiet_hosts) > MAX_HOSTS_IN_SUMMARY else ""
        lines.append(f"Refers to {len(quiet_hosts)} new domain(s): {shown}{more}")
    if d.score_change:
        verb = "rose" if d.score_change > 0 else "fell"
        lines.append(f"Risk score {verb} from {d.old_score} to {d.new_score}")
    if d.removed_permissions:
        lines.append("Removed permissions: " + ", ".join(d.removed_permissions))
    if not lines:
        lines.append("No new permissions, domains or risky behaviour")
    return lines
