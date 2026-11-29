"""Data contracts of the risk engine, shared with the Chrome extension UI.

The backend's ExtensionReport is embedded unchanged; everything we add sits
beside it, so the backend's format and ours can evolve independently.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

from .core import ExtensionReport, Finding


class RiskLevel(str, Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Endpoint(BaseModel):
    """One network host the extension refers to (all mentions of the host merged)."""

    host: str
    kind: str = Field(description="web | local (localhost, private network) | ip (public IP address)")
    origins: list[str] = Field(description="Where it was found: code | manifest | flow (a traced data flow)")
    receives: list[str] = Field(
        default_factory=list, description="Data labels traced to this host, e.g. COOKIES. Empty = only mentioned"
    )
    urls: list[str] = Field(default_factory=list, description="A few example URLs")
    file: str | None = Field(default=None, description="First file it appears in")
    line: int | None = None
    occurrences: int = 1
    listed_only: bool = Field(
        default=False,
        description="Appears only inside large domain lists (e.g. an ad blocker's filter lists) and receives "
                    "no data: an entry in a list, not a server the extension talks to. Not checked or scored.",
    )


class DomainIntel(BaseModel):
    """What threat intelligence knows about one domain."""

    domain: str = Field(description="Registrable domain, e.g. joinhoney.com for d.joinhoney.com")
    hosts: list[str] = Field(default_factory=list, description="Hosts of the extension under this domain")
    receives: list[str] = Field(default_factory=list, description="Data labels traced to any of those hosts")
    known_good: bool = Field(default=False, description="On the allowlist of well-known domains; not looked up")
    registered_at: datetime | None = None
    age_days: int | None = None
    reputation: str = Field(default="unknown", description="malicious | suspicious | clean | unknown")
    sources: list[str] = Field(default_factory=list, description="Feeds that gave an answer")
    checked: bool = Field(default=True, description="False when the lookup limit was reached; checked on a later scan")
    trust: str = Field(default="unknown", description="own | trusted | unknown | untrusted (see riskintel/trust.py)")
    trust_reason: str = Field(default="", description="Why it is in that trust group, in plain words")


class ScoreItem(BaseModel):
    """How many points one finding contributed. Every point of the score is listed here."""

    rule_id: str
    title: str
    severity: str
    confidence: str
    points: float
    note: str = Field(default="", description="How the points were computed, e.g. 'critical 50 x confirmed 1.0'")


class ScoreResult(BaseModel):
    """Output of the scorer, independent of where the findings came from."""

    score: int = Field(ge=0, le=100)
    level: RiskLevel
    raw_points: float = Field(description="Sum of the breakdown before capping at 100")
    breakdown: list[ScoreItem]
    warnings: list[str] = Field(default_factory=list)
    scoring_version: str


class ScoredReport(BaseModel):
    report: ExtensionReport = Field(
        description="The backend's analysis; findings listed in `reviewed` have been corrected (see riskintel/review.py)"
    )
    score: int = Field(ge=0, le=100)
    level: RiskLevel
    raw_points: float = Field(description="Sum of the breakdown before capping at 100")
    breakdown: list[ScoreItem] = Field(description="Largest contribution first")
    reviewed: list[str] = Field(default_factory=list, description="Corrections made to backend findings, and why")
    intel_findings: list[Finding] = Field(
        default_factory=list, description="Findings added by threat intelligence (e.g. a newly registered domain)"
    )
    endpoints: list[Endpoint] = Field(default_factory=list)
    domains: list[DomainIntel] = Field(default_factory=list)
    owner_domains: list[str] = Field(
        default_factory=list, description="Domains judged to belong to the extension's publisher (riskintel/trust.py)"
    )
    warnings: list[str] = Field(default_factory=list)
    scoring_version: str
    engine_version: str = Field(default="", description="riskintel version that produced this report")
    scored_at: datetime | None = None


class WatchEntry(BaseModel):
    """An extension that is re-scanned regularly."""

    extension_id: str
    name: str | None = None
    added_at: datetime
    last_checked: datetime | None = None
    last_version: str | None = None
    last_score: int | None = None
    last_level: RiskLevel | None = None
    last_error: str | None = None
    removed_from_store: bool = False


class ScanItem(BaseModel):
    extension_id: str
    status: str = Field(default="queued", description="queued | running | done | error")
    name: str | None = None
    version: str | None = None
    score: int | None = None
    level: RiskLevel | None = None
    reasons: list[str] = Field(default_factory=list, description="Titles of the findings adding the most points")
    new_version: bool = Field(default=False, description="A version not seen before was analysed")
    alert_id: str | None = Field(default=None, description="Set when this scan raised an alert")
    error: str | None = None
    finished_at: datetime | None = None


class ScanJob(BaseModel):
    """A background scan of one or more extensions. Poll it until status is 'done'."""

    job_id: str
    created_at: datetime
    trigger: str = Field(description="request | schedule")
    status: str = Field(description="queued | running | done")
    total: int
    finished: int = 0
    items: list[ScanItem]


class AlertLevel(str, Enum):
    NONE = "none"  # nothing riskier than before
    LOW = "low"  # something was added; worth a look
    HIGH = "high"  # the update made the extension clearly more dangerous


class VersionDiff(BaseModel):
    """What changed between two audited versions of one extension."""

    extension_id: str
    name: str
    from_version: str
    to_version: str
    alert: AlertLevel
    summary: list[str] = Field(default_factory=list, description="Plain-language changes, most serious first")

    gained_all_sites: bool = Field(default=False, description="Could not access every website before, can now")
    added_permissions: list[str] = Field(default_factory=list)
    removed_permissions: list[str] = Field(default_factory=list)
    added_host_permissions: list[str] = Field(default_factory=list)
    removed_host_permissions: list[str] = Field(default_factory=list)
    added_optional_permissions: list[str] = Field(default_factory=list)
    added_endpoints: list[str] = Field(default_factory=list, description="Hosts the new version refers to, the old did not")
    removed_endpoints: list[str] = Field(default_factory=list)
    new_data_destinations: list[str] = Field(
        default_factory=list, description="Hosts that receive data (or new kinds of data) only in the new version"
    )
    new_untrusted_destinations: list[str] = Field(
        default_factory=list, description="New hosts in the untrusted group (riskintel/trust.py), with or without data"
    )
    new_findings: list[Finding] = Field(
        default_factory=list, description="Behaviour that is new or more severe than in the older version"
    )
    resolved_findings: list[str] = Field(default_factory=list, description="Titles of findings that disappeared")
    old_score: int | None = None
    new_score: int | None = None
    score_change: int | None = None


class Alert(BaseModel):
    """Something the user should be told about a watched extension."""

    alert_id: str
    created_at: datetime
    extension_id: str
    name: str
    kind: str = Field(description="update (a riskier new version) | removed (taken off the Web Store)")
    level: AlertLevel
    from_version: str | None = None
    to_version: str | None = None
    summary: list[str]
