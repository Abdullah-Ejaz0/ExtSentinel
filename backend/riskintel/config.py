"""Settings for the risk engine, overridable through RISKINTEL_* environment variables.

Secrets such as API keys go in backend/.env (ignored by git; see .env.example).
Real environment variables take precedence over the file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

from .core import data_dir

_PACKAGE_DATA = Path(__file__).resolve().parent / "data"
load_dotenv(Path(__file__).resolve().parent.parent / ".env", override=False)


def _env(name: str, default: str = "") -> str:
    return os.environ.get(f"RISKINTEL_{name}", default)


@dataclass(frozen=True)
class RiskSettings:
    # Our stored data (scores, watchlist, alerts) and intel cache, next to the backend's data.
    store_dir: Path = field(default_factory=lambda: Path(_env("STORE_DIR") or data_dir() / "riskintel"))
    intel_cache_dir: Path = field(default_factory=lambda: Path(_env("CACHE_DIR") or data_dir() / "intel"))

    # Set RISKINTEL_OFFLINE=1 to skip all network lookups (allowlist and blocklist still apply).
    offline: bool = field(default_factory=lambda: _env("OFFLINE") == "1")
    http_timeout: float = field(default_factory=lambda: float(_env("HTTP_TIMEOUT", "10")))

    # Plain-text lists, one domain per line. Replace with your own files through the env vars.
    known_good_file: Path = field(default_factory=lambda: Path(_env("KNOWN_GOOD_FILE") or _PACKAGE_DATA / "known_good.txt"))
    blocklist_file: Path = field(default_factory=lambda: Path(_env("BLOCKLIST_FILE") or _PACKAGE_DATA / "blocklist.txt"))

    # Domain age (RDAP, free, no key). The bootstrap file maps each TLD to its registry's server;
    # set RISKINTEL_RDAP_BOOTSTRAP_URL to "" to always use the fallback redirector.
    rdap_bootstrap_url: str = field(default_factory=lambda: _env("RDAP_BOOTSTRAP_URL", "https://data.iana.org/rdap/dns.json"))
    rdap_fallback_url: str = field(default_factory=lambda: _env("RDAP_FALLBACK_URL", "https://rdap.org/domain/{domain}"))
    rdap_lookups_per_audit: int = field(default_factory=lambda: int(_env("RDAP_LOOKUPS_PER_AUDIT", "25")))

    # Reputation services. Each is skipped when its key is empty.
    safe_browsing_key: str = field(default_factory=lambda: _env("SAFE_BROWSING_KEY"))
    virustotal_key: str = field(default_factory=lambda: _env("VIRUSTOTAL_KEY"))
    virustotal_lookups_per_audit: int = field(default_factory=lambda: int(_env("VIRUSTOTAL_LOOKUPS_PER_AUDIT", "4")))

    # A scored report is reused this long without even checking the Web Store for a new version.
    recheck_minutes: float = field(default_factory=lambda: float(_env("RECHECK_MINUTES", "30")))
    # Background scans: parallel workers, and the re-scan interval for watched extensions.
    scan_workers: int = field(default_factory=lambda: int(_env("SCAN_WORKERS", "2")))
    scheduler_enabled: bool = field(default_factory=lambda: _env("SCHEDULER", "1") == "1")
    scan_interval_hours: float = field(default_factory=lambda: float(_env("SCAN_INTERVAL_HOURS", "12")))
    scheduler_tick_seconds: float = field(default_factory=lambda: float(_env("SCHEDULER_TICK_SECONDS", "300")))


settings = RiskSettings()
