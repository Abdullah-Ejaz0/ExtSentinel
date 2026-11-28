"""Settings for the risk engine, overridable through RISKINTEL_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .core import data_dir

_PACKAGE_DATA = Path(__file__).resolve().parent / "data"


def _env(name: str, default: str = "") -> str:
    return os.environ.get(f"RISKINTEL_{name}", default)


@dataclass(frozen=True)
class RiskSettings:
    # Cached threat-intel lookups live next to the backend's packages/ and reports/.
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


settings = RiskSettings()
