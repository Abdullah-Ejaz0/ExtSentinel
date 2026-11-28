"""Settings for the risk engine, overridable through RISKINTEL_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .core import data_dir


@dataclass(frozen=True)
class RiskSettings:
    # Cached threat-intel lookups live next to the backend's packages/ and reports/.
    intel_cache_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("RISKINTEL_CACHE_DIR", data_dir() / "intel"))
    )


settings = RiskSettings()
