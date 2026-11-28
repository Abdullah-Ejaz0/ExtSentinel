"""Add a demonstration alert to the backend, to try notifications without waiting for a real update.

A real alert appears only when a watched extension publishes a riskier version or is removed
from the Chrome Web Store. This tool adds one marked "[demo]", so the whole path (backend ->
extension -> notification, badge, dashboard) can be shown on demand.

    cd backend
    .venv\\Scripts\\python.exe tools/demo_alert.py <extension id> [--removed] [--name "Shown name"]

ExtSentinel picks it up within 30 minutes, after the next scan, or when the dashboard opens.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from riskintel.config import settings  # noqa: E402
from riskintel.core import validate_extension_id  # noqa: E402
from riskintel.models import Alert, AlertLevel  # noqa: E402
from riskintel.store import RiskStore, new_id  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("extension_id")
    parser.add_argument("--removed", action="store_true", help="a 'removed from the Web Store' alert instead of an update")
    parser.add_argument("--name", help="name to show (default: the watchlist name, or the ID)")
    args = parser.parse_args()

    try:
        ext_id = validate_extension_id(args.extension_id)
    except ValueError as exc:
        parser.error(str(exc))
    store = RiskStore(settings.store_dir)
    entry = store.watch_entry(ext_id)
    name = args.name or (entry.name if entry and entry.name else ext_id)
    version = entry.last_version if entry and entry.last_version else "1.0"

    if args.removed:
        alert = Alert(alert_id=new_id(), created_at=datetime.now(timezone.utc), extension_id=ext_id, name=name,
                      kind="removed", level=AlertLevel.HIGH, from_version=version,
                      summary=[f"[demo] {name} was removed from the Chrome Web Store",
                               "Google often removes extensions found to be malicious; consider uninstalling it"])
    else:
        alert = Alert(alert_id=new_id(), created_at=datetime.now(timezone.utc), extension_id=ext_id, name=name,
                      kind="update", level=AlertLevel.HIGH, from_version=version, to_version=f"{version}-demo",
                      summary=["[demo] Can now read and change your data on all websites",
                               "[demo] New: Sends your browser cookies to stats-collector-cdn.xyz",
                               "[demo] Risk score rose from 12 to 94"])
    store.add_alert(alert)
    print(f"Added demo alert {alert.alert_id} for {name} ({ext_id}).")


if __name__ == "__main__":
    main()
