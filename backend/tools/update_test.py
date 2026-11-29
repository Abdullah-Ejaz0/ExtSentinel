"""Update test: does a malicious update of an extension raise a real alert?

Analyses two versions of a local sample, scores both, compares them with the same diff the
monitor uses for Web Store updates, and prints the alert. With --show-in-extension the alert is
also stored for one of your installed extensions (its name marked "[test]"), so the whole path
(backend -> ExtSentinel -> notification, badge, dashboard) can be checked in Chrome.

    cd backend
    .venv\\Scripts\\python.exe tools/update_test.py
    .venv\\Scripts\\python.exe tools/update_test.py --show-in-extension <id of an installed extension>

Defaults to evaluation/samples/update_v1 -> update_v2 ("Page Notes": a clean note taker, then an
update that adds cookie access and uploads every cookie to a new server). Exit code 0 when the
alert is high, 1 otherwise, so it can be used as a check.
"""

from __future__ import annotations

import argparse
import io
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

from riskintel import core  # noqa: E402
from riskintel.config import settings  # noqa: E402
from riskintel.diff import Snapshot, diff_versions  # noqa: E402
from riskintel.models import Alert, AlertLevel, VersionDiff  # noqa: E402
from riskintel.pipeline import RiskEngine  # noqa: E402
from riskintel.store import RiskStore, new_id  # noqa: E402

SAMPLES = BACKEND / "evaluation" / "samples"


def zip_folder(folder: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(Path(folder).rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(folder).as_posix())
    return buf.getvalue()


def snapshot(engine: RiskEngine, folder: Path) -> Snapshot:
    scored = engine.score_report(core.audit_upload(zip_folder(folder)))
    return Snapshot(scored.report, scored.endpoints, scored.intel_findings, scored.score, scored.domains)


def compare(old_folder: Path, new_folder: Path, engine: RiskEngine | None = None) -> VersionDiff:
    engine = engine or RiskEngine()
    return diff_versions(snapshot(engine, old_folder), snapshot(engine, new_folder))


def store_alert(diff: VersionDiff, ext_id: str, store: RiskStore) -> Alert:
    alert = Alert(alert_id=new_id(), created_at=datetime.now(timezone.utc), extension_id=ext_id,
                  name=f"[test] {diff.name}", kind="update", level=diff.alert,
                  from_version=diff.from_version, to_version=diff.to_version, summary=diff.summary)
    store.add_alert(alert)
    return alert


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--old", type=Path, default=SAMPLES / "update_v1")
    parser.add_argument("--new", type=Path, default=SAMPLES / "update_v2")
    parser.add_argument("--show-in-extension", metavar="EXTENSION_ID",
                        help="store the alert for this installed extension so ExtSentinel shows it")
    args = parser.parse_args()
    for folder in (args.old, args.new):
        if not (folder / "manifest.json").is_file():
            parser.error(f"{folder} has no manifest.json")
    ext_id = None
    if args.show_in_extension:
        try:
            ext_id = core.validate_extension_id(args.show_in_extension)
        except ValueError as exc:
            parser.error(str(exc))

    diff = compare(args.old, args.new)
    print(f"{diff.name}: {diff.from_version} -> {diff.to_version}")
    print(f"Score {diff.old_score} -> {diff.new_score}; alert: {diff.alert.value.upper()}")
    for line in diff.summary:
        print(f"  - {line}")
    if ext_id:
        alert = store_alert(diff, ext_id, RiskStore(settings.store_dir))
        print(f"Stored alert {alert.alert_id} for {ext_id}; ExtSentinel shows it within 30 minutes "
              "or when the dashboard opens.")
    return 0 if diff.alert == AlertLevel.HIGH else 1


if __name__ == "__main__":
    sys.exit(main())
