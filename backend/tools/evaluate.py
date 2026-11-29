"""Audit every extension in the evaluation test set and save the results, to measure how good the scores are.

It asks the running backend (the same path the Chrome extension uses), so start it first:

    cd backend
    .venv\\Scripts\\python.exe -m uvicorn riskintel.api:app --port 8000
    .venv\\Scripts\\python.exe tools/evaluate.py [--fresh] [--workers 2] [--only "password manager"]

Test-set entries are either Web Store extensions ("id") or local test samples ("sample": a
folder under evaluation/, zipped and uploaded to the backend).

Writes evaluation/results/<time>.json (everything) and .csv (one row per extension) and prints a
summary: score per extension, false alarms among benign extensions, detections among malicious
ones, time per audit, errors. Run it before and after changing the scoring to compare.

--fresh re-downloads and re-analyses every extension (slow; gives real timings). Without it, a
score saved in the last 30 minutes is reused, which is fine for checking a scoring change only if
the engine version was bumped (old scores are then discarded automatically).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import statistics
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import httpx

BACKEND = Path(__file__).resolve().parent.parent
DEFAULT_TESTSET = BACKEND / "evaluation" / "testset.json"
DEFAULT_OUT = BACKEND / "evaluation" / "results"

LABELS = ("benign", "questionable", "malicious", "unknown")
LEVELS = ("safe", "low", "medium", "high", "critical")
FLAGGED = {"high", "critical"}  # levels that mean "warn the user"
CSV_FIELDS = ["id", "name", "category", "expected", "installed", "status", "version", "score", "level", "flagged",
              "findings", "endpoints", "seconds", "top_reasons", "error"]


# ------------------------------------------------------------------ test set
def load_testset(path: Path) -> list[dict]:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    entries, seen = data["extensions"], set()
    for e in entries:
        if "sample" in e:
            folder = (path.parent / e["sample"]).resolve()
            if not (folder / "manifest.json").is_file():
                raise ValueError(f"sample folder without manifest.json: {e['sample']!r}")
            e["id"], e["folder"] = f"sample:{e['sample']}", folder
        elif len(e.get("id", "")) != 32 or not set(e["id"]) <= set("abcdefghijklmnop"):
            raise ValueError(f"invalid extension ID in test set: {e.get('id')!r}")
        if e.get("expected") not in LABELS:
            raise ValueError(f"{e['id']}: 'expected' must be one of {LABELS}")
        if e["id"] in seen:
            raise ValueError(f"{e['id']} is listed twice")
        seen.add(e["id"])
    return entries


# ------------------------------------------------------------------ auditing
def top_reasons(scored: dict, limit: int = 3) -> list[str]:
    titles = [i["title"] for i in scored.get("breakdown", []) if i.get("rule_id") != "SCORE_FLOOR"]
    return list(dict.fromkeys(titles))[:limit]


def audit_one(client: httpx.Client, entry: dict, fresh: bool) -> dict:
    row = {"id": entry["id"], "name": entry["name"], "category": entry.get("category", ""),
           "expected": entry["expected"], "installed": bool(entry.get("installed")),
           "status": "error", "version": "", "score": None, "level": "", "flagged": False,
           "findings": None, "endpoints": None, "seconds": None, "top_reasons": [], "error": ""}
    started = time.monotonic()
    try:
        if "folder" in entry:
            resp = client.post("/api/analyze/upload/scored",
                               files={"file": ("sample.zip", zip_folder(entry["folder"]), "application/zip")})
        else:
            resp = client.get(f"/api/extensions/{entry['id']}/scored", params={"force": str(fresh).lower()})
    except httpx.HTTPError as exc:
        row["error"] = f"backend not reachable: {exc}"
        return row
    row["seconds"] = round(time.monotonic() - started, 1)
    if resp.status_code != 200:
        try:
            row["error"] = str(resp.json().get("detail", resp.text))
        except ValueError:
            row["error"] = resp.text[:200]
        return row
    scored = resp.json()
    report = scored["report"]
    row.update(status="ok", version=report.get("version", ""), score=scored["score"], level=scored["level"],
               flagged=scored["level"] in FLAGGED,
               findings=len(report.get("findings", [])) + len(scored.get("intel_findings", [])),
               endpoints=sum(1 for e in scored.get("endpoints", []) if not e.get("listed_only")),
               top_reasons=top_reasons(scored))
    return row


def zip_folder(folder: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(Path(folder).rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(folder).as_posix())
    return buf.getvalue()


def run(entries: list[dict], base_url: str, fresh: bool, workers: int, progress=print) -> list[dict]:
    # a large extension analysed from scratch can take over 15 minutes (Grammarly, Loom)
    with httpx.Client(base_url=base_url, timeout=httpx.Timeout(2400, connect=5)) as client, \
            ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(audit_one, client, e, fresh) for e in entries]
        rows = []
        for i, fut in enumerate(futures, 1):
            row = fut.result()
            rows.append(row)
            shown = f"{row['score']:>3} {row['level']}" if row["status"] == "ok" else f"ERROR {row['error']}"
            progress(f"[{i}/{len(entries)}] {row['name']}: {shown}")
    return rows


# ------------------------------------------------------------------ metrics
def _rate(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def summarize(rows: list[dict]) -> dict:
    ok = [r for r in rows if r["status"] == "ok"]
    by_label = {}
    for label in LABELS:
        group = [r for r in ok if r["expected"] == label]
        if not group and not any(r["expected"] == label for r in rows):
            continue
        scores = [r["score"] for r in group]
        flagged = sum(r["flagged"] for r in group)
        by_label[label] = {
            "audited": len(group),
            "levels": {lv: sum(r["level"] == lv for r in group) for lv in LEVELS},
            "flagged": flagged,
            "flagged_rate": _rate(flagged, len(group)),
            "median_score": statistics.median(scores) if scores else None,
            "mean_score": round(statistics.mean(scores), 1) if scores else None,
        }
    categories = {}
    for r in ok:
        categories.setdefault(r["category"], []).append(r["score"])
    times = [r["seconds"] for r in ok if r["seconds"] is not None]
    benign, malicious = by_label.get("benign"), by_label.get("malicious")
    return {
        "audited": len(ok),
        "errors": len(rows) - len(ok),
        "by_expected": by_label,
        # benign extensions shown as high/critical: the main false-alarm measure
        "false_alarm_rate": benign["flagged_rate"] if benign else None,
        # malicious samples shown as high/critical (filled in once malicious samples are in the test set)
        "detection_rate": malicious["flagged_rate"] if malicious else None,
        "mean_score_by_category": {c: round(statistics.mean(s), 1) for c, s in sorted(categories.items())},
        "seconds": {"median": round(statistics.median(times), 1) if times else None,
                    "max": max(times) if times else None},
    }


# ------------------------------------------------------------------ output
def write_results(out_dir: Path, rows: list[dict], summary: dict, meta: dict) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    json_path, csv_path = out_dir / f"{stamp}.json", out_dir / f"{stamp}.csv"
    json_path.write_text(json.dumps({"meta": meta, "summary": summary, "results": rows}, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for r in sorted(rows, key=lambda r: (r["score"] is None, -(r["score"] or 0))):
            writer.writerow({**r, "top_reasons": " | ".join(r["top_reasons"])})
    return json_path, csv_path


def print_summary(rows: list[dict], summary: dict) -> None:
    print("\nScore  Level     Expected      Name")
    for r in sorted(rows, key=lambda r: (r["score"] is None, -(r["score"] or 0))):
        score = "  -" if r["score"] is None else f"{r['score']:>3}"
        print(f"{score}    {r['level'] or 'error':<9} {r['expected']:<13} {r['name']}")
    print(f"\nAudited {summary['audited']}, errors {summary['errors']}")
    for label, s in summary["by_expected"].items():
        levels = ", ".join(f"{n} {lv}" for lv, n in s["levels"].items() if n)
        print(f"  {label:<12} {s['audited']:>2} audited, median score {s['median_score']}, "
              f"high/critical {s['flagged']} ({levels})")
    if summary["false_alarm_rate"] is not None:
        print(f"False-alarm rate (benign shown as high/critical): {summary['false_alarm_rate']:.0%}")
    if summary["detection_rate"] is not None:
        print(f"Detection rate (malicious shown as high/critical): {summary['detection_rate']:.0%}")
    t = summary["seconds"]
    if t["median"] is not None:
        print(f"Time per audit: median {t['median']} s, max {t['max']} s")
    for r in rows:
        if r["status"] != "ok":
            print(f"  error: {r['name']} ({r['id']}): {r['error']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--backend", default="http://localhost:8000")
    parser.add_argument("--testset", type=Path, default=DEFAULT_TESTSET)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--fresh", action="store_true", help="re-download and re-analyse everything")
    parser.add_argument("--workers", type=int, default=2, help="audits at the same time (default 2)")
    parser.add_argument("--only", help="audit only this category")
    args = parser.parse_args()

    try:
        entries = load_testset(args.testset)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(f"test set: {exc}")
    if args.only:
        entries = [e for e in entries if e.get("category") == args.only]
        if not entries:
            parser.error(f"no extensions in category {args.only!r}")
    try:
        health = httpx.get(f"{args.backend}/api/risk/health", timeout=5).json()
    except (httpx.HTTPError, ValueError):
        sys.exit(f"The backend is not running at {args.backend}. Start it first (see the top of this file).")

    started = time.monotonic()
    rows = run(entries, args.backend, args.fresh, max(1, args.workers))
    summary = summarize(rows)
    meta = {"started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "total_seconds": round(time.monotonic() - started, 1), "fresh": args.fresh,
            "testset": args.testset.name, "engine_version": health.get("riskintel_version"),
            "analyzer_version": health.get("analyzer_version")}
    print_summary(rows, summary)
    json_path, csv_path = write_results(args.out, rows, summary, meta)
    print(f"\nSaved {json_path}\n      {csv_path}")


if __name__ == "__main__":
    main()
