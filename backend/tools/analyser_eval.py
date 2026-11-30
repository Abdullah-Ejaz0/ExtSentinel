"""Analyser-level evaluation: how precise is extsentinel on its own, before any scoring?

tools/evaluate.py measures the final score (analyser + riskintel scoring). This tool measures the
analyser alone, so analyser changes can be judged without the scoring layer hiding or amplifying
them:

* false-alarm rate: benign extensions with any behavioural finding at HIGH or above
  (data exfiltration, code execution, surveillance, data access, obfuscation)
* detection rate: malicious samples with such a finding

Packages are downloaded once into a cache, so repeated runs (e.g. before/after an analyser
change) analyse exactly the same versions.

    python tools/analyser_eval.py                          # current checkout
    python tools/analyser_eval.py --code ../other-checkout # another version of extsentinel
    python tools/analyser_eval.py --only "test sample"     # just the local samples
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
BEHAVIOURAL = {"exfiltration", "code_execution", "surveillance", "data_access", "obfuscation"}
HIGH_RANK = 3  # Severity.HIGH.rank


def _init_worker(code_dir: str) -> None:
    sys.path.insert(0, code_dir)


def _analyse(entry: dict, package: str | None, parser: str) -> dict:
    """Runs in a worker process: analyse one extension and keep the high behavioural findings."""
    from extsentinel.config import Settings
    from extsentinel.engine import analyze_package
    from extsentinel.package import load_directory, unpack

    started = time.time()
    row = {k: entry.get(k) for k in ("id", "name", "category", "expected")}
    try:
        cfg = Settings(parser=parser)
        if entry.get("folder"):
            pkg = load_directory(Path(entry["folder"]), cfg)
        else:
            pkg = unpack(Path(package).read_bytes(), cfg)
        report = analyze_package(pkg, entry["id"], "eval", cfg)
    except Exception as exc:  # report and continue with the next extension
        row.update(ok=False, error=f"{type(exc).__name__}: {exc}", seconds=round(time.time() - started, 1))
        return row
    high = [
        {
            "rule": f.rule_id,
            "severity": f.severity.value,
            "confidence": f.confidence.value,
            "title": f.title,
            "where": [f"{e.file}:{e.line}" for e in f.evidence[:3] if e.file],
        }
        for f in report.findings
        if f.category.value in BEHAVIOURAL and f.severity.rank >= HIGH_RANK
    ]
    row.update(
        ok=True,
        version=report.version,
        seconds=round(time.time() - started, 1),
        parser=report.coverage.parser,
        js_files=report.coverage.js_files,
        parsed_files=report.coverage.parsed_files,
        high_findings=high,
        flagged=bool(high),
        flagged_confirmed=any(h["confidence"] == "confirmed" for h in high),
    )
    return row


def load_entries(testset: Path, only: str | None) -> list[dict]:
    data = json.loads(testset.read_text(encoding="utf-8"))
    entries = []
    for e in data["extensions"]:
        if only and e.get("category") != only:
            continue
        e = dict(e)
        if "sample" in e:
            e["folder"] = str((testset.parent / e["sample"]).resolve())
            e["id"] = f"sample:{e['sample']}"
        entries.append(e)
    return entries


def fetch_packages(entries: list[dict], cache: Path) -> dict[str, str]:
    sys.path.insert(0, str(BACKEND))
    from extsentinel.fetcher import FetchError, download_crx

    from concurrent.futures import ThreadPoolExecutor

    cache.mkdir(parents=True, exist_ok=True)

    def get(e: dict) -> tuple[str, str | None]:
        target = cache / f"{e['id']}.crx"
        if not target.exists():
            try:
                data = download_crx(e["id"])
            except FetchError as exc:
                print(f"  could not download {e['name']}: {exc}", flush=True)
                return e["id"], None
            tmp = target.with_suffix(".part")
            tmp.write_bytes(data)
            tmp.replace(target)  # never leave a half-written package in the cache
            print(f"  downloaded {e['name']}", flush=True)
        return e["id"], str(target)

    with ThreadPoolExecutor(8) as pool:
        results = pool.map(get, [e for e in entries if not e.get("folder")])
    return {ext_id: path for ext_id, path in results if path}


def summarise(rows: list[dict]) -> dict:
    def rate(label: str, key: str) -> dict:
        group = [r for r in rows if r.get("expected") == label and r.get("ok")]
        hits = [r for r in group if r.get(key)]
        return {"n": len(group), "flagged": len(hits), "rate": round(len(hits) / len(group), 3) if group else None,
                "names": sorted(r["name"] for r in hits)}

    rules: dict[str, int] = {}
    for r in rows:
        if r.get("expected") == "benign":
            for h in {h["rule"] for h in r.get("high_findings", [])}:
                rules[h] = rules.get(h, 0) + 1
    return {
        "benign_false_alarms": rate("benign", "flagged"),
        "benign_false_alarms_confirmed_only": rate("benign", "flagged_confirmed"),
        "malicious_detected": rate("malicious", "flagged"),
        "rules_behind_false_alarms": dict(sorted(rules.items(), key=lambda kv: -kv[1])),
        "errors": [f"{r['name']}: {r['error']}" for r in rows if not r.get("ok")],
        "total_seconds": round(sum(r.get("seconds", 0) for r in rows), 1),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--testset", type=Path, default=BACKEND / "evaluation" / "testset.json")
    ap.add_argument("--cache", type=Path, default=BACKEND / "data" / "eval-cache")
    ap.add_argument("--code", type=Path, default=BACKEND, help="directory containing the extsentinel package to evaluate")
    ap.add_argument("--parser", default="auto")
    ap.add_argument("--only", help='restrict to one category, e.g. "test sample"')
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", type=Path, default=BACKEND / "evaluation" / "results" / "analyser")
    args = ap.parse_args()

    entries = load_entries(args.testset, args.only)
    print(f"{len(entries)} extensions; fetching packages into {args.cache}", flush=True)
    packages = fetch_packages(entries, args.cache)
    runnable = [e for e in entries if e.get("folder") or e["id"] in packages]

    rows = []
    with ProcessPoolExecutor(args.workers, initializer=_init_worker, initargs=(str(args.code.resolve()),)) as pool:
        futures = {pool.submit(_analyse, e, packages.get(e["id"]), args.parser): e for e in runnable}
        for fut in as_completed(futures):
            row = fut.result()
            rows.append(row)
            mark = "ERROR" if not row.get("ok") else ("HIGH " if row["flagged"] else "ok   ")
            print(f"  {mark} {row['expected']:10} {row['seconds']:7.1f}s  {row['name']}", flush=True)

    summary = summarise(rows)
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = args.out / f"{stamp}.json"
    meta = {"code": str(args.code.resolve()), "parser": args.parser, "only": args.only}
    out.write_text(json.dumps({"meta": meta, "summary": summary, "results": sorted(rows, key=lambda r: r["name"])},
                              indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "errors"}, indent=2))
    print(f"errors: {len(summary['errors'])}\nSaved {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
