# riskintel – risk engine

Builds on the analysis backend (`extsentinel/`, by Abdullah) and uses it as a library.
It turns an analysis report into a 0–100 risk score with a reason for every point,
judges where an extension's data goes, checks those domains, and compares extension versions.

```
backend report ─► review ─► endpoints ─► threat intel ─► destination trust ─► review (2) ─► score ─► ScoredReport
two stored versions ─► (pipeline for each) ─► diff ─► VersionDiff
```

Changes to the backend itself are kept to clear bugs found in the evaluation, each with a test in
`tests/test_engine.py` (see `evaluation/findings.md`).

## Separation from the backend

* `core.py` is the **only** module that imports `extsentinel`. If the backend changes, update `core.py`.
* `riskintel_tests/test_foundation.py` guards that rule and checks the backend fields we rely on.
* The backend's report is embedded in our output; our data sits beside it.

## Modules

| File | Job | Tune here |
|---|---|---|
| `core.py` | Adapter to the backend | – |
| `models.py` | Output shapes: `ScoredReport`, `Endpoint`, `DomainIntel`, `VersionDiff` | – |
| `review.py` | Visible corrections of backend false positives (reason recorded in `reviewed`) | correction rules |
| `trust.py` | Destination trust: publisher's own / well-known / unknown / untrusted; data-drop services; search takeover | trust rules, generic words |
| `endpoints.py` | Every network host in the package, merged with traced data flows | noise domains, scanned files |
| `intel/` | Domain age (RDAP), reputation (blocklist, Safe Browsing, VirusTotal), publisher from the Web Store page, cache | `intel/findings.py` thresholds |
| `scoring.py` | Findings → score, level, breakdown | `WEIGHTS` block |
| `diff.py` | Version comparison and alert level | `ALERT RULES` block |
| `pipeline.py` | Runs the steps in order; cheap "current version" logic | step order |
| `updates.py` | Asks the Web Store for the latest version (no download) | – |
| `store.py` | Saved scores, watchlist, alerts (under `<data>/riskintel/`) | – |
| `monitor.py` | One scan of one extension + update/removal alerts | – |
| `jobs.py` | Background scans with progress | worker count |
| `scheduler.py` | Regular re-scans of watched extensions | interval |
| `api.py` | HTTP routes added to the backend's app | – |

## Setup and run

```bash
cd backend
pip install -r requirements.txt -r requirements-riskintel.txt
copy .env.example .env                      # then put your API keys in .env (never committed)
pytest -q                                   # backend + riskintel tests (offline, no keys used)
uvicorn riskintel.api:app --port 8000       # backend routes + risk routes + scheduler
```

## Scanning and monitoring

* **Cheap re-checks.** A scan first asks the Web Store for the latest version (~1 KB). The package is
  downloaded and analysed only if the version, its SHA-256 or the analyser changed. A score saved in the
  last `RECHECK_MINUTES` is reused without any network call.
* **Background scans.** `POST /api/scans` returns at once (HTTP 202) with a job; poll `GET /api/scans/{id}`.
  Requested scans and scheduled re-scans use separate workers, so routine re-checks never hold up a
  scan the user is waiting for. A temporary download failure is retried once.
* **Analysis runs in child processes** (`core.py`). The parser holds Python's global lock for long
  stretches; in a thread it froze the web server for up to ~10 s at a time (measured), so clients timed out
  and the server stopped accepting connections. In separate processes the server stays responsive
  (measured under load: max 59 ms). Busy analyses are terminated when the server stops.
* **Watchlist.** Every scanned extension is watched; `PUT /api/watchlist` replaces the list (e.g. with the
  extensions installed in the browser).
* **Scheduler.** While the server runs, watched extensions not checked for `SCAN_INTERVAL_HOURS` are
  re-scanned in the background. A riskier new version or a removal from the Web Store creates an alert.
* **Saved scores** carry `engine_version`; bump `riskintel.__version__` whenever output for the same input
  can change, so old scores are recomputed.

## Routes (in addition to the backend's)

| Method | Path | Returns |
|---|---|---|
| POST | `/api/scans` body `{"extension_ids": [...], "force": false}` | `ScanJob` at once (202) – **use this from the UI** |
| GET | `/api/scans/{job_id}` | `ScanJob` with per-extension status, score, alert |
| GET | `/api/extensions/{id}/scored?force=false` | `ScoredReport` (waits for the analysis) |
| POST | `/api/analyze/scored` body `{"extension_ids": [...]}` | `{reports, errors}` (waits) |
| GET | `/api/extensions/{id}/diff?from_version=&to_version=` | `VersionDiff` (default: latest vs previous; 404 if fewer than two audited) |
| POST | `/api/analyze/upload/scored` multipart `file` (.crx/.zip) | `ScoredReport` |
| GET / PUT | `/api/watchlist` | watched extensions / replace the list |
| DELETE | `/api/watchlist/{id}` | stop watching |
| GET | `/api/alerts?since=&extension_id=` | `Alert`s (update / removed), oldest first |
| GET | `/api/risk/health` | versions and scheduler status |

## How the score works

Per finding: `points = severity (critical 50, high 25, medium 10, low 3) × confidence (1 / 0.6 / 0.3)`,
× 0.5 for capability-only findings (permissions), × the destination factor for data flows, and × 0.5 for
each repeat of the same rule.

| Destination of a data flow (`trust.py`) | Factor |
|---|---|
| Publisher's own domain (manifest, Web Store developer website/e-mail, or the extension's name; at least a year old, clean) | 0.3 |
| Well-known service (`data/known_good.txt`) | 0.5 |
| Installed desktop program (native messaging) | 0.5 |
| Runtime address, the publisher's domain in the code and nothing untrusted | 0.5 |
| Runtime address, otherwise | 0.6 |
| Unknown domain, or runtime address with an untrusted one in the code | 1.0 |
| Untrusted: flagged, registered < 180 days ago, data-drop service, or a public IP used in the code | 1.5 |

Then **diminishing points**: capability findings together give at most 15; sorted by points, the
1st counts 100%, the 2nd 75%, the 3rd 56%, … A confirmed critical finding guarantees at least 75 and a
confirmed high one at least 50, but only for behaviour in the code (not permissions) whose destination
is not discounted. Capped at 100. Levels: safe < 10 ≤ low < 25 ≤ medium < 50 ≤ high < 75 ≤ critical.
Every point appears in `breakdown` with the calculation in `note`.

Review rules (`review.py`) that make a finding count less, always with the reason shown:
"runs downloaded code" through minified or library code → at most high, likely; User Scripts API →
medium; a trace that lies on one line of minified code and does not end at an unknown or untrusted
address → likely; an untrusted site the extension declares itself loses the backend's "own site" discount.

Accuracy is measured with `tools/evaluate.py` (see `evaluation/README.md` and `evaluation/findings.md`).

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `RISKINTEL_OFFLINE` | `0` | `1` = no network lookups |
| `RISKINTEL_SAFE_BROWSING_KEY` | – | Google Safe Browsing key (free) |
| `RISKINTEL_VIRUSTOTAL_KEY` | – | VirusTotal key (free: 4 lookups/min) |
| `RISKINTEL_VIRUSTOTAL_LOOKUPS_PER_AUDIT` | `4` | VirusTotal budget per audit |
| `RISKINTEL_RDAP_LOOKUPS_PER_AUDIT` | `25` | domain-age lookups per audit; the rest on later scans |
| `RISKINTEL_KNOWN_GOOD_FILE` / `RISKINTEL_BLOCKLIST_FILE` | `riskintel/data/*.txt` | domain lists |
| `RISKINTEL_CACHE_DIR` | `<backend data>/intel` | lookup cache |
| `RISKINTEL_STORE_DIR` | `<backend data>/riskintel` | saved scores, watchlist, alerts |
| `RISKINTEL_RECHECK_MINUTES` | `30` | reuse a fresh score without asking the Web Store |
| `RISKINTEL_SCAN_WORKERS` | `2` | parallel requested scans (scheduled re-scans have 1 more of their own) |
| `RISKINTEL_ANALYSIS_PROCESSES` | `3` | analysis child processes (keep = scan workers + 1) |
| `RISKINTEL_SCHEDULER` | `1` | `0` = no regular re-scans |
| `RISKINTEL_SCAN_INTERVAL_HOURS` | `12` | re-scan interval for watched extensions |
| `RISKINTEL_SCHEDULER_TICK_SECONDS` | `300` | how often the scheduler looks for due extensions |

## Known limitations

* The score is only as good as the backend's findings; false positives raise it (see `reviewed`), and
  behaviour its data-flow tracking misses is not scored (see `evaluation/findings.md`).
* Weights were calibrated on 59 Web Store extensions and 13 test samples; a larger set may move them.
* A company's other domains are not recognised as "own" unless the name, manifest or store page link
  them (1Password → kolide.com is "unknown").
* Publisher details come from the Web Store page's HTML; if Google changes it, the lookup returns
  nothing and scores become stricter, not laxer.
* Hosts built at runtime are not visible as text; bare host names without a scheme are not collected.
* Some TLDs (.io, .gl, …) have no RDAP service, so their age stays unknown.
* Without an API key, reputation uses only the local blocklist.
* Version history starts with the first audit: the Web Store only serves the latest version.
* Hosts that appear only in large domain lists (filter lists) are not checked or scored; a domain hidden
  among 100+ decoys is caught only if data is traced to it.
* Regular re-scans run only while the server runs (missed checks run at the next start). Jobs are kept in
  memory; their results (scores, watchlist, alerts) are on disk.
* The backend is single-user: one watchlist and one alert list per server.
