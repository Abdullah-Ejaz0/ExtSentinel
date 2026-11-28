# riskintel – risk engine

Builds on the analysis backend (`extsentinel/`, by Abdullah) **without modifying it**.
It turns an analysis report into a 0–100 risk score with a reason for every point,
checks the domains an extension talks to, and compares extension versions.

```
backend report ─► review ─► endpoints ─► threat intel ─► score ─► ScoredReport
two stored versions ─► (pipeline for each) ─► diff ─► VersionDiff
```

## Separation from the backend

* `core.py` is the **only** module that imports `extsentinel`. If the backend changes, update `core.py`.
* `riskintel_tests/test_foundation.py` guards that rule and checks the backend fields we rely on.
* The backend's report is embedded in our output; our data sits beside it.

## Modules

| File | Job | Tune here |
|---|---|---|
| `core.py` | Adapter to the backend | – |
| `models.py` | Output shapes: `ScoredReport`, `Endpoint`, `DomainIntel`, `VersionDiff` | – |
| `review.py` | Visible corrections of backend false positives (lowered to info, reason recorded) | correction rules |
| `endpoints.py` | Every network host in the package, merged with traced data flows | noise domains, scanned files |
| `intel/` | Domain age (RDAP), reputation (blocklist, Safe Browsing, VirusTotal), cache | `intel/findings.py` thresholds |
| `scoring.py` | Findings → score, level, breakdown | `WEIGHTS` block |
| `diff.py` | Version comparison and alert level | `ALERT RULES` block |
| `pipeline.py` | Runs the steps in order | step order |
| `api.py` | HTTP routes added to the backend's app | – |

## Setup and run

```bash
cd backend
pip install -r requirements.txt -r requirements-riskintel.txt
pytest -q                                   # backend + riskintel tests
uvicorn riskintel.api:app --port 8000       # backend routes + risk routes
```

## Routes (in addition to the backend's)

| Method | Path | Returns |
|---|---|---|
| GET | `/api/extensions/{id}/scored?force=false` | `ScoredReport` |
| POST | `/api/analyze/scored` body `{"extension_ids": [...], "force": false}` | `{reports, errors}` |
| GET | `/api/extensions/{id}/diff?from_version=&to_version=` | `VersionDiff` (default: latest vs previous; 404 if fewer than two audited) |
| POST | `/api/analyze/upload/scored` multipart `file` (.crx/.zip) | `ScoredReport` |
| GET | `/api/risk/health` | versions |

## How the score works

`points = severity (critical 50, high 25, medium 10, low 3) × confidence (1 / 0.6 / 0.3)`,
halved for capability-only findings (permissions), ×0.6 when the destination is built at runtime,
halved again for each repeat of the same rule. A confirmed critical finding guarantees at least 75,
a confirmed high one at least 50. Capped at 100. Levels: safe < 10 ≤ low < 25 ≤ medium < 50 ≤ high < 75 ≤ critical.
Every point appears in `breakdown` with the calculation in `note`.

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

## Known limitations

* The score is only as good as the backend's findings; false positives raise it (see `reviewed`).
* Weights are initial values; they are calibrated in the evaluation phase.
* Hosts built at runtime are not visible as text; bare host names without a scheme are not collected.
* Some TLDs (.io, .gl, …) have no RDAP service, so their age stays unknown.
* Without an API key, reputation uses only the local blocklist.
* Version history starts with the first audit: the Web Store only serves the latest version.
