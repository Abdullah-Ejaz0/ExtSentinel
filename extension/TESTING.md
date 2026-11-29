# Testing ExtSentinel

## Automated

| Command | Where | What it covers |
|---|---|---|
| `pytest -q` | `backend/` | Analysis backend + risk engine: scoring, endpoints, threat intel, diff, scans, scheduler, alerts, API. Offline; no API keys used. |
| `npm test` | `extension/` | Extension logic (listing, scans, alerts, settings, report view, API client) and structure/security rules: minimal permissions, no inline/remote scripts, no `innerHTML`/`eval`. |
| `python tools/evaluate.py` | `backend/` | Accuracy: audits the test set (59 Web Store extensions, 13 local samples) through the running backend and prints the false-alarm and detection rates. See `backend/evaluation/README.md`. |
| `python tools/update_test.py` | `backend/` | A clean version and a malicious update of a sample must raise a HIGH alert (exit code 0). |
| `npm run test:browser` | `extension/` | Loads the extension into a headless Chrome (temporary profile) and checks it end to end against the running backend: listing, a real scan, popup, dashboard filters, report page, settings, alerts, notifications, badge. Backend must be running. `SCREENSHOT_DIR=<folder>` saves screenshots. |

The browser test saves and restores the backend's watchlist. A fresh Chrome profile is not empty:
Chrome and other software (e.g. antivirus) add extensions to it, so the checks do not assume an empty profile.

## Manual checklist (real Chrome)

Start the backend: `cd backend`, `.venv\Scripts\activate`, `uvicorn riskintel.api:app --port 8000`.

| # | Do | Expect |
|---|---|---|
| 1 | `chrome://extensions` → Developer mode → Load unpacked → `extension/` (or reload ↻) | No errors on the ExtSentinel card |
| 2 | Click the toolbar icon | Green "Backend connected", counts per level, riskiest three |
| 3 | Open dashboard | All extensions; Web Store ones with a score badge and top reasons; unpacked ones labelled and explained |
| 4 | Click **Scan now** | Progress "n of m done"; rows show Waiting…/Scanning…; scores update |
| 5 | Use search, the filter chips, sort, "Show disabled" | List changes; choices are remembered after reopening |
| 6 | Click an extension's name | Report: score, "Why this score" adds up, findings with evidence, network table, permissions, history, coverage |
| 7 | Stop the backend, open the popup | Red status with a clear message; stored scores still shown. Start it again → green |
| 8 | Settings (⚙): enter `http://example.com:8000`, Save | Refused: the backend must run on this computer |
| 9 | Settings: Test connection with `http://localhost:8000` | "Connected" |
| 10 | Alert demo: `cd backend`, `.venv\Scripts\python.exe tools\demo_alert.py <id of an installed extension>`, then open the dashboard | Chrome notification "[demo] …", red number on the toolbar icon, alert at the top of the dashboard |
| 11 | Click the notification (or **Open report**), then **Mark all as read** | The report opens; the badge disappears; the alert moves to "Earlier alerts" |
| 12 | Settings: switch notifications off, repeat step 10 | Alert listed and counted on the badge, but no notification |
| 13 | Install any small extension from the Chrome Web Store | It appears in the dashboard and gets a score without pressing Scan now |
| 14 | Settings: **Delete stored results and alerts** | Dashboard shows "Not scanned yet"; Scan now fills it again |
| 15 | Real update alert: `cd backend`, `.venv\Scripts\python.exe tools\update_test.py --show-in-extension <id of an installed extension>`, then open the dashboard | The tool prints score 2 → 75, alert HIGH. Chrome shows "[test] Page Notes became riskier" with the new cookie upload to an unknown server and the new permissions |

Demo alerts are marked "[demo]" and test alerts "[test]". Both are stored in the backend's alert list like real ones.
A demo alert has made-up text; a test alert is the real comparison of two analysed versions of a sample.
