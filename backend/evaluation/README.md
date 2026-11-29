# Evaluation

Measures how good ExtSentinel's scores are, so changes to the scoring can be judged by numbers.

| File | What it is |
|---|---|
| `testset.json` | The answer key: extension IDs, each labelled `benign`, `questionable`, `unknown` or `malicious` (meaning of each label inside the file) |
| `../tools/evaluate.py` | Audits every extension in the test set through the running backend and saves the results |
| `samples/` | Fake malicious and clean extensions (static files, never run), plus `update_v1`/`update_v2` for the update test |
| `results/<time>.json`, `.csv` | One run: score, level, top reasons, time and errors per extension, plus the summary |
| `findings.md` | **Results**: what was wrong, what was fixed, final numbers and limitations |
| `for_abdullah.md` | Analyser issues found, with evidence (fixed ones and open ones) |
| `../tools/update_test.py` | Clean version → malicious update of a sample must raise a HIGH alert |

**Final result:** 5% false alarms on 56 trusted extensions, 100% detection of 10 malicious samples
(details in `findings.md`).

```
cd backend
.venv\Scripts\python.exe -m uvicorn riskintel.api:app --port 8000      # in one terminal
.venv\Scripts\python.exe tools/evaluate.py                             # in another
```

Options: `--fresh` (re-download and re-analyse everything, real timings), `--only "<category>"`
(e.g. `--only "test sample"` checks only the samples, in seconds), `--workers N`.

Run time: re-scoring saved analyses takes a minute or two. After a change to the analyser
(`extsentinel/`) or for new extensions, everything is analysed again: about an hour, because large
extensions take 10–20 minutes each. Group analyser changes and re-run the full set once.

## Measures

* **False-alarm rate**: benign extensions shown as high or critical. Lower is better.
* **Detection rate**: malicious samples shown as high or critical. Higher is better.
* Score spread per label and category, time per audit, extensions that could not be audited.

`unknown` extensions are listed but not counted in either rate.

## Limits of the answer key

"Benign" means a well-known publisher with many users and no public reports of abuse. It does not
mean the code was proven safe. Broad access, such as a password manager reading every page, is
expected for those extensions and is still reported. The score measures how much an extension
*can* do and send, not intent.
