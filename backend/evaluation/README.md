# Evaluation

Measures how good ExtSentinel's scores are, so changes to the scoring can be judged by numbers.

| File | What it is |
|---|---|
| `testset.json` | The answer key: extension IDs, each labelled `benign`, `questionable`, `unknown` or `malicious` (meaning of each label inside the file) |
| `../tools/evaluate.py` | Audits every extension in the test set through the running backend and saves the results |
| `results/<time>.json`, `.csv` | One run: score, level, top reasons, time and errors per extension, plus the summary |

```
cd backend
.venv\Scripts\python.exe -m uvicorn riskintel.api:app --port 8000      # in one terminal
.venv\Scripts\python.exe tools/evaluate.py                             # in another
```

Options: `--fresh` (re-download and re-analyse everything, real timings), `--only "<category>"`,
`--workers N`.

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
