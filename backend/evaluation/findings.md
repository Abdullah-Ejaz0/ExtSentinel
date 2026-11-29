# Evaluation findings

Phase 3 measured how often ExtSentinel is wrong and fixed the causes one by one. The test set
(`testset.json`) has 59 Chrome Web Store extensions and 13 local samples. **Trusted** extensions are
well-known ones with many users and no public reports of abuse. Malicious **samples** are
fake extensions we built (`samples/`), because real malware is removed from the Web Store.

## Final result

| Measure | Start | Final |
|---|---|---|
| False alarms: trusted extensions shown as high or critical | 59% (19 of 32) | **5% (3 of 56)** |
| Median score of trusted extensions | 75 | **13.5** |
| Detection: malicious samples shown as high or critical | not measured | **100% (10 of 10)** |
| Clean samples shown as safe | – | 3 of 3 |

Final run: `results/20261129-205453.csv`. Every intermediate run is in `results/`.

| Stage | False alarms | Detection |
|---|---|---|
| Baseline | 59% | – |
| Fix 1: destination trust | 53% | – |
| Fix 2: remote-code review + analyser fix | 34% | – |
| Fix 3: diminishing points | 22% | 5/5 |
| Fix 4: three more hand-checked causes | 18% | 5/5 |
| Fix 5: one-line minified traces "likely" | 9% | 6/7 (minified keylogger missed) |
| Fix 6: …unless the trace ends at an unknown address; gap fixes; 21 more extensions, 5 more samples | **5%** | **10/10** |

The 3 trusted extensions still flagged:

| Extension | Score | Why | Verdict |
|---|---|---|---|
| Todoist | 75 | "Downloads code and runs it": an XHR wrapper is linked to a `new Function` built from a function's *name* (read by hand) | Analyser false positive (for_abdullah.md #6) |
| 1Password | 62 | Sends form data to `auth.kolide.com`; Kolide belongs to 1Password, which nothing in the package or the store page says | Correct by our rules; ownership not visible |
| Tampermonkey | 51 | A user-script manager: runs code it is given and sends cookies to its sync server, by design | Powerful by design; "high" is defensible |

## How we got there

### Run 1 (baseline, 2026-11-29): 59% false alarms

19 of 32 benign extensions were shown as high or critical. The biggest causes:

| Rule | In how many of the 19 | Points |
|---|---|---|
| `REMOTE_CODE_EXECUTION` "Downloads code from the internet and runs it" | 14 | +50 each, plus the critical minimum of 75 |
| `EXFIL_FORM_INPUT`, `EXFIL_PAGE_URL`, `EXFIL_BROWSING`, … data flows | 9–13 | mostly to addresses built at runtime |
| `HOST_ALL_SITES`, `PERM_WEBREQUEST` capabilities | 11–16 | small, but they add up |

### Fix 1: destination trust (riskintel/trust.py): 53%

Data flows are weighted by where the data goes: the publisher's own domain ×0.3, a well-known
service ×0.5, an unknown domain ×1, an untrusted one ×1.5 (flagged, under 180 days old, a
data-drop service or a bare IP). A sample that sends cookies to a Telegram bot scores 100.
This lowered the data-flow points of big extensions, but `REMOTE_CODE_EXECUTION` still made
them critical.

### Fix 2: hand check of `REMOTE_CODE_EXECUTION` (step 3)

Each finding was traced by hand (file, line, code snippet). None of the 16 extensions with
this finding (benign and installed ones) had proof that downloaded code runs:

| Cause | Extensions | Verdict |
|---|---|---|
| Code would run in the extension's **own pages or background**, where Chrome's policy forbids inline `<script>` code (an MV3 background service worker has no page at all). The analyser only treated `eval` as blocked there, not `<script>` text. | DuckDuckGo, AdBlock, Privacy Badger, Loom, McAfee, Google Translate, Honey | Analyser bug: fixed in `extsentinel/behaviors.py` (`_blocked_by_csp`) |
| Trace runs through **jQuery's script loader** (`DOMEval` / `globalEval`), which runs a response only when a page explicitly asks for a script | ColorZilla, LastPass, Privacy Badger, AdBlock, Evernote | Library pattern, not evidence |
| Trace inside **one-line minified bundles** (React's `innerHTML` code, Google Closure's `eval` feature check, webpack bundles): the analyser links unrelated code on the same line | Grammarly, React DevTools, SuperFlex, Save to Google Drive, Google Translate | Imprecise trace, not evidence |
| **User Scripts API**: the extension's purpose; Chrome only allows it after the user switches it on | Tampermonkey | Expected; medium |
| `new Function` wrapper built from a function's name, linked to an XHR response in another part of a large bundle | Todoist (InboxSDK in `gmail/gmail_ext.js`) | Probably imprecise; still counted (readable code, not provable either way) |

Changes:

* `extsentinel/behaviors.py`: inline `<script>` code in extension pages and background is
  blocked by Chrome. Sandboxed pages are the exception: Chrome allows inline code and `eval`
  there. This also closes a gap, because downloaded code run in a sandboxed page used to be
  treated as blocked. Tests are in `tests/test_engine.py`. Analyser version 0.1.1.
* `riskintel/review.py`: "runs downloaded code" keeps full weight (critical, confirmed) only
  when every file on the traced path is readable code. Through a minified bundle or a known
  library it becomes high / likely (15 points, no critical minimum) with the reason shown.
  User Scripts API becomes medium.

Trade-off: a malicious extension that hides its loader in a minified bundle now gets 15 points
from this rule instead of 50+. Its data flows to unknown or untrusted servers, obfuscation
findings and update alerts still count in full.

Result: 30% false alarms (34% once Grammarly and Loom finished; both had timed out in the tool).

### Fix 3: diminishing points (riskintel/scoring.py): 22%

Big extensions still reached 100 from twenty or more findings of 5–15 points each, with no
single serious one. Now:

* findings sorted by points: the 1st counts 100%, each next one ×0.75 (2nd 75%, 3rd 56%, …)
* permissions and other capability findings together add at most 15 points
* the minimum score (75 for a confirmed critical, 50 for a confirmed high) applies only to
  behaviour seen in the code: not to permissions, and not to data going to the publisher's own
  servers, a well-known service, an installed desktop program or a runtime address that
  probably belongs to the publisher

### Fix 4: three more false alarms traced by hand

| Extension | Cause | Fix |
|---|---|---|
| Adobe Acrobat | "Hides JavaScript inside encoded strings": the base64 block is a JSON settings list | Analyser: base64 that decodes to valid JSON is data (`extsentinel/obfuscation.py`, version 0.1.2) |
| 1Password | "untrusted address in the code": `9.9.9.10` (Quad9 DNS-over-HTTPS), only listed in the manifest | An IP is untrusted only if it receives data or is used in the code |
| 1Password, Tampermonkey | data sent to their own desktop app through native messaging counted in full | Installed desktop program ×0.5: it must be installed separately by the user |

### Fix 5 and 6: minified code (riskintel/review.py)

Grammarly, Evernote and others were high because of traces that lie on **one line** of a minified
bundle, where every variable is called `e` or `t` and the analyser links unrelated code. Such a
trace now counts as *likely* (×0.6, no minimum score). Measuring the cost with a minified keylogger
showed it dropped to medium, so the rule has an exception: a trace that ends at an **address written
in the code** that is not the publisher's or a well-known service stays proven. That address is
concrete evidence. The minified keylogger is detected again (75), and Grammarly and Evernote stay
medium (their data goes to runtime addresses that are probably their own).

### Fix 6: gaps found by new samples

| Sample | Before | Cause | Fix | After |
|---|---|---|---|---|
| Search hijacker | 2 | Replacing the search engine was a "low" manifest finding | `trust.py`: every search goes to that server, so it is scored as a data flow weighed by destination trust (own search engine little, unknown one high) | 50 |
| Ad injector | 16 | `"https://ads.host/i.js?site=" + x` was only "likely" | Analyser: the host is fixed, so the load is certain (version 0.1.3) | 50 |
| Obfuscated thief | 7 | First sample too small to look obfuscated (13 `_0x` names; real obfuscator output has hundreds) | Realistic sample (`make_samples.py`); obfuscation in a content script is high (forbidden by Web Store policy) | 50 |

Other changes in this round:

* **Publisher from the Web Store page** (`intel/publisher.py`): the developer's website and e-mail
  domain count as the publisher's own (SponsorBlock → ajay.app).
* **Allowlist reviewed** (`riskintel/data/known_good.txt`): user-content hosts removed
  (githubusercontent.com, googleusercontent.com, jsdelivr.net, unpkg.com: anyone can publish there).
  OpenStreetMap added. The allowlist and blocklist were also not in git (the `data/` ignore rule hid
  them); they are now.

## Detection check: test samples (samples/)

| Sample | Score |
|---|---|
| Cookie stealer → Telegram bot | 99 critical |
| Cookie stealer, minified | 99 critical |
| Keylogger → unknown server | 75 critical |
| Keylogger, minified | 75 critical |
| Remote code loader (runs downloaded code in every page) | 75 critical |
| History thief → webhook.site | 59 high |
| Password grabber → Discord webhook | 50 high |
| Obfuscated cookie thief | 50 high |
| Search hijacker | 50 high |
| Ad injector | 50 high |
| Reading ruler, tab counter, copy link (clean) | 0–2 safe |

The password grabber is caught through its destination: the analyser traced the page address but not
the password values (for_abdullah.md #7).

## Update test (step 5)

`tools/update_test.py` analyses `samples/update_v1` (a clean note taker) and `update_v2` (the same
extension after a "sold extension" update: cookie permission, all-sites access, every cookie uploaded
to a new server) and compares them with the monitor's diff:

```
Page Notes: 1.0.0 -> 1.1.0
Score 2 -> 75; alert: HIGH
  - New: Sends your browser cookies, including login sessions to sync.page-notes-cloud.example-sync.net
  - New permissions: cookies
  - New website access: <all_urls>
```

With `--show-in-extension <installed id>` the real alert is stored and appears in Chrome
(notification, badge, dashboard). It is checked automatically in `riskintel_tests/test_update_tool.py`.

## Limitations (for the report)

* **Small, partly self-made test set.** 56 trusted extensions and 10 malicious samples that we wrote;
  real malware is more varied. The rates show the trend and catch regressions, but they are not a
  guarantee.
* **Calibrated on this set.** Weights and rules were tuned while looking at these extensions. The 21
  extensions added in the last round were not used for tuning: 0 of them were flagged.
* **Static analysis only.** Code downloaded later, or behaviour that depends on a server's answer,
  is not seen. A clean score does not prove an extension is safe.
* **Analyser limits** (for_abdullah.md): coarse tracking in minified code and object properties,
  library internals, password values. Our review rules soften the effect; they do not fix the cause.
* **Trade-off of the minified rule.** A minified thief sending to an address built at runtime, with
  nothing untrusted in the code, now scores medium instead of high.
* **Ownership.** A company's other domains (1Password → kolide.com) are only recognised when the
  name, manifest or store page link them.
* **Version history** starts with the first audit; the Web Store serves only the latest version.

## Issues for Abdullah

See `for_abdullah.md`: three analyser bugs fixed here with tests (please review) and five open
problems with evidence and suggested fixes.
