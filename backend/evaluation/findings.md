# Evaluation findings

## Run 1 (baseline, 2026-11-29): 59% false alarms

19 of 32 benign extensions were shown as high or critical. The biggest causes:

| Rule | In how many of the 19 | Points |
|---|---|---|
| `REMOTE_CODE_EXECUTION` "Downloads code from the internet and runs it" | 14 | +50 each, plus the critical minimum of 75 |
| `EXFIL_FORM_INPUT`, `EXFIL_PAGE_URL`, `EXFIL_BROWSING`, … data flows | 9–13 | mostly to addresses built at runtime |
| `HOST_ALL_SITES`, `PERM_WEBREQUEST` capabilities | 11–16 | small, but they add up |

## Fix 1: destination trust (riskintel/trust.py): 53%

Data flows are weighted by where the data goes: the publisher's own domain ×0.3, a well-known
service ×0.5, an unknown domain ×1, an untrusted one ×1.5 (flagged, under 180 days old, a
data-drop service or a bare IP). A sample that sends cookies to a Telegram bot scores 100.
This lowered the data-flow points of big extensions, but `REMOTE_CODE_EXECUTION` still made
them critical.

## Fix 2: hand check of `REMOTE_CODE_EXECUTION` (step 3)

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

## Fix 3: diminishing points (riskintel/scoring.py): 22%

Big extensions still reached 100 from twenty or more findings of 5–15 points each, with no
single serious one. Now:

* findings sorted by points: the 1st counts 100%, each next one ×0.75 (2nd 75%, 3rd 56%, …)
* permissions and other capability findings together add at most 15 points
* the minimum score (75 for a confirmed critical, 50 for a confirmed high) applies only to
  behaviour seen in the code: not to permissions, and not to data going to the publisher's own
  servers, a well-known service, an installed desktop program or a runtime address that
  probably belongs to the publisher

## Fix 4: three more false alarms traced by hand

| Extension | Cause | Fix |
|---|---|---|
| Adobe Acrobat | "Hides JavaScript inside encoded strings": the base64 block is a JSON settings list | Analyser: base64 that decodes to valid JSON is data (`extsentinel/obfuscation.py`, version 0.1.2) |
| 1Password | "untrusted address in the code": `9.9.9.10` (Quad9 DNS-over-HTTPS), only listed in the manifest | An IP is untrusted only if it receives data or is used in the code |
| 1Password, Tampermonkey | data sent to their own desktop app through native messaging counted in full | Installed desktop program ×0.5: it must be installed separately by the user |

## Detection check: test samples (evaluation/samples)

Five fake malicious extensions and one clean one, checked after every change:

| Sample | Score |
|---|---|
| Cookie stealer (cookies → Telegram bot) | 99 critical |
| Keylogger (keys → unknown server) | 75 critical |
| Remote code loader (downloads code, runs it in every page) | 75 critical |
| History thief (history → webhook.site) | 59 high |
| Password grabber (→ Discord webhook) | 50 high |
| Tab counter (clean) | 2 safe |

Detection 5/5. The password grabber is caught through its destination: the analyser traced the
page address but not the password values it reads with `querySelectorAll(...).map(i => i.value)`.

## To report to Abdullah

1. `_blocked_by_csp` ignored inline `<script>` text and sandboxed pages (fixed here; please review).
2. Taint traces in one-line minified files link unrelated code (React, Closure, webpack bundles).
3. jQuery's `DOMEval` and ajax converters are reported as remote code execution.
4. CSS files: `@import`/`url()` downloads reported as data flows (Dark Reader).
5. Base64 JSON data reported as an encoded code payload (fixed here; please review).
6. Password values read through `querySelectorAll(...).map(i => i.value)` are not traced as passwords.
