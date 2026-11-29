# Analyser findings from the evaluation

Abdullah, we evaluated the backend on 59 Chrome Web Store extensions and 13 test samples
(`backend/evaluation/`). Most false alarms came from a few analyser behaviours. Three were clear
bugs, and we fixed them in `extsentinel/` with tests. Please review those changes. The others are
corrected in our scoring layer for now and would be better fixed at the source.

Analyser version after our changes: **0.1.3** (bumped so stored reports are re-analysed).

## Fixed in `extsentinel/` (please review)

| # | Problem | Evidence | Change | Test (`tests/test_engine.py`) |
|---|---|---|---|---|
| 1 | `_blocked_by_csp` treated only `eval` as blocked in extension pages. Inline `<script>` text is refused there too (Chrome ignores `'unsafe-inline'`; an MV3 service worker has no DOM). Sandboxed pages, which *are* allowed to run inline code and `eval`, were treated as blocked. | "Runs downloaded code" (critical) on DuckDuckGo, AdBlock, Privacy Badger, Loom, McAfee, Google Translate, Honey: all in extension pages | `behaviors.py`: `script_text` in BG/PAGE contexts is blocked; scripts of `sandbox.pages` are never blocked (`engine.py`: `sandbox_scripts()`) | `test_downloaded_code_in_a_script_element_is_blocked_in_extension_pages`, `test_sandboxed_pages_may_run_downloaded_code` |
| 2 | Base64 blocks that decode to JSON were reported as `ENCODED_CODE_PAYLOAD` (they contain words such as `chrome` or `return`) | Adobe Acrobat: `common/active-storage-keys-data.js` is a JSON list of settings keys | `obfuscation.py`: skip blocks that parse as JSON | `test_base64_json_data_is_not_a_code_payload` |
| 3 | `REMOTE_SCRIPT_LOAD` was only "likely" when the URL is `"https://host/path?x=" + value`, although the host is fixed | Ad-injector sample scored 16 | `behaviors.py`: confirmed when the constant prefix already ends the host | `test_remote_script_with_a_fixed_host_is_confirmed` |

## Still open (corrected in `riskintel/review.py`, better fixed in the analyser)

| # | Problem | Evidence | Our workaround |
|---|---|---|---|
| 4 | Traces inside one-line minified bundles link unrelated code (one-letter names reused everywhere) | React's `innerHTML` code reported as "sets the src of a <script>" (React DevTools, SuperFlex); Closure's `eval(trustedTypes.emptyScript)` check (Save to Google Drive); Grammarly, Evernote | Remote-code findings through minified files → high/likely; one-line minified traces → likely, unless they end at an unknown/untrusted address |
| 5 | jQuery's `DOMEval`/`globalEval` and its ajax `text script` converter reported as remote code execution | ColorZilla, LastPass, Privacy Badger, AdBlock, Evernote | Same as 4 (library files) |
| 6 | Object properties are tracked coarsely: an XHR wrapper's `responseText` reaches an unrelated `new Function` built from `fn.name` | Todoist, `pageWorld.js:685` → `pageWorld.js:20096` (InboxSDK) | None; it is still reported as critical |
| 7 | Password values read with `querySelectorAll("input[type=password]")…map(i => i.value)` are not labelled as passwords | Password-grabber sample: only the page address was traced | None; caught through its Discord-webhook destination |
| 8 | CSS `@import` / `url()` downloads reported as data flows | Dark Reader (CSS files) | None yet |

## Suggestions

* Use scope-aware names in the taint tracker (4, 6). This would remove most of the remaining false alarms.
* Treat known library internals (jQuery `DOMEval`, React DOM, Closure `goog.*`) as non-sources/sinks (5).
* Label `HTMLInputElement.value` as `PASSWORD` when the selector or the element's `type` says password (7).
