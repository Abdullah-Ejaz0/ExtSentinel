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

---

# Response: analyser 0.2.0

Thanks. Fixes 1–3 reviewed and kept as they are. The open issues are now fixed in `extsentinel/`, and
the analyser's own precision is measured with a new tool, `tools/analyser_eval.py`. It runs the
analyser alone, without scoring, on the same test set and the same cached package versions.

**Measure:** an extension counts as flagged if the analyser reports any behavioural finding
(exfiltration, code execution, surveillance, data access, obfuscation) at HIGH or above.

| | 0.1.3 (your fixes) | 0.2.0 |
|---|---|---|
| Trusted extensions flagged | 25 of 56 (44.6%) | **7 of 56 (12.5%)** |
| Malicious samples flagged | 8 of 10 | **9 of 10** (search hijacker is manifest-only; scoring catches it) |
| Remaining flags | | 1Password, Keeper, Loom and React DevTools are real flows that match each extension's purpose; Simplify Gmail, Grammarly and Todoist are still imprecise |

Results: `evaluation/results/analyser/0.1.3-baseline.json` and `0.2.0-final.json`.

| # | Status in 0.2.0 | What changed |
|---|---|---|
| 4 | Fixed at the source | Constants now pass through function parameters and return values (they were lost, so most destinations looked "built at runtime"). An unresolved destination is one step lower and *likely*, two steps if the trace runs through minified code. Name-based method dispatch is skipped for names under 3 characters or shared by more than 8 functions. |
| 5 | Fixed | Downloaded code is graded by where it is downloaded from. A fixed internet host is CRITICAL and *confirmed*. The extension's own package is INFO. An address built at runtime (library loaders such as jQuery's ajax converters or Closure's `goog.loadFileSync_`) is MEDIUM and *likely*. |
| 6 | Fixed | `.length` and a function's `.name` carry no data. A code string that is a known constant cannot be downloaded code. `.bind()` always yields a function. |
| 7 | Fixed | DOM element kinds survive spreads, `Array.from` and element callbacks, so `[...querySelectorAll("input[type=password]")].map(i => i.value)` is labelled `PASSWORD`. jQuery `.val()` reads input values. Your password-grabber sample is now caught by the analyser alone (to `discord.com`, CRITICAL). |
| 8 | Fixed | When the data is the requested address itself, with no fixed host (a CSS `@import`, an image `src`, a page link), it is reported as INFO `REQUESTS_ADDRESS_FROM_*`, not exfiltration. Addresses starting `blob:`, `data:` or `chrome-extension:` are local. |

Other changes you may notice in scores:

* Messages in Web Workers and on worker or port objects no longer count as "from websites". Only page
  scripts receive website messages.
* Data saved to `chrome.storage` in one script and read in another is now traced.
* `.call`, `.apply`, `.bind`, `Reflect.apply`, class constructors, `arguments`,
  `[].constructor.constructor` and API names built at runtime no longer hide flows. See
  `tests/test_evasion.py` (20 evasion variants, 6 benign look-alikes).

The workarounds in `riskintel/review.py` for 4–6 may now be redundant. Whether to keep them is your
call: re-scoring with and without them on the test set would show it.
