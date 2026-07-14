# Subsystem 03: Utilities & Login (`utils-evo/`)

## 1. Purpose

`utils-evo/` is the shared support library for EvoCrawl's crawl/replay engines: it (a) performs per-target-app login via hardcoded TestCafe CSS selectors (`login.js`), (b) provides generic DOM-interaction/fuzz-string/URL-normalization helpers used by every crawler variant (`utils.js`), (c) provides rrweb-snapshot-tree traversal and CSS-locator synthesis for the evolutionary navigation-path graph (`rrweb_events.js`), and (d) ships JSON config/oracle data (per-app login URLs, IDOR user roles, CSRF/session token names, dynamic-nonce parameter names, form-success/error/40X sentence lists, heavy/logout URL-keyword blocklists). It is the one directory every crawler entrypoint (`crawl/*.js`, `replay/*.js`) imports from — the closest thing this repo has to a standard library. **[HIGH — SMTC-grounded via `smtc_impact blast` reverse-caller counts and repo-wide grep of `require('../utils-evo/...')`]**

## 2. Entry points

- **Library imports (primary mode).** Every crawl/replay driver script does `import {login, extractBaseUrl, second_login[, extra_steps]} from '../utils-evo/login'` and `const utils = require('../utils-evo/utils')`, plus `require('../utils-evo/login_information.json')`, `.../token_names.json`, `.../random_names.json`, `.../path.json`, `.../40X_sentences.json`, `.../form_success.json` or `.../form_error.json` as needed. Confirmed callers: `crawl/begin.js`, `crawl/coordinator.js`, `crawl/event_checker.js`, `crawl/evolutionarycrawler.js`, `crawl/simplecrawler.js`, `crawl/token_capture.js`, `replay/analyze.js`, `replay/customized_replayer.js`, `replay/getstatus.js`, `replay/pathoptimizer.js`, `replay/replayer.js`, `replay/sim_navigation.js`. **[HIGH — grep of `utils-evo` across repo, cross-checked with `smtc_impact blast` on `ExtractToken` (3 direct callers) and `check_form_error` (1 direct caller), Structural tier]**
- **`element.js`** is imported as `element_AZ` by `utils-evo/login.js` (for generic/auto form-fill, currently dead — see §7) and by `crawl/simplecrawler.js` (imported but its use at simplecrawler.js:1085-1086 is commented out, replaced by an inline `element_interaction` in that file). **[HIGH — grep]**
- **`cookie_parser.js`** is a standalone Node CLI script, not `require()`d anywhere in the repo: `node cookie_parser.js <APPNAME> <cookie_name>`. It reads `argv[2]`=APPNAME, `argv[3]`=cookie_name. No shell script in the repo invokes it either. **[MEDIUM — grep found zero requires and zero shell invocations repo-wide; per LOOKS-DEAD-ISN'T-DEAD this is "appears unreferenced", not proven dead — could be a manual/ad-hoc debug tool run by a researcher outside the checked-in scripts]**
- **`eva.sh`** — 2-line wrapper: `APPNAME=$1; APPNAME=$APPNAME node form_merge.js`. This is the entry point for `form_merge.js`, but `eva.sh` itself is not invoked from any other script in the repo (not called by `start_process.sh` or `crawl/monit.py`). **[HIGH for content of eva.sh — direct read; MEDIUM for "unreferenced" — grep found no caller]**
- **`form_merge.py`** is a standalone CLI: `python3 form_merge.py <APPNAME>`. Not invoked by any shell script found in the repo. **[MEDIUM — grep found no caller]**
- **`test.js`** is a standalone scratch script (`const utils = require("./utils"); ... utils.logObject(...)`) that builds one hardcoded Matomo API log-request URL and calls `utils.logObject`. Not required anywhere; reads like a throwaway snippet for testing `logObject`/Matomo API URL construction. **[MEDIUM — content + zero references]**

## 3. Key files

| File | Role | Size | Confidence |
|---|---|---|---|
| `login.js` | Per-app hardcoded TestCafe login flows (`login`, `second_login`, `extra_steps`, `extractBaseUrl`); also contains an unreachable generic auto-login fallback (`submit_login_form`/`form_intercation`) | ~9.3KB, 231 lines | HIGH (full read + SMTC nav) |
| `utils.js` | Core shared helper library: fuzz-string/attack-string generation, URL token extraction/replacement/clustering, Levenshtein-based HTML/anchor diffing (evolutionary fitness signal), form-error detection, JSDOM-based text extraction, file I/O helpers | 22.7KB, 696 lines | HIGH (full read) |
| `rrweb_events.js` | rrweb DOM-snapshot tree traversal, dynamic/hidden-element bookkeeping, CSS-locator synthesis (`generateLocator`, `CSS_selector_constructor`) feeding the evolutionary navigation-path graph | 14.8KB, ~400 lines | MEDIUM (structural summary + confirmed 3 live call sites of `generateLocator`/`generateLocator_addon` in `evolutionarycrawler.js`/`simplecrawler.js`; function bodies not fully read) |
| `login_information.json` | Central per-app config: login URLs, IDOR test-user roles (`crawler`/`filter`/`userB`/`token_user`/`detector`), default password, CSRF token param name, URL blocklists (`heavy_pages`, `logout_keywords`) | 2.0KB | HIGH (full read + cross-referenced consumers) |
| `element.js` | `element_AZ` class: single-element interaction heuristic (click/type/select/upload) shared by `login.js`'s dead auto-fill path | 3.0KB | HIGH (full read) |
| `cookie_parser.js` | Standalone CLI: merges `sim_cookies.json`+`ev_cookies.json`, extracts one named cookie, writes `../buffers/<APPNAME>.json` | 2.1KB | HIGH (full read) |
| `form_merge.js` | Standalone CLI (via `eva.sh`): loads `<user>_ev_forms.json`; `process_form()` is an **empty stub** — the merge logic is unimplemented, script currently only `console.log`s the loaded object | 2.0KB | HIGH (full read) |
| `form_merge.py` | Standalone CLI: merges `success_forms.json` + `ev_success_forms.json` html/url lists into `success_log.json` — **functionally unrelated** to `form_merge.js` despite the shared name | 1.4KB | HIGH (full read) |
| `test.js` | Scratch/example script, Matomo-specific, not part of any pipeline | 559B | MEDIUM |
| `form_error.json` / `form_success.json` | Per-app substrings indicating a submitted form failed/succeeded (oracle for insertion feedback) | 492B / 321B | HIGH (full read + consumer grep) |
| `40X_sentences.json` | Per-app substrings indicating an access-denied/permission-denied response (IDOR oracle) | 765B | HIGH (full read + consumer grep) |
| `token_names.json` | Per-app session-token query-param name override (`opencart`→`user_token`, `phpbb`→`sid`) | 52B | HIGH (full read, but only 2 apps covered — no confirmed live consumer found beyond being loaded; see §9) |
| `random_names.json` | Per-app list of dynamic/nonce query-param names to normalize away during URL clustering (CSRF nonces, pagegen timestamps) | 588B | HIGH (full read + consumer: `utils.replaceRandom`, `replay/analyze.js`, `replay/replayer.js`) |
| `path.json` | Per-app URL sub-path prefix (only `wordpress`→`wp-admin/`, `hotcrp`→`testconf/`; other apps absent → empty string) | 59B | HIGH (full read + consumer: `replay/replayer.js` `path_info[APPNAME]`) |
| `eva.sh` | 2-line orchestration wrapper for `form_merge.js` | 47B | HIGH (full read) |

## 4. Public surface / exports

`utils-evo/login.js` (`module.exports`): **[HIGH — SMTC `nav`/read-confirmed]**
- `login(t, APPNAME, url, username="admin", password="")` — dispatches to one of 12 hardcoded per-app TestCafe selector blocks (see §7 enumerated list) or (theoretically, but dead) `submit_login_form`.
- `second_login(t, APPNAME, url, username, password)` — phpBB-only: handles phpBB's post-login re-authentication challenge page.
- `extra_steps(t, APPNAME, url)` — phpBB-only: navigates footer → confirms a dialog (looks like a cookie-consent/GDPR-style confirm click).
- `extractBaseUrl(login_url)` — takes `scheme://host[:port]/...` and returns `scheme://host[:port]/` (first 3 `/`-split components).

`utils-evo/utils.js` (`module.exports`, 26 functions) — the shared library, notably:
- `GenerateTypeString(elementattr, elementtag, cm, xss_mode, appname)` — fuzz-value generator; special-cases numeric fields (returns `"1"`), password fields (`Vmuser8080@test`), url/email fields, and at `xss_mode > 2` wraps the value in `<script>xss_az("...")</script>`.
- `GenerateAttackString()` — returns the **hardcoded XSS oracle payload** `<script>alert(8080)</script>` (the `random_prefix` var is computed then immediately overwritten with the literal `8080`, so it is not actually random). **[HIGH — full read; SMTC confirms 3 references]**
- `ExtractToken`/`replaceToken` — pull/replace a named query-string token value from a URL (used for CSRF/session-token bookkeeping across users).
- `clusterURL(url)` — normalizes numeric path segments and numeric query values to the sentinel `1113` for coverage-bucket clustering.
- `replaceRandom(url, random_names, rand)` — blanks out nonce/`xss_az`/`evo`-tagged query params using the per-app `random_names.json` map.
- `compareHTML`/`compareAnchorArrays`/`levenshteinDistance` — edit-distance-based near-duplicate detection, used as the crawler's page-similarity signal.
- `extractTextFromHTML`/`traverseChildNodes` (JSDOM-based) and `generateReponsePair` — extract/compare DOM text content across the 2-3 login roles' page responses (this is the **IDOR content-diffing oracle**: same URL fetched as `crawler`/`filter`/`userB`, compared for divergence).
- `check_form_error(res_list, keywords)` — substring scan against `form_error.json`/`form_success.json` keyword lists.
- `check_url_keywords(url, list)` — used against `heavy_pages`/`logout_keywords` to gate navigation (returns `false`/skip if any keyword matches).
- `logObject`/`loadLogFile`/`GenerateNavigationPath`/`generateEdge`/`extractParameter`/`extractLogName`/`sigmoid`/`randomIntFromInterval`/`CountElementUrl` (TestCafe-`t`-driven anchor enumeration) — misc file-I/O and graph/scoring helpers consumed throughout `crawl/`+`replay/`.

`utils-evo/rrweb_events.js` (`module.exports`, not individually confirmed by name but structurally listed): `eventURL`, `mergeEvent`, `traverse`/`traverse2`, `page_recorder`, `check_dom_changes`, `handleDOM`, `checkEventCapture`, `DOM_addtional_element`, `record_addtional_element`, `check_hidden_ele_mark`, `event_analyze`, `rightClick_analyze`, `option_record`, `pageElementList`, `dialogEvent`, `GenerateCssString` (a **second, differently-implemented** `GenerateCssString` from `utils.js`'s — name collision across files, callers must be careful which module they import from), `CSS_selector_constructor`, `searchInfo`/`searchDown`, `generateLocator`/`generateLocator_addon`. Confirmed live callers of `generateLocator`/`generateLocator_addon`: `crawl/evolutionarycrawler.js:621,835,1112`, `crawl/simplecrawler.js:565`. **[MEDIUM — structural summary + grep-confirmed call sites; full function bodies not read]**

`utils-evo/element.js`: default export `class element_AZ` with async method `element_interaction(t, login=false, login_credential=["admin",""])` — visits one TestCafe `Selector` element, classifies it (click/text/select/upload) from tag+attrs, and performs the TestCafe action; when `login=true` it types `login_credential[0]`/`[1]` into username/password-shaped fields instead of fuzz data. **[HIGH — full read]**

## 5. Data flow

**Inputs:**
- `login_information.json` — read by nearly every `crawl/`+`replay/` driver at module load (`login_info[APPNAME]` for URL, `login_info['crawler'|'filter'|'userB'|'token_user']` for username, `login_info['password']`, `login_info['token']` for the CSRF/session param name, `login_info['heavy_pages']`/`['logout_keywords']` for navigation blocklists, `login_info['folder']` for a URL sub-path prefix). **[HIGH — grep-confirmed consumer set across `crawl/*.js`, `replay/*.js`]**
- `token_names.json`, `random_names.json`, `path.json`, `40X_sentences.json`, `form_error.json`, `form_success.json` — all loaded as `require(...)` at driver-script module scope, indexed by `[APPNAME]`.
- Runtime DOM state via TestCafe `Selector`/`t.eval` and rrweb snapshot events (consumed by `rrweb_events.js`), not by `utils-evo` itself.

**Processing:**
- `login.js` drives a TestCafe test controller `t` through the target app's login form using per-app CSS selectors, or (dead path) the generic `element_AZ`-based auto-fill.
- `utils.js` transforms raw crawl signals (URLs, element attrs, HTML strings) into: fuzz input values, normalized/clustered URLs (dedup key), a CSRF/session token value, and diff/edit-distance scores between two users' page responses (IDOR signal) or two crawl passes (coverage/near-duplicate signal).
- `rrweb_events.js` walks captured rrweb DOM-snapshot trees to build a stable CSS locator per interacted element, feeding the evolutionary crawler's navigation-path/gene representation.

**Outputs (files written by utils-evo code itself, not by consumers):**
- `cookie_parser.js` → writes `../buffers/<APPNAME>.json` (list of extracted cookie values), reading from `../data/<APPNAME>/{sim,ev}_cookies.json`.
- `form_merge.js` → intends to write a merged forms file to `DATA_FOLDER` (`../data/<APPNAME>-ev/`) via `printObject`, but the merge body (`process_form`) is empty — currently a no-op that only logs.
- `form_merge.py` → writes `../data/<APPNAME>/success_log.json` (merged from `success_forms.json` + `ev_success_forms.json`).
- `utils.logObject`/`printObject`/generic `fs.writeFileSync` helpers are called by consumers in `crawl/`+`replay/` with their own paths (out of scope here) — `utils-evo` only supplies the primitive.
- No direct Kafka topic production/consumption occurs inside `utils-evo/` itself (`form_merge.js` `require`s `kafkajs` in a **commented-out** block only — see §7); Kafka wiring lives in `crawl/`/`replay/` consumers.

## 6. External dependencies

From README-documented manual install steps (**no `package.json` exists anywhere in the repo** — see §7):
- `jsdom@19.0.0` (used directly in `utils.js::extractTextFromHTML`)
- `rrweb@2.0.0-alpha.1` (imported in `login.js` as `import { utils } from 'rrweb'`, unused in the file body as far as read; real rrweb consumption is in `rrweb_events.js` conceptually, though that file doesn't itself `import`/`require` the `rrweb` package by name in its visible surface)
- `testcafe` — **custom fork**, installed from a vendored `testcafe-current.tgz` at repo root (not the public npm `testcafe` package), imported as `Selector, RequestLogger, ClientFunction, Role` in `login.js`
- `kafkajs@1.14.0` — referenced (commented-out) in `form_merge.js`; live usage is elsewhere (`replay/analyze.js` etc., out of scope)
- `difflib` (no version pinned in README) — required inline inside `utils.js::compareAnchorArrays` (`var difflib = require('difflib')`), but the imported `difflib` variable is **never used** in that function (dead import; the actual comparison uses `levenshteinDistance`, with a `difflib.SequenceMatcher` alternative left commented out)
- `pm2` (no version pinned) — process manager for the crawler workers; not required directly in `utils-evo/`
- Node.js — README says `npm install -g n && n stable` (no fixed version pinned)

**[HIGH for the README-listed packages and versions — direct read of README.md install section; HIGH for "no package.json exists" — repeated `glob` for `**/package*.json` returned zero results repo-wide including gitignored paths]**

## 7. Landmines & undocumented invariants

1. **No `package.json` anywhere in the repo.** `glob` for `**/package*.json` (gitignore:false) returns nothing. All dependency versions live only in README prose; there is no lockfile, no reproducible install, and no way to verify the actually-installed versions match what's documented. **[HIGH]**
2. **`login.js`'s generic auto-login fallback is permanently dead code.** `const AUTO_MODE = 0;` is a hardcoded local constant (not an env var, not a parameter) inside `login()`, and the `if(AUTO_MODE == 0)` branch (the 12 hardcoded per-app blocks) is always taken; the `else { submit_login_form(...) }` branch — a heuristic auto-detecting form-filler built from `submit_login_form`/`form_intercation`/`element_AZ` — can never execute as shipped. This directly contradicts the README claim ("we currently don't support automatic detection... will add in future") — the code already contains a working attempt, just switched off. See §8. **[HIGH — full read of login.js:7-8,113-115]**
3. **`element.js::element_interaction` references an undeclared global `baseURI`** (`new URL(baseURI).hostname` at element.js:54) that is never declared, imported, or passed into the file. This will throw `ReferenceError: baseURI is not defined` the first time an interacted element has an `href` attribute containing `http`, `www`, or `org` — i.e., any absolute external-looking link. Since this code path is only reachable through the dead `login.js` auto-fill path (landmine #2) or unused portions of `simplecrawler.js` (element_AZ usage there is commented out), it currently has **no live caller** that would trigger the crash — but it will explode immediately if #2 is ever re-enabled. **[MEDIUM — grounded by direct read, not by execution]**
4. **`login_information.json` registers `"matomo"` with a login URL but `login.js` has no `if(APPNAME=='matomo')` branch and no substring match covers it.** Calling `login(t, 'matomo', ...)` silently does nothing (falls through all per-app `if`s, `AUTO_MODE` fallback is dead per #2) — the crawler would proceed unauthenticated against Matomo with no error raised. **[HIGH — full read of both files]**
5. **`crawl/event_checker.js` does `require("../utils-evo/bw_info.json")` at module scope, but `bw_info.json` does not exist anywhere in the repo** (confirmed via `glob **/bw_info.json` → no results). Any code path that actually executes `event_checker.js` as a module will throw at load time (`Cannot find module`). This is a currently-broken entrypoint. **[HIGH — grep hit + glob-confirmed absence]**
6. **`form_merge.js` vs `form_merge.py` are NOT duplicates despite identical naming/pairing convention** (the repo pattern elsewhere is `.js`/`.py` doing the same thing for two runtimes). `form_merge.js`'s core `process_form()` function is an **empty stub** and the script currently just loads and `console.log`s `ev_forms` — no merge happens. `form_merge.py` implements an actual (working, if simple) merge of `success_forms.json`+`ev_success_forms.json` html/url arrays into `success_log.json`. A maintainer relying on `eva.sh`/`form_merge.js` to do form-merging will silently get nothing written. **[HIGH — full read of both]**
7. **Two independent, differently-behaving `GenerateCssString` implementations exist** — one in `utils.js` (attribute-string builder used for element fingerprinting/fuzzing) and one in `rrweb_events.js` (also present, signature includes a `baseURI` param). Consumers must import from the correct module; accidentally importing the wrong one would silently change locator/fingerprint behavior. **[MEDIUM — structural summary confirms both function names exist in each file; bodies not diffed in full]**
8. **Hardcoded credentials/URLs baked into source**, not just config: `login.js::second_login` default parameter is `password="Vmuser8080@utoronto"`; hotcrp branch hardcodes `vmuser8080@outlook.com`/`userA8080@outlook.com`/`xiangyu.guo@mail.utoronto.ca` as literal email logins keyed off the `username` parameter value; kanboard's default URL in `login_information.json` points at `http://evocrawl-test.csl.toronto.edu:8300/` (a specific university lab host) while every other app defaults to `localhost`. Anyone reusing this against a different HotCRP/Kanboard instance must remember to override these hardcoded email addresses inside `login.js` itself, not just `login_information.json`. **[HIGH — full read]**
9. **`GenerateAttackString()`'s XSS payload is not actually randomized** — a `random_prefix` is computed via `Math.floor(Math.random()*1000)` and then immediately overwritten with the literal `8080` on the next line, so every XSS probe uses the exact same payload `<script>alert(8080)</script>`. Any oracle/detector elsewhere in the pipeline that also hardcodes `8080` as its "this came from us" signature is coupled to this constant; changing it in one place without the other silently breaks XSS detection. **[HIGH — full read, utils.js:90-94]**
10. **`compareAnchorArrays` requires `difflib` but never uses it** (dead `require`, real logic uses `levenshteinDistance`); if `difflib` is not installed the function still crashes on the unconditional `require('difflib')` at the top of the function body even though the module is functionally unused. **[HIGH — full read]**
11. **File I/O helpers assume a fixed relative directory layout** (`../data/<APPNAME>/`, `../data/<APPNAME>-ev/`, `../buffers/`) rooted at "one level up from `utils-evo/`" (i.e., the crawler must be run with CWD = `crawl/` or `replay/`, not from `utils-evo/` or repo root). `cookie_parser.js`, `form_merge.js`, `form_merge.py` all hardcode this `../data/...` relative path — running them from the wrong CWD fails silently (caught exceptions just log and return `false`/skip) rather than erroring loudly.
12. **Naming/order-sensitive `USER_MODE` file-prefix convention** (`a_`, `b_`, `c_` prefixes on data filenames, e.g. `a_ev_forms.json`) is implicit tribal knowledge encoded as single-letter mode constants (`USER_MODE = 'a'` in most files, `'b'`/`'c'` elsewhere) with no central enum/comment explaining what each letter means; a maintainer must reverse-engineer the mapping from scattered defaults (`'a'`≈crawler/admin user, `'b'`≈IDOR filter/second pass, `'c'`≈form_merge's default). **[MEDIUM — inferred from consistent literal patterns across files, not from an explicit doc]**
13. **`login_information.json`'s `"detector"` property is set but appears to have zero consumers** anywhere in `crawl/`/`replay/` (`grep` for `login_info['detector']`/`["detector"]` found no hits) — likely vestigial or reserved for a feature not wired up. Per LOOKS-DEAD-ISN'T-DEAD, this is "appears unreferenced", not proven unused (could be read via bracket-computed key elsewhere, or by `inputs_detection/`/`experiments/` scripts not covered by this scan). **[LOW-MEDIUM]**

## 8. Doc-vs-reality drift

- **README (line 135) claims:** "Current Implementation already includes login element selectors for WordPress, Drupal, ImpressCMS, HotCRP, Gitlab, OpenCart, Dokuwiki, Kanboard and phpBB" (9 apps) and "We currently don't support automatic detection on login element selectors, but will add the module in the future." **Code reality:** `login.js` has 12 hardcoded per-app branches — the 9 documented apps **plus `kibana`, `humhub`, and `wackopicko`** (undocumented) — see enumerated list below. And a generic/automatic selector-detection module (`submit_login_form`/`form_intercation` using `element_AZ` heuristics) **already exists in the code**, it is simply dead-switched-off via the hardcoded `AUTO_MODE = 0` constant (landmine #2) rather than absent as the README implies. **[HIGH]**
- **README (line 137) describes IDOR config as `filter` and `userB` properties** — confirmed accurate; `login_information.json` has both, and `crawl/evolutionarycrawler.js`/`crawl/simplecrawler.js` do use `login_info['filter']` and `login_info['userB']` for the two IDOR comparison logins, consistent with docs. **[HIGH — no drift here]**
- **README never mentions** `token_user`, `detector`, `crawler` as distinct role properties, nor documents the `heavy_pages`/`logout_keywords` blocklist arrays or the `token`/`folder` properties in `login_information.json` at all — these are entirely undocumented but load-bearing config keys a new maintainer would have to reverse-engineer from source. **[HIGH]**

## 9. Open questions

- **Is `cookie_parser.js` actually run by anyone?** No shell script or `require()` in the checked repo invokes it. Could be a manual researcher tool run ad hoc during the paper's experiments, or genuinely dead. *Who/what would answer it:* the paper's experiment scripts/logs, or the original authors; possibly `experiments/` or `inputs_detection/` (owned by sibling map agents) reference it — worth cross-checking their reports.
- **Is `eva.sh`/`form_merge.js`/`form_merge.py` part of the automated pipeline at all**, given `form_merge.js`'s core logic is an unimplemented stub and neither script has a confirmed caller? *Who/what would answer it:* `crawl/monit.py` or `start_process.sh` (owned by MapOrchestration) — worth confirming they don't shell out to `eva.sh` under a name I didn't grep for.
- **`token_names.json`'s two entries (`opencart`, `phpbb`) — is this file actually read anywhere as `token_names.json` (vs. the similarly-purposed `login_info['token']` single global default and `random_names.json`'s per-app nonce-param lists)?** I did not find a `require('...token_names.json')` in `crawl/`/`replay/` during this pass — worth a targeted repo-wide grep by whoever consolidates all subsystem reports, since it may be consumed only by `inputs_detection/` or `experiments/`.
- **Full body of `rrweb_events.js`'s `traverse`/`traverse2`/`handleDOM`/`event_analyze` etc. was not read line-by-line** (only structural summary + confirmed call sites for `generateLocator`/`generateLocator_addon`) — a deeper pass would be needed before anyone modifies the rrweb-snapshot parsing logic. *Who/what would answer it:* a follow-up read of `utils-evo/rrweb_events.js:1-393` in full, or the `MapCrawlCore`/`MapReplay` agents who are examining its callers in `evolutionarycrawler.js`/`getstatus.js`.

### Enumerated: target web apps with hardcoded login support in `login.js` (ground truth from code, `login()` function, utils-evo/login.js:6-112)

1. `kibana` — **undocumented in README**
2. `hotcrp`
3. `wordpress` (matched via `APPNAME.includes('wordpress')`, not exact equality)
4. `humhub` — **undocumented in README**
5. `drupal`
6. `impresscms`
7. `gitlab`
8. `opencart`
9. `dokuwiki`
10. `kanboard`
11. `phpbb` (also has `second_login`/`extra_steps` special-case handling for its re-auth/confirm flow)
12. `wackopicko` — **undocumented in README**

App registered in `login_information.json` with a login URL but **NOT** present as a login-selector branch: `matomo` (landmine #4).

**Confidence summary:** Overall **HIGH-MEDIUM** — every JS/JSON file in scope was read in full or near-full (login.js, cookie_parser.js, element.js, form_merge.js/py, eva.sh, test.js, all 8 JSON data files, utils.js in full), cross-checked with SMTC structural `nav`/`impact blast` for cross-file reference counts (Structural tier) and repo-wide `grep` for all consumer call sites; the one MEDIUM-tier gap is `rrweb_events.js`'s internal function bodies (structural summary only, though its two externally-called functions `generateLocator`/`generateLocator_addon` were traced to confirmed call sites).