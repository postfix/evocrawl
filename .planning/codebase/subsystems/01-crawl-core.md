# Subsystem Report: Core Crawler Engine (`crawl/`)

Scope: `simplecrawler.js`, `evolutionarycrawler.js`, `coordinator.js`+`coordinator.sh`, `pqueue.js`, `event_checker.js`, `token_capture.js`, `begin.js`, `crawl/js/*` (browser-injection wrappers), `crawl/attack-js/*`, `monit.py`, and the shell drivers `Crawler.sh`, `XSS.sh`, `IDOR.sh`, `evoCrawler.sh`, `coordinator.sh`, `nav.sh`, `cus_nav.sh`, `simCrawler.sh`, `privacy.sh`, `start_monitor.sh`, `test.sh`, `crawl/upload-files/`. Non-goal: `replay/`, `utils-evo/`, `inputs_detection/`, `experiments/`, top-level orchestration (documented only where it directly invokes in-scope files).

---

## 1. Purpose

This is the crawling/attack engine of EvoCrawl: a set of TestCafe test scripts that drive a headless Chrome browser over a target web app, discover reachable pages/elements, and either (a) breadth-first crawl them (`simplecrawler.js`), or (b) run an evolutionary/genetic search over sequences of UI interactions per page to maximize a fitness function combining code/state coverage, form-submission success, and observed database-insertion feedback (`evolutionarycrawler.js`). The same engine doubles as a vulnerability scanner: reflected/DOM XSS detection via an injected sink function, and IDOR detection via differential response comparison across admin/userA/userB roles. `coordinator.js` is a third, lighter-weight process that periodically re-scores already-explored pages and pushes shared priority via Kafka. `monit.py` is the watchdog that starts a chosen mode and restarts hung pm2 processes. **Confidence: HIGH** (direct multi-file read + SMTC structural confirmation).

---

## 2. Entry points

```
start_process.sh (top-level, non-goal)
  -i <0|1> -a <APPNAME> -m <Crawler|XSS|IDOR> -s <0|1>
  -> starts Kafka broker/zookeeper (screen sessions), then:
  -> cd crawl/ && screen -dmS pts-monit-$APP python3 monit.py --APP $APP --MODE $mode
  -> (if -i 1) cd inputs_detection/ && screen -dmS pts-insert-observer python3 extract_injected_inputs.py
```

`monit.py` (crawl/monit.py:24-31, HIGH/read) then does `os.system("./" + MODE + ".sh " + APPNAME)`, i.e. it shells out to **`./Crawler.sh <app>`**, **`./XSS.sh <app>`**, or **`./IDOR.sh <app>`** — the actual mode-selection dispatch lives in this one-liner, not in monit.py's own logic. Each of those three scripts:

1. Creates `data/<app>/{sim_log,ev_log,sim_set,ev_set,coordinator,...}` folders, wipes prior run data (`rm -rf ../data/$1`) and prior `inputs_detection/data/*`.
2. `pm2 start simCrawler.sh --name aSC_$1` with env `APPNAME, DATA_FOLDER, USER_MODE=a, MODE, ENABLE_KAFKA=1, MF=0.1, REPLAY, ...` → `simCrawler.sh` runs `node ../node_modules/testcafe/bin/testcafe.js 'chrome --headless' simplecrawler.js -e -u --disable-multiple-windows -q --ajax-request-timeout 4000 --selector-timeout 2000`.
3. `sleep 1m` (let the sim crawler seed the queue), then `pm2 start evoCrawler.sh --name aEC2_$1` with `INSERT_FOLDER, BLIND, INPUTS_DETECTION, TRACK_DEPENDENCY` added → `evoCrawler.sh` runs the equivalent testcafe invocation against `evolutionarycrawler.js`.
4. **IDOR.sh only**: additionally sets `REPLAY=1` and, after each of the above, `pm2 start nav.sh --name bSC_$1` / `bEC_$1` with `USER_MODE='b', CRAWLER_MODE='sim'|'ev'`. `nav.sh` runs `../replay/replayer.js` (out of scope) — this is the "b" side that replays the "a" side's recorded sequences as a different user to detect authorization bypass. `cus_nav.sh` (customized replayer) exists as an alternate replay driver but is not invoked by any of the three mode scripts observed — LOW confidence on when it's used; likely manual/ad-hoc.

Secondary/standalone entry points (found only via repo-wide grep, **not** wired into the `Crawler/XSS/IDOR.sh` pipeline):
- **`coordinator.sh`** → `coordinator.js`. Referenced (commented out) inside `privacy.sh:34`, and actually invoked by top-level dev scripts `cotest.sh` / `mac_cotest.sh` (`node .../testcafe.js 'chrome' crawl/coordinator.js`, `MODE=0`). No production driver currently starts it — **LOW/MEDIUM confidence it's dead in normal operation; it's reachable, just unwired**.
- **`event_checker.js`** → invoked only by top-level dev script `eventTest.sh` (`MODE=3`, `KAFKA=0`). Appears to be a diagnostic variant of `simplecrawler.js` for validating rrweb event-capture fidelity, not part of the automated pipeline.
- **`token_capture.js`** → invoked only by top-level dev script `token_test.sh` (`INDEPENDENT=1`). A standalone CSRF/session-token-name discovery tool, used when configuring a new app's `token_names.json` (out of scope), not part of the automated pipeline.
- **`begin.js`** → **zero references found anywhere in the repo** (grep across all shell/py/js). Hardcodes IPs `10.99.0.11`, `10.99.0.187:8080`, `10.99.0.114` and `APPNAME='wackopicko'`. Looks like an orphaned scratch/experiment file, not a documented entry point — cannot rule out manual invocation (`testcafe begin.js`) by a developer. **LOW confidence dead; unreferenced-from-JS only.**
- **`start_monitor.sh`** → `screen -dmS pts-starter python3 monit.py $1` — passes `$1` as a **positional** arg, but `monit.py`'s `argparse` only defines `--APP`/`--MODE` (crawl/monit.py:8-11). This invocation would fail argparse (`error: unrecognized arguments`). This script is inconsistent with `monit.py`'s actual CLI and with `start_process.sh`'s invocation style — appears **stale/broken**, not the real launcher. **HIGH confidence (direct code read of both sides).**
- **`test.sh`** (in `crawl/`) → sets `MODE=5`, `KAFKA=0`, then `pm2 start run_simplecrawler.sh` / `run_evolutionarycrawler.sh` — **these two script names do not exist anywhere in the repository** (glob returned zero matches for `run_*crawler.sh`). This driver is broken/stale, presumably superseded by `Crawler.sh`/`XSS.sh`/`IDOR.sh`. **HIGH confidence (glob-confirmed absence).**
- **`privacy.sh`** → `MODE=5` ("privacy link extraction", see §7), starts only `simCrawler.sh`; the `evoCrawler.sh` and `coordinator.sh` lines are commented out. Functional but partial/manual pipeline.

---

## 3. Key files

| File | Role | Size | Confidence |
|---|---|---|---|
| `crawl/simplecrawler.js` | Plain BFS crawler + XSS/IDOR/token/privacy mode dispatch (`MODE` env var); the "a" (attacker/admin) role by default. Entry `test('Simple Crawler', ...)` → `runcrawler(t)`. | 1457 lines (~57 KB) | HIGH (SMTC structural + full read) |
| `crawl/evolutionarycrawler.js` | Evolutionary/genetic search crawler; per-page population of interaction sequences, fitness-driven crossover/mutation/selection. Entry `test('Evolve sequences...', ...)` → `runevolutionarycrawler(t)`. | 2044 lines | HIGH (SMTC structural + full read) |
| `crawl/coordinator.js` + `coordinator.sh` | Kafka-driven page re-scoring/coordination process; consumes `<app>-<mode>-pageurls-topic`, periodically revisits explored pages via `coordination()`/`getpagescore()`, republishes scores. | 285 lines | HIGH (full read) |
| `crawl/pqueue.js` | Binary-max-heap `PriorityQueue` class (array-backed), used by `simplecrawler.js` and `evolutionarycrawler.js` for the page work-queue. | 140 lines | HIGH (full read) |
| `crawl/event_checker.js` | Diagnostic crawler variant validating rrweb event-capture correctness (`event_check`, `generate_seed`, `extract_event_url`). Own array-based `queue` (not `PriorityQueue`). Invoked only by top-level `eventTest.sh`. | ~601 lines | MEDIUM (structural + partial read) |
| `crawl/token_capture.js` | Standalone token/session-cookie discovery crawler (`crawlerexplorepage`, `getClickableElement`), used to bootstrap `token_names.json` for a new target app. Invoked only by top-level `token_test.sh`. | 372 lines | MEDIUM (structural + partial read) |
| `crawl/begin.js` | Orphaned scratch/dev script with 3 different hardcoded target IPs and a fixed `APPNAME='wackopicko'`; duplicates `catch_payload`/`traverse`/`event_logging` patterns from the main crawlers. No repo references. | 223 lines | MEDIUM (full read; dead-code claim is grep-based, see §7 caveat) |
| `crawl/monit.py` | Watchdog: launches the mode script, then every 10 min (up to 143 iterations ≈ 24h) checks `pqueue.json`/`queue.json` progress; `pm2 restart` the sim/evo process if its head-of-queue hasn't advanced; on completion marks `ev_crawler_cache.json`/`sim_crawler_cache.json` `stat:"finished"` and `pm2 stop`s both. | 105 lines | HIGH (full read) |
| `crawl/js/lib.js` | Core instrumentation library meant for page injection: `callbackWrap`/`timingCallbackWrap` (monkey-patch helpers), `XMLHttpRequest.prototype.open` wrapper, `openWrapper`, `timeoutWrapper`/`intervallWrapper`, `addEventListenerWrapper`/`bodyAddEventListenerWrapper`, `getXPath`. **Not currently loaded into the browser** — see §7. | 408 lines | HIGH (full read + grep) |
| `crawl/js/property_obs.js` | `catch_properties()` — enumerates all DOM elements' inline `on*` handlers (onclick, onchange, etc.) and MD5-hashes each handler function body for stable IDs. Depends on `MD5` (md5.js) and would depend on `lib.js` being loaded for the wrapping path. **Not currently loaded into the browser.** | ~102 lines | HIGH (full read + grep) |
| `crawl/js/window_wrapper.js`, `crawl/js/timing_wrapper.js`, `crawl/js/addeventlistener_wrapper.js` | Thin "glue" scripts that call into `lib.js`'s wrap functions (`window.open` override, `timingCallbackWrap` for `setTimeout`/`setInterval`, commented-out `callbackWrap` for `addEventListener`). **Not currently loaded into the browser.** | 12–20 lines each | HIGH (full read) |
| `crawl/js/md5.js` | Public-domain MD5 implementation (`MD5()`), used by `lib.js`/`property_obs.js` for function/element ID hashing. | ~166 lines | HIGH (full read) |
| `crawl/attack-js/event.js` | **The only client-injected script besides rrweb-record.min.js**, registered via `.clientScripts()` on every `fixture` in `simplecrawler.js`, `evolutionarycrawler.js`, `coordinator.js`, `event_checker.js`. Starts an `rrwebRecord` session (auto-stops after 10 events) and defines a global sink `xss_az(num)` that pushes into `nums_authzee` — the XSS oracle. | 15 lines | HIGH (full read + grep) |
| `crawl/attack-js/test.js` | Trivial manual test (`xss_az("fuzz8080")`), not loaded by any fixture; a dev smoke-test fixture for the sink. | 1 line | HIGH |
| `crawl/upload-files/{samplefile.txt,small.pdf,not_kitty.png}` | Fixture files used by `t.setFilesToUpload(element, ['upload-files/not_kitty.png'])` (evolutionarycrawler.js "uploadfile" action). | trivial | HIGH (grep-confirmed call site) |
| Shell drivers `Crawler.sh`/`XSS.sh`/`IDOR.sh`/`evoCrawler.sh`/`simCrawler.sh`/`coordinator.sh`/`nav.sh`/`cus_nav.sh`/`privacy.sh`/`start_monitor.sh`/`test.sh` | pm2/testcafe launch wrappers; see §2, §5. | 1–40 lines each | HIGH (full read, all 11) |

---

## 4. Public surface / exports

These are TestCafe test files, not Node modules with real exports — the "public surface" is (a) the one `import PriorityQueue from './pqueue'` module boundary, (b) file-based state/handshake contracts other processes/subsystems read, and (c) Kafka topics.

- **`crawl/pqueue.js`** — `export default class PriorityQueue` (HIGH, SMTC-confirmed single export). Consumed via `import PriorityQueue from './pqueue'` in `simplecrawler.js` and `evolutionarycrawler.js` only (`coordinator.js`/`event_checker.js` use plain JS arrays named `queue`, not this class — confirmed by reading their `let queue = []`/`var queue = []` declarations).
- **Kafka topics produced/consumed** (topic names are `${APPNAME}-${USER_MODE}-...`, built from env vars, broker hardcoded to `0.0.0.0:9092` in every file that instantiates `kafkajs`'s `Kafka({...})`):
  - `${APPNAME}-${USER_MODE}-allurls-topic` — declared as a constant (`KAFKA_ALLTOPIC`) in `simplecrawler.js`/`evolutionarycrawler.js`/`coordinator.js` but not observed being produced/consumed in the read call sites — likely vestigial. **LOW confidence** (absence-of-use claim from partial read; not exhaustively verified).
  - `${APPNAME}-${USER_MODE}-pageurls-topic` (`KAFKA_PAGETOPIC`) — the real cross-process work-queue channel: `simplecrawler.js`/`evolutionarycrawler.js` `sendtotopic(producer, url, KAFKA_PAGETOPIC, score)` when `ENABLE_KAFKA`; `coordinator.js`'s `run()` consumer subscribes to this topic (`fromBeginning: true`) and pushes discovered URLs into its own local `queue`. **HIGH** (full read of both producer and consumer sides).
  - `triad-topic` — produced by `simplecrawler.js`'s `check_similarity()` when an IDOR mismatch is found (`sendtotopic(producer, url, 'triad-topic')`), no consumer found within scope (likely consumed by `replay/` or `inputs_detection/`, out of scope). **MEDIUM**.
- **File-based state contracts** (all under `DATA_FOLDER=../data/<app>/`), the real cross-process/cross-subsystem "API":
  - `pqueue.json` / `queue.json` — serialized `PriorityQueue._heap` (evo/sim respectively); read by `monit.py`'s hang-detector and by `replay/` (out of scope).
  - `next_gen.json`, `genescoremap.json`, `dependantelements.json`, `seq_population.json`, `new_seq_population.json` — GA state, written every generation for crash/pm2-restart resumability.
  - `ev_crawler_cache.json` / `sim_crawler_cache.json` — resume checkpoints (`{page, seq, action, stat, href, navSet, log}`); `stat:"finished"` is the completion signal `monit.py` writes at shutdown.
  - `sim_replay_cache.json` — polled by `simplecrawler.js`'s `waitForReplayer()` (busy-wait on `{seq, stat:"checked"}`) as the handshake with the `nav.sh`/`replay/replayer.js` "b"-role process (out of scope) in `REPLAY=1` (IDOR) mode.
  - `sim_sinks.json` / `ev_sinks.json` (XSS candidate sinks, `xss_PV`/`xss_sinks`), `sc_vulnerable.json` / `sc_vulnerable_responses.json` (IDOR findings) — the scanner's actual vulnerability output.
  - `a_flag.json` / `a_insertions.json` under `INPUT_FOLDER_DATA` (`inputs_detection/data/`) — the handshake with the (out-of-scope) `inputs_detection` subsystem: `evolutionarycrawler.js`'s `waitForInputExtractor()` sets `status:'waiting'` and polls for `status:'done'`, then `analyze_seq_population()` reads `a_insertions.json` to reward sequences whose `typed_texts` produced a DB row.

---

## 5. Data flow

```
target web app (Chrome headless via TestCafe)
        │  navigate / click / type / select / upload (t.* actions)
        ▼
rrweb-record.min.js + attack-js/event.js (injected via .clientScripts)
        │  emits DOM mutation/interaction events, XSS sink calls (xss_az → nums_authzee)
        ▼ ClientFunction round-trip (eventRecord/catchPayload/getURL/getPageHTML)
simplecrawler.js / evolutionarycrawler.js (Node/TestCafe test process)
        │  rrweb.* helpers (utils-evo, out of scope) turn raw events into element_info/locators
        │  RequestLogger (testcafe) captures same-origin HTML/JSON XHR request+response bodies
        ├─► DATA_FOLDER/*.json state files (queue/pqueue, caches, sinks, scores) — see §4
        ├─► DATA_FOLDER/sim_responses|ev_responses/*.json — triad (admin/userA/userB) response bodies for IDOR diffing
        ├─► Kafka pageurls-topic  (if ENABLE_KAFKA=1)              ──► coordinator.js consumer ──► re-scored & republished
        ├─► inputs_detection/data/a_flag.json (poll request)       ◄── inputs_detection extracts MySQL binlog inserts (out of scope)
        │                                                          ──► inputs_detection/data/a_insertions.json (DB-insertion feedback)
        └─► pm2 process (aSC_<app> / aEC2_<app>) — stdout/stderr + DATA_FOLDER/{sim,ev}.log
                │
                ▼
        monit.py — polls pqueue.json/queue.json every 10 min, pm2 restart on stall, pm2 stop on finish/timeout (24h ≈ 143×10min)
```
Inputs: `login_information.json`, `token_names.json`, `path.json`, `form_success.json` (all `utils-evo/`, out of scope) — app-specific config consumed by both crawlers at module load. Outputs consumed downstream by `replay/` (IDOR triad replays) and `inputs_detection/` (DB feedback loop), both out of scope for this report but their handshake files are named above. **Confidence: HIGH** for the in-file mechanics, **MEDIUM** for the exact downstream consumers (inferred from file/topic names, not read).

---

## 6. External dependencies

From `README.md` (top-level; no `package.json` found anywhere in the repo — dependencies are installed ad hoc per the README, not lockfile-pinned):
- **Node.js** — "update to latest stable" via `n stable` (unpinned); `NODE_OPTIONS="--max-old-space-size=5120"` set by every mode script.
- **`testcafe-current.tgz`** — a **custom/forked TestCafe build**, installed from a local tarball in the repo, not the public npm `testcafe` package (README: "use the custom testcafe-current.tgz package in evocrawl git repo"; code comments elsewhere reference `testcafe@1.10.1`, which is likely the base version that was forked — **MEDIUM confidence**, comment vs. README naming isn't fully reconciled).
- **`rrweb@2.0.0-alpha.1`** — DOM event/session recording, loaded client-side as `node_modules/rrweb/dist/record/rrweb-record.min.js` and consumed server-side via `utils-evo/rrweb_events` (out of scope).
- **`jsdom@19.0.0`** — pinned.
- **`kafkajs@1.14.0`** — pinned; broker hardcoded to `0.0.0.0:9092` (see §7).
- **`difflib`** (npm) — used by `check_similarity()` (`difflib.SequenceMatcher`) for IDOR response diffing.
- **`pm2`** (npm, global-ish) — process manager for all long-running crawler instances; `pm2 restart`/`pm2 stop` driven by `monit.py`.
- **Apache Kafka `kafka_2.13-2.8.1`** + **Zookeeper** — started via `screen` sessions from `start_process.sh` (`kafka*/bin/{zookeeper,kafka}-server-start.sh`).
- **OpenJDK 8** (`openjdk-8-jre`) — required for Kafka.
- **MySQL 5.7** (Docker, binlog enabled) — consumed by `inputs_detection/` (out of scope) but the input-insertion feedback loop this subsystem depends on requires it.
- **`screen`** (system tool) — used to daemonize `monit.py`, Kafka/Zookeeper, and the insertion observer.
- Python **`argparse`** stdlib only for `monit.py` — no `requirements.txt`/`pip` deps found for it.

---

## 7. Landmines & undocumented invariants

1. **The browser-instrumentation `crawl/js/*` files appear to be dead code at runtime.** `simplecrawler.js` and `evolutionarycrawler.js` both define `BW_JS(prefix, set_name)` — a helper that would `fs.readdirSync('crawl/js')` and return the file list for injection — but the only call site, `bw_scripts = BW_JS('crawl/', 'js');`, is **commented out** in both files (simplecrawler.js:1416, evolutionarycrawler.js — same pattern). The `fixture.clientScripts(...)` calls in every file only ever load `rrweb-record.min.js` and `attack-js/event.js` — never `bw_scripts`, never anything from `crawl/js/`. Additionally, the `addEventListener` `ClientFunction` (which would call `callbackWrap`/`addEventListenerWrapper` from `lib.js`) is **never awaited** anywhere in scope, and `catchEvents()` (which calls `catch_properties()` from `property_obs.js`) has its one call site **commented out** (`simplecrawler.js:1000`). A repo-wide grep for any string reference to `js/lib.js`, `js/md5.js`, `js/property_obs.js`, `js/window_wrapper.js`, `js/timing_wrapper.js`, or `js/addeventlistener_wrapper.js` returns **zero hits** outside their own definitions. **Practical effect**: the onclick/onchange/... inline-handler enumeration (`property_obs.js`) and the `addEventListener`-interception instrumentation (`lib.js`) that the code was clearly built to use are not actually exercised by any currently-wired driver. If a maintainer re-enables `BW_JS`, note these files carry a GPLv3 header (Constantin Tschuertz, 2015) distinct from the rest of the codebase — a licensing landmine if code is ever redistributed. **Confidence: HIGH** (exhaustive grep across the whole repo + full reads of both call sites and both definitions; per the LOOKS-DEAD-ISN'T-DEAD caveat, this only proves it's unreferenced from any JS/shell/py path string found by grep+glob — a manual `pm2`/testcafe invocation with a different fixture config could still load them; none was found).
2. **`PriorityQueue.push()` does not maintain the heap invariant.** `pqueue.js:25-31` — `push()` simply appends to `_heap` (the call to `this._siftUp()` is commented out). The class *does* implement `_siftUp`/`_siftDown` correctly, and `update_val(key, val)` does call `_siftUp()` after mutating a matching element's score — but that only reorders the *changed* element, not newly-pushed ones. The dominant consumption pattern in both crawlers is `queue.shift()` / `pqueue.shift()` (plain `Array.prototype.shift`, i.e., pop the front, **not** `pop()`/`_siftDown()`), so in practice the "priority queue" behaves like a **FIFO seeded by insertion order**, with priority only asserted for URLs whose score gets updated in place via `update_val()` after being seen again. `sort()` exists (bubble sort) but no call site was found in-scope. Net effect: the page-visitation order is **not** a true best-first search unless every page repeatedly triggers `update_val`. **Confidence: HIGH** (full read of pqueue.js + grep of every `.push(`/`.pop(`/`.shift(`/`.update_val(` call site in the four consuming files).
3. **The evolutionary loop hardcodes app-name exceptions.** `runevolutionarycrawler()` gates the DB-insertion-feedback step with `if(Number(INPUTS_DETECTION) == 1 && APPNAME != 'dokuwiki' && APPNAME != 'gitlab')` (evolutionarycrawler.js ~line 1957) — two specific target apps are silently excluded from insertion-based fitness reward, with no comment explaining why (presumably those apps' insertion detector was unreliable). Anyone adding a new target app won't know this exclusion list exists unless they read this line.
4. **`impresscms` gets a special-cased URL override** in `simplecrawler.js`'s main test body: `if(!start_url.includes("login") && APPNAME=="impresscms"){ initial_url = start_url; }` — another undocumented per-app hack.
5. **`stringifyResponseBody` is flipped per-app** in the `RequestLogger` config: `stringifyResponseBody: APPNAME==="humhub"?true:false` with the comment "humhub does not need to uncompress before stringify" — a silent behavioral fork keyed on app name that will bite anyone adding a 9th/10th target app whose response encoding differs.
6. **Kafka broker address is hardcoded** (`brokers: ['0.0.0.0:9092']`) in every file that constructs a `Kafka({...})` client (`simplecrawler.js`, `evolutionarycrawler.js`, `coordinator.js`, `event_checker.js`) — not configurable via env var, so any deployment off `localhost:9092` requires a code edit in ≥4 files.
7. **MODE is an undocumented integer enum threaded through env vars**, reconstructed here from in-code comments (not from any central doc): `0`=Crawler-only, `1`=IDOR, `2`=TOKEN, `3`=XSS, `4`=IDOR+XSS combined, `5`=privacy-link-extraction (used by `privacy.sh`/`test.sh`). `MODE=4` is referenced in both crawlers' conditionals (`MODE == 1 || MODE == 4`) but **no shell driver in scope ever sets `MODE=4`** — it is reachable only by manually exporting the env var before `pm2 start`. **Confidence: HIGH** for the enum values (direct code comments at evolutionarycrawler.js:1692 and simplecrawler.js runcrawler), **MEDIUM** for "never wired" (grep-confirmed absence in the 11 shell drivers read, doesn't rule out manual ops usage).
8. **Ordering/timing invariant between `simCrawler.sh` and `evoCrawler.sh`**: every mode script does `pm2 start simCrawler.sh ...; sleep 1m; pm2 start evoCrawler.sh ...` (IDOR.sh uses `sleep 2m`/`sleep 1m` around an extra `nav.sh` step). This is a **hard timing assumption**, not a readiness check — if the sim crawler hasn't logged in and seeded `queue.json`/`pqueue.json` within that fixed sleep window (app-dependent), the evo crawler may start against an unauthenticated or empty state. No retry/health-check exists.
9. **Two independent, drifted copies of the IDOR similarity heuristic.** `simplecrawler.js` defines `check_similarity()`, `run_triad_on_page()`, `run_triad_on_req()` (lines 1183–1263) that compute `difflib.SequenceMatcher` ratios between admin/userA/userB responses — but **grep + SMTC nav both show these two `run_triad_on_*` functions are never called from within `simplecrawler.js`** (SMTC: 1 reference = its own definition). Meanwhile, `replay/{replayer,customized_replayer,analyze,getstatus}.js` (out of scope) each define their **own separate, slightly different** `check_similarity()` — not imported from `simplecrawler.js`. The two implementations are not obviously kept in sync (e.g., `MARGIN_FACTOR`/`MF` threshold usage differs by call site). A maintainer fixing an IDOR false-positive in one copy will not fix the other. **Confidence: MEDIUM-HIGH** (grep-exhaustive call-site search + SMTC nav for the dead-in-this-file claim; cross-file "drift" claim not diffed line-by-line).
10. **`start_monitor.sh` and `crawl/test.sh` are broken/stale drivers** — see §2 (`start_monitor.sh` passes a positional arg to a `--APP`/`--MODE`-only argparse CLI; `test.sh` pm2-starts two script files, `run_simplecrawler.sh`/`run_evolutionarycrawler.sh`, that do not exist anywhere in the repository). Do not use either as a reference for "how to start a run" — use `start_process.sh` → `Crawler.sh`/`XSS.sh`/`IDOR.sh`.
11. **`begin.js` hardcodes three different target IPs** (`10.99.0.11`, `10.99.0.187:8080`, `10.99.0.114`) and one fixed app name (`wackopicko`) across its `fixture.page(...)` declaration and an inline `t.navigateTo(...)` call — it is not app-parameterized like the other crawler files and would need editing to point anywhere else.
12. **`nums_authzee` / `xss_az` is a global mutable array shared between the injected page script (`attack-js/event.js`) and every polling `catchPayload()` call** — `catch_payload()` (defined identically in `simplecrawler.js`, `evolutionarycrawler.js`, `event_checker.js`, `begin.js`) does `let temp = nums_authzee; nums_authzee = []; return temp;` — i.e., it's a **destructive read** (clears the array). Any code path that calls `catchPayload()` without immediately processing the result will silently lose XSS-sink hits recorded since the last poll — there's no queuing/backpressure.
13. **No `package.json`/lockfile anywhere in the repo.** All dependency versions are only recoverable from `README.md` prose and code comments — reproducing the exact dependency graph requires manually following the README's `npm install <pkg>@<version>` sequence in order.

---

## 8. Doc-vs-reality drift

- **README says**: "set `INPUTS_DETECTION=1` inside `crawl/XSS.sh` or `crawl/Crawler.sh`" to enable DB-insertion feedback. **Reality**: `Crawler.sh` and `XSS.sh` both already have `INPUTS_DETECTION=1` hardcoded (not commented, not a toggle a user is expected to flip) — the README's phrasing implies it's off-by-default and user-enabled, but the shipped scripts have it on-by-default. `IDOR.sh` does **not** set `INPUTS_DETECTION` at all (env var falls back to `evolutionarycrawler.js`'s default `0`), which the README doesn't mention. **Confidence: HIGH** (direct read of both README and all three scripts).
- **README says nothing about `MODE=2` (TOKEN), `MODE=4` (IDOR+XSS), or `MODE=5` (privacy)** — only "Crawler or XSS or IDOR" are documented as the `-m` values for `start_process.sh`. The other three modes exist and are reachable in code (`MODE=5` is even used by the in-scope `privacy.sh`/`test.sh` drivers) but are entirely undocumented.
- **Every mode script's usage banner is stale/copy-pasted**: `Crawler.sh`, `XSS.sh`, `IDOR.sh` all print the identical error text `"Usage: > ./main.sh <appname>"` regardless of which script's usage is actually being printed — none of them is named `main.sh`. Minor but will confuse a first-time user who typos the app name.
- **Comment-vs-code version mismatch**: `simplecrawler.js`/`evolutionarycrawler.js` top-of-file comments say `npm i testcafe@1.10.1`, while the README says to install a custom `testcafe-current.tgz` tarball instead — not necessarily contradictory (the tarball may *be* a patched 1.10.1), but the actual patched version/diff is not documented anywhere in scope. **Confidence: MEDIUM**.

---

## 9. Open questions

1. **Is `crawl/js/*` (lib.js/property_obs.js/wrappers) truly dead, or injected some other way in a real run (e.g. via a `--userVariables`/custom TestCafe fork feature added by the "testcafe-current.tgz" patch)?** Grounded as unreferenced by any string/require/clientScripts path found in-repo, but the custom TestCafe build itself is a black box (no source in scope) — it could inject fixture-adjacent scripts by convention rather than explicit registration. **Who/what would answer it**: diff `testcafe-current.tgz` against upstream testcafe@1.10.1, or run the crawler with verbose page-console logging and check whether `MD5`/`catch_properties`/`callbackWrap` are defined in the live page context.
2. **What determines `MARGIN_FACTOR` (`MF`, default 0.1) per-app tuning?** It's the IDOR similarity-ratio threshold (`sim_ratioBC - sim_ratioAB <= MARGIN_FACTOR`) and is passed as a flat env var in every mode script with no per-app override observed in scope — could be tuned per target in `login_information.json` (out of scope) or is a single global constant across all 10 paper benchmarks. Unverified.
2b. **How exactly is `cus_nav.sh` (customized replayer) triggered in a real IDOR run** — it wasn't referenced by `Crawler.sh`/`XSS.sh`/`IDOR.sh`; possibly a manual/experimental alternate to `nav.sh`. Would need `replay/` (out of scope) or the original authors to clarify.
3. **Is `coordinator.js` actually part of the production pipeline for any of the paper's 10 benchmark apps**, or is it a design that was superseded by direct sim↔evo Kafka topic sharing? All production call sites (`privacy.sh`) have it commented out; only reached via two top-level dev scripts (`cotest.sh`, `mac_cotest.sh`) not covered by this scope. Would need the paper's evaluation scripts/config (not found in repo) to confirm.
4. **Confirm the exact drift between `simplecrawler.js`'s dead `check_similarity()`/`run_triad_on_*` and the live copies in `replay/*.js`** — a line-level diff was out of scope for this report (replay/ excluded); worth a follow-up pass by whoever maps `replay/`.
5. **No `package.json` exists** — was one ever committed and later removed, or was dependency management always README-driven? Would need `git log` (not permitted/attempted here per read-only constraint) to confirm.

---

**Confidence summary**: Overall **HIGH** — every core control-flow claim (mode dispatch, GA loop structure, fitness rewards, pqueue semantics, XSS sink mechanism, dead-injection finding) is grounded in full or near-full reads of the actual `.js`/`.sh`/`.py` source plus SMTC structural nav/reference checks and exhaustive repo-wide grep for corroboration/refutation. Confidence drops to MEDIUM/LOW only where scope boundaries (`replay/`, `utils-evo/`, `inputs_detection/`) or the closed-source custom TestCafe build prevented full verification — those points are explicitly flagged inline and in §9.