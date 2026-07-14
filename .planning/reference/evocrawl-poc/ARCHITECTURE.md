---
author: architect
responsible: architect
kind: codebase-map
status: current
scope: whole-repo
grounding: HIGH (SMTC structural on JS/Python + full-read subsystem maps); MEDIUM where noted
parent_artifacts:
  - .planning/codebase/subsystems/01-crawl-core.md
  - .planning/codebase/subsystems/02-replay-analysis.md
  - .planning/codebase/subsystems/03-utils-login.md
  - .planning/codebase/subsystems/04-inputs-detection.md
  - .planning/codebase/subsystems/05-orchestration.md
  - .planning/codebase/subsystems/06-experiments.md
---

# EvoCrawl — Architecture Map

> Synthesis of six SMTC-grounded subsystem maps. Detail + line-level evidence lives in
> `.planning/codebase/subsystems/`; this document is the cross-subsystem view. Every
> non-trivial claim is confidence-tagged; HIGH = SMTC/full-read grounded, MEDIUM =
> multi-file inference, LOW = grep/single-read.

## What it is

EvoCrawl is a **research artifact** for the paper *"EvoCrawl: Exploring Web Application
Code and State using Evolutionary Search."* It drives a headless Chrome browser (a
**custom-forked TestCafe** + rrweb + jsdom) over a target PHP web app and runs an
**evolutionary/genetic search over sequences of UI interactions** to maximize a fitness
function combining code coverage, form-submission success, and confirmed database-input
insertions. The same engine doubles as a **vulnerability scanner** for reflected/DOM
**XSS** (injected sink oracle) and **IDOR** (differential access across privilege
levels). It is orchestrated by Bash + a Python watchdog under pm2, with Kafka for
cross-process page-queue sharing and MySQL binary-log parsing for the DB-insertion
feedback signal.

Primary languages (tracked files): **Node.js/JS ~29**, **Bash ~30**, **Python 7**,
**JSON config 8**, PowerShell 4. **No Go** despite the `go/src/...` checkout path. ~95
tracked files. License: MIT ("DLgroup", 2024).

## The four stages + shared library

```
                         ┌──────────────────────────────────────────────────────────┐
      OPERATOR ─────────▶│ (A) ORCHESTRATION  start_process.sh → monit.py            │
                         │     → Crawler.sh|XSS.sh|IDOR.sh → pm2 → testcafe → *.js    │
                         │     boots: Kafka+ZooKeeper (screen), MySQL(binlog), apps   │
                         └───────────────┬──────────────────────────────────────────┘
                                         │ env vars (APPNAME, MODE, USER_MODE, REPLAY, …)
                    ┌────────────────────▼─────────────────────┐
                    │ (B) CRAWL  crawl/                          │
                    │   simplecrawler.js  (BFS seed, "a"/admin)  │──rrweb+attack-js/event.js
                    │   evolutionarycrawler.js (GA search)       │   injected in browser
                    │   coordinator.js (Kafka page re-scoring)   │   (XSS sink xss_az)
                    │   pqueue.js (work queue)                   │
                    └───┬─────────────┬──────────────┬──────────┘
        file state      │             │ Kafka        │ poll a_flag.json / a_insertions.json
        data/<app>/*.json             │ pageurls-topic│
                        │             ▼              ▼
                        │   coordinator.js    ┌───────────────────────────────────┐
                        │                     │ (C) FEEDBACK  inputs_detection/    │
                        │                     │   MySQL binlog → mysqlbinlog →     │
                        │                     │   token match → a_insertions.json  │
                        │                     │   → GA fitness reward              │
                        │                     └───────────────────────────────────┘
                        ▼
              ┌──────────────────────────────────────────────────┐
              │ (D) REPLAY & ANALYSIS  replay/                     │
              │   replayer.js  (live lock-step replay as "b"/     │  [IDOR mode only,
              │                 low-priv user, via nav.sh)         │   started by IDOR.sh]
              │   analyze.js   (IDOR classification, keyword       │
              │                 oracle 40X_sentences)              │  [MANUAL post-hoc:
              │   getstatus.js (raw-HTTP re-validation)            │   undocumented]
              │   graph-drawer.py (histograms)                     │
              └──────────────────────────────────────────────────┘

  SHARED LIBRARY  utils-evo/  (imported by every crawl/ + replay/ driver)
    login.js (per-app hardcoded TestCafe login) · utils.js (fuzz strings, URL
    clustering, edit-distance diffing, IDOR response-diff oracle) · rrweb_events.js
    (DOM-snapshot → CSS-locator synthesis) · login_information.json + 7 per-app JSON
    config/oracle files

  TARGET APPS  experiments/  (Dockerfiles: kanboard, wordpress, cov-tracking-generic;
    per-request PHP coverage via xdebug + auto_prepend_file; coverage harness fetched
    off-repo)
```

## The run lifecycle (HIGH)

`./start_process.sh -i <0|1> -a <APPNAME> -m <Crawler|XSS|IDOR> -s <0|1>`
1. `-s 1` → (re)start Kafka + ZooKeeper in detached `screen` sessions (first kills **all**
   `pts*` screens — see LANDMINES).
2. Launch `crawl/monit.py --APP <app> --MODE <mode>` in a `screen` session. `monit.py`
   `os.system("./" + MODE + ".sh " + APPNAME)` → the mode driver.
3. Mode driver (`Crawler.sh`/`XSS.sh`/`IDOR.sh`): wipe `data/<app>`, recreate subfolders,
   `pm2 start simCrawler.sh` (→ `simplecrawler.js`), `sleep 1m`, `pm2 start evoCrawler.sh`
   (→ `evolutionarycrawler.js`). **IDOR.sh** additionally `pm2 start nav.sh` (→
   `replay/replayer.js`) as the "b"/low-priv replayer.
4. `-i 1` → `screen` the `inputs_detection/extract_injected_inputs.py` binlog observer.
5. `monit.py` polls `data/<app>/pqueue.json`/`queue.json` every 10 min for 143 iterations
   (**≈23.8h, not 24h**), `pm2 restart` on stall, `pm2 stop` + mark caches `finished` on
   timeout.
6. **Post-hoc, MANUAL & UNDOCUMENTED for IDOR:** `analyze.js` → `getstatus.js` →
   `graph-drawer.py`. The README documents none of `replay/`.

MODE is an **undocumented integer enum** threaded via env var (0=Crawler, 1=IDOR,
2=TOKEN, 3=XSS, 4=IDOR+XSS, 5=privacy); the `-m` CLI only exposes Crawler/XSS/IDOR. (HIGH
for enum values from code comments; MEDIUM for which are wired.)

## The evolutionary core (HIGH — SMTC-grounded)

`crawl/evolutionarycrawler.js` (~2044 lines) is the GA. **Gene** = `{element_id,
action_id}`; **chromosome** = a sequence of genes (a per-page interaction sequence);
**population** = array of `{seq, fs}`. Key functions: `initialize_EA` (random population),
`getSeqScore`/`evaluateFitness` (fitness with reward shaping + time penalty; rewards:
coverage/state change, hidden-element discovery, `SEQ_REWARD_INSERT=20`,
`SEQ_REWARD_FORM=80`), `crossover`, `mutate` (dependency-aware), `sanitizePopulation`
(dedup/constraint). Population + GA state persisted every generation
(`new_seq_population.json`, `next_gen.json`, `genescoremap.json`, `dependantelements.json`)
for pm2-restart resumability. `simplecrawler.js` is the plainer BFS crawler that seeds the
queue first.

## Cross-subsystem contracts (the real "API")

1. **File state under `data/<app>/`** — the dominant IPC. Queues (`pqueue.json`,
   `queue.json`), GA state, resume caches (`{ev,sim}_crawler_cache.json`, `stat:"finished"`
   is the completion signal), vuln output (`sc_vulnerable.json`, `{sim,ev}_sinks.json`),
   IDOR triads (`{sim,ev}_responses/*.json` as `{admin,userA,userB}`), replay reachability
   (`b_*_navtable.json`, `b_*_elements_visibility.json`). **Two coexisting, non-interchangeable
   naming/write conventions** (`utils.logObject` unprefixed vs. locally-duplicated
   `printObject` prefixed `<user>_<mode>_`) — a maintainer trap (MEDIUM/HIGH).
2. **Kafka topics** `${APPNAME}-${USER_MODE}-pageurls-topic` (real cross-process queue,
   producer=crawlers, consumer=coordinator.js), `triad-topic` (IDOR mismatch, consumer
   unclear), `allurls-topic` (likely vestigial). Broker **hardcoded `0.0.0.0:9092`** in 4
   files (HIGH).
3. **DB-insertion handshake** `inputs_detection/data/a_flag.json` (`waiting`/`done`) +
   `a_insertions.json`, polled by `evolutionarycrawler.js::waitForInputExtractor` /
   `analyze_seq_population` (HIGH).
4. **Per-app config** `utils-evo/login_information.json` (login URL + `crawler`/`filter`/
   `userB` IDOR roles + token param + `heavy_pages`/`logout_keywords` blocklists) and 7
   sibling JSONs, `require()`d at module load by every driver (HIGH).

## Module dependency shape

- `utils-evo/` is the shared library — the only real `require()` web hub; imported by all
  `crawl/*.js` and `replay/*.js`. `replay/pathoptimizer.js` is the second shared module (8
  callers across both dirs). `crawl/pqueue.js` is imported only by the two crawlers.
- Everything else communicates via **files/Kafka/env vars**, not imports — so a text/grep
  caller graph badly understates coupling. The `data/<app>/` schema is the true integration
  surface.
- No package manager graph exists (no `package.json`) — see STACK.md.

## Target apps (ground truth vs. paper)

Paper: 10 apps. `login.js` has **12** hardcoded login branches: wordpress, drupal,
impresscms, hotcrp, gitlab, opencart, dokuwiki, kanboard, phpbb (9 documented) **+ kibana,
humhub, wackopicko (undocumented)**. `login_information.json` lists **13** app keys (adds
matomo — which has **no** login.js branch → silent no-op). `experiments/` ships Docker
harnesses for only **2** (kanboard, wordpress) + a generic `cov-tracking` shell; the other
~11 have no harness/version-pin in-repo. (HIGH — enumerated from code.)

## Health headlines (see LANDMINES.md for the full prioritized list)

- **Not reproducible as shipped**: no dependency manifest/lockfile; coverage
  instrumentation fetched off-repo from a likely-dead double-blind review URL; Kafka
  tarball not vendored and no download URL; several undocumented prerequisites.
- **Pervasive doc↔reality drift**: the entire `replay/` IDOR-analysis stage is
  undocumented; broken README commands (`node deduplication`); undocumented MODE enum and
  apps; three READMEs disagreeing with each other and the code.
- **Substantial dead/stale/unwired code presented as live**: browser instrumentation
  (`crawl/js/*`) never injected; `PriorityQueue` doesn't maintain its heap (behaves FIFO);
  `analyze.js` similarity pipeline commented out (only keyword oracle active); broken
  entrypoints (`test.sh`, `start_monitor.sh`, `event_checker.js` missing `bw_info.json`).
- **Hardcoded environment coupling**: personal macOS paths, lab hostnames/IPs, a sudo
  password placeholder, per-app special-cases scattered across files.

These are the raw material for the milestone's requirements + roadmap.
