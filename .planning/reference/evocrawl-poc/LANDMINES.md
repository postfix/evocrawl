---
author: architect
responsible: architect
kind: codebase-map
status: current
scope: aggregated landmines + undocumented invariants
grounding: HIGH/MEDIUM per item (see tags); sourced from the six subsystem maps
---

# EvoCrawl — Landmines & Undocumented Invariants (prioritized)

> The highest-value output of the assessment. Aggregated + de-duplicated from all six
> subsystem maps. **Severity** = operational/correctness impact on someone trying to run,
> reproduce, or extend EvoCrawl. Each item cites its source subsystem map and confidence.
> "Appears dead/unreferenced" is used deliberately per looks-dead-isn't-dead — none of the
> dead-code items below is asserted as safe-to-delete without a verification pass.

## Legend
- **[CRIT]** blocks a clean-checkout run or corrupts scientific output.
- **[HIGH]** silent failure / wrong behavior a maintainer will hit.
- **[MED]** friction, drift, or latent trap.
- Src = subsystem map (01 crawl-core, 02 replay, 03 utils, 04 inputs, 05 orch, 06 exp).

## A. Reproducibility (highest priority for assess-and-document)

1. **[CRIT] No dependency manifest/lockfile in the repo** (`.gitignore` excludes
   `package*`). All npm versions live in README prose only. Src 01/03/05. HIGH.
2. **[CRIT] Coverage instrumentation is off-repo and likely dead.** `codecoverage.php`/
   `collect.py` fetched from an unpinned GitHub repo (kanboard) and a `anonymous.4open.science`
   double-blind review URL (wordpress/cov-tracking) that is typically 404/410 post-publication.
   Coverage is a core fitness input. Src 06. HIGH (LOW on liveness — unchecked).
3. **[CRIT] Kafka tarball not vendored, no download URL** (`.gitignore: kafka*`); scripts
   `cd kafka*/` assume it's extracted at repo root. Src 05. HIGH.
4. **[HIGH] Undocumented required prerequisites**: `screen`, `string-similarity` (npm),
   `matplotlib`+`seaborn` (py), `docker`. Missing from README dep list. Src 02/05. HIGH.
5. **[HIGH] `-i 1` DB-insertion observer is non-functional out of the box** —
   `inputs_detection/c_insert.sh` + `loop_insert.sh` hardcode literal `'your_sudo_password'`;
   fails silently every poll cycle until hand-edited. Src 04/05. HIGH.
6. **[MED] Custom TestCafe fork has no documented patch/diff** vs upstream (base 1.13.0 per
   embedded manifest; comments say 1.10.1). Reproducing its behavior means trusting the
   vendored tarball blindly. Src 01/05. HIGH (MED on version reconciliation).

## B. Documentation ↔ reality drift

7. **[HIGH] The entire `replay/` IDOR-analysis stage is undocumented.** `IDOR.sh` starts
   only the live `replayer.js`; `analyze.js` → `getstatus.js` → `graph-drawer.py` are a
   **manual, undocumented post-hoc** pipeline. No README explains `vul_urls.json`/`vul_resp.json`.
   Src 02. HIGH.
8. **[HIGH] Broken README command** `node deduplication kanboard` — the file is
   `deduplicate.js`; wrong in all 3 READMEs. Src 04/05. HIGH.
9. **[HIGH] `experiments/README.md` is Kanboard-only**, silently omits `wordpress/` and
   `cov-tracking/`; `README copy.md` is a stray divergent duplicate that is actually the
   more-correct generic overview. Src 06/05. HIGH.
10. **[MED] Undocumented MODE enum** (0–5) threaded via env var; `-m` only exposes
    Crawler/XSS/IDOR. `MODE=4` reachable only by manual export. Src 01. HIGH.
11. **[MED] Undocumented target apps** in `login.js` (kibana, humhub, wackopicko) beyond
    the 9 README lists; `matomo` registered in `login_information.json` but has **no**
    login branch → silent unauthenticated crawl. Src 03. HIGH.
12. **[MED] `-i` flag does not gate what docs imply**: `Crawler.sh`/`XSS.sh` hardcode
    `INPUTS_DETECTION=1` regardless of `-i`; `IDOR.sh` never sets it → IDOR never gets
    insertion feedback. README implies `-i` is the toggle. Src 05/01. MEDIUM.
13. **[MED] `experiments/README.md` invocation of `extract_injected_inputs.py <dir>`** — the
    script takes zero argv (hardcodes `folder_name='data'`); the two READMEs disagree with
    each other and the code. Src 04/05. HIGH.
14. **[MED] Stale usage banners** — `Crawler.sh`/`XSS.sh`/`IDOR.sh` all print
    `Usage: ./main.sh` (no such file). Src 01. HIGH.

## C. Hardcoded environment coupling

15. **[HIGH] Kafka broker `0.0.0.0:9092` hardcoded in 4 JS files**, no env override —
    relocating requires editing 4 files in lockstep. Src 01/05. HIGH.
16. **[HIGH] Personal macOS path** `/Users/xiangyuguo/wkdir/IDOR_data/...` hardcoded in
    `replay/detect.sh` — unusable off that machine, fails silently. Src 02. HIGH.
17. **[HIGH] Lab hostnames / IPs hardcoded** — `login_information.json` kanboard →
    `evocrawl-test.csl.toronto.edu:8300`; `login.js` hotcrp → literal `@utoronto`/`@outlook`
    emails; `crawl/begin.js` → three IPs (`10.99.0.11/187/114`) + fixed `wackopicko`. Src 03/01. HIGH.
18. **[MED] Port-convention mismatch** — `experiments/wordpress/README.md` says 8200,
    `login_information.json` expects 8080; other apps' ports unconstrained. Src 06. MEDIUM.
19. **[MED] Two inconsistent MySQL binlog paths** — `docker_log_convert.sh`
    (`/var/lib/mysql`) vs `loop_insert.sh` (`/var/lib/mysql2`). Src 04. HIGH.
20. **[MED] `/home/data/` must pre-exist in the mysql container** for binlog redirection;
    README only `mkdir`s host-side `data/`. Src 04. MEDIUM.
21. **[MED] Manual container-IP wiring** — no docker-compose/DNS; Kanboard `config.php`
    needs the hand-copied MySQL bridge IP (`172.17.0.X`), unstable across restarts. Src 06. HIGH.

## D. Silent-failure orchestration

22. **[HIGH] Unscoped screen teardown** — `start_process.sh -s 1` kills **all** `pts*`
    screens, including a concurrently-running unrelated experiment's watchdog/observer. Src 05. HIGH.
23. **[HIGH] No flag validation / no `set -e`** — omitting `-s`/`-i` yields a swallowed bash
    error and skips a branch silently; `-m` typo runs `./<typo>.sh` inside a detached screen
    nobody watches, then the watchdog polls for 24h against never-started processes. Src 05. HIGH.
24. **[HIGH] Fixed-sleep timing, not readiness checks** — every mode driver does
    `pm2 start simCrawler; sleep 1m; pm2 start evoCrawler`; if login+seed didn't finish in the
    fixed window the evo crawler starts against empty/unauthenticated state. `replayer.js`
    spins forever if its paired crawler never produced a cache. Src 01/02. HIGH.
25. **[MED] `monit.py` restart heuristic is coverage-blind** — treats "head of pqueue
    unchanged in 10 min" as hung; legitimately-slow URLs get `pm2 restart`ed, risking loss of
    in-memory GA state. Src 05. MEDIUM.
26. **[MED] "24h" stop is 23.83h and hardcoded** (`ITERATIONS=143 × 600s`), not a CLI flag;
    comment implies it was once unbounded for debugging. Src 05. HIGH.

## E. Dead / stale / unwired code masquerading as live

> None asserted safe-to-delete; each needs a verification pass (looks-dead-isn't-dead).

27. **[HIGH] Browser instrumentation `crawl/js/*` is never injected** — `BW_JS(...)` call
    site is commented out in both crawlers; only `rrweb-record.min.js` + `attack-js/event.js`
    are loaded. `lib.js`/`property_obs.js`/wrappers appear dead at runtime. Src 01.
    HIGH (grep/SMTC; caveat: custom TestCafe fork could inject by convention — verify).
28. **[HIGH] `PriorityQueue.push()` does not maintain the heap** (`_siftUp()` commented
    out); consumers use `shift()` → behaves as **FIFO** seeded by insertion order, priority
    only for score-updated URLs. The "priority queue" is largely not one. Src 01. HIGH.
29. **[HIGH] `analyze.js` similarity pipeline is commented out** — only the keyword oracle
    (`check_404_sentences` vs `40X_sentences.json`) runs; the `MF`/`MARGIN` similarity-ratio
    threshold threaded through many scripts is **not exercised**. `graph-drawer.py` reads
    output this dead path no longer produces. Src 02. HIGH.
30. **[HIGH] Broken entrypoints**: `crawl/test.sh` pm2-starts `run_*crawler.sh` (don't
    exist); `crawl/start_monitor.sh` passes a positional arg to argparse-only `monit.py`;
    `crawl/event_checker.js` `require`s missing `../utils-evo/bw_info.json` (throws at load);
    `replay/test.ps1` references non-existent `navigation.js`. Src 01/03/02. HIGH.
31. **[HIGH] `replayer.js` dead triad-request block** — `detection()`/`ExecuteMultipleRequests`
    defined but never called; writes an **incompatible** `[respA,respB]` shape into the same
    `*_responses/` folder `analyze.js` reads as `{admin,userA,userB}` — re-enabling it would
    silently corrupt analysis input. Src 02. HIGH.
32. **[MED] `login.js` generic auto-login is permanently dead** (`AUTO_MODE=0` hardcoded);
    contradicts README's "not supported yet" — the code exists, just switched off. And
    `element.js` references an undeclared global `baseURI` → would `ReferenceError` if that
    path were re-enabled. Src 03. HIGH.
33. **[MED] `form_merge.js` core `process_form()` is an empty stub** (no-op); its `.py`
    namesake is unrelated and does work. `eva.sh`/`cookie_parser.js`/`sim_navigation.js`/
    `customized_replayer.js`/`coordinator.js` appear unwired to the main pipeline. Src 03/02/01. MEDIUM.

## F. Scientific-correctness smells (validity of results)

34. **[HIGH] DB-insertion detection uses 3-char tokens** (`s`/`e` + 2 app letters) matched
    case-insensitively anywhere in decoded binlog text → real false-positive risk inflating
    GA insertion reward (e.g. `eho`, `eop` substrings). No word-boundary anchoring. Src 04. MEDIUM.
35. **[HIGH] XSS payload is not randomized** — `GenerateAttackString()` computes a random
    prefix then overwrites it with literal `8080`; every probe is `<script>alert(8080)</script>`.
    Detector coupling to the `8080` constant is implicit. Src 03. HIGH.
36. **[MED] `collect_type.py` off-by-one** — slices `[1:]` off each match list, dropping one
    legitimate detected value per identifier. Affects the secondary `type_inserts.json` (which
    has no found consumer). Src 04. MEDIUM.
37. **[MED] Destructive XSS-sink read** — `catch_payload()` does read-and-clear on the shared
    global `nums_authzee`; any path that polls without processing loses sink hits (no
    backpressure). Src 01. HIGH.
38. **[MED] Per-app special-cases scattered, undocumented** — `INPUTS_DETECTION` excludes
    dokuwiki+gitlab; `impresscms` URL override; `stringifyResponseBody` flipped for humhub.
    Adding a 10th app requires finding all these lines. Src 01/04. HIGH.

## What this implies for the milestone

The dominant theme is **assess-and-document with a small fix-tail**: the system's *documented*
contract and its *actual* behavior have diverged badly, and it is not reproducible from a
clean checkout. The cheap, high-value fixes (make the contract true, not aspirational) are:
pin dependencies (Category A), reconcile the docs to reality (B), and de-risk the silent-failure
orchestration + externalize hardcoded env (C/D). Deep code repair (E/F) is larger and should be
scoped explicitly, not smuggled in. This directly seeds `REQUIREMENTS.md` and `ROADMAP.md`.
