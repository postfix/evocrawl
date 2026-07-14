# 05 — Top-Level Orchestration & README

## 1. Purpose

This subsystem is the **operator-facing control plane**: a set of Bash/PowerShell launchers, one Python watchdog, and the project README that together (a) boot Kafka (ZooKeeper + broker) in detached `screen` sessions, (b) launch the Node/TestCafe crawler processes (`simCrawler`, `evoCrawler`, replayer/`nav`, `coordinator`) under `pm2`, (c) supervise them for a hardcoded ~24h window via `crawl/monit.py`, and (d) optionally launch the MySQL-binlog input-insertion observer. It is the only documented way (`README.md`) to run an EvoCrawl experiment end-to-end; a parallel, **undocumented** family of single-shot test/debug drivers (`cotest.sh`, `simtest.sh`, `eventTest.sh`, `evoToTest.sh`, `token_test.sh`, `privacy_test.sh`, `mac_*`, `*.ps1`) exists alongside it for manual, non-pm2, non-Kafka-supervised runs of individual crawler modules. Confidence: HIGH (direct read of every file in scope).

## 2. Entry points

| Entry point | How invoked | Confidence |
|---|---|---|
| `./start_process.sh -i [0\|1] -a APPNAME -m [Crawler\|XSS\|IDOR] -s [0\|1]` | **The** documented entrypoint (README "Start the Experiments"). User runs it from repo root after all manual setup steps. | HIGH |
| `./start_kafka` | Manual, **undocumented** (no README reference). Bootstraps ZooKeeper+broker only; duplicates the `-s 1` branch of `start_process.sh` almost verbatim. | HIGH (grounded read); usage context inferred — LOW on *when* a maintainer would run it standalone |
| `crawl/start_monitor.sh $1` | Manual, **undocumented**. `screen -dmS pts-starter python3 monit.py $1` — passes one **positional** arg. | HIGH read; **appears broken** against current `monit.py` (see §7) — unclear if ever called from elsewhere; no JS/shell caller found via grep. Treat as "unreferenced, not proven dead." |
| `python3 process_verify.py APPNAME` | Manual, **undocumented** health check. Prints whether `data/APPNAME/a_scconfig.json` exists (written only by `simplecrawler.js`/`event_checker.js`). | HIGH |
| `cotest.sh APPNAME` / `mac_cotest.sh APPNAME` | Manual single-shot run of `crawl/coordinator.js` via TestCafe, no pm2/no monit. **Not mentioned in README.** | HIGH |
| `simtest.sh APPNAME` / `mac_simtest.sh APPNAME` / `privacy_test.sh APPNAME` | Manual single-shot runs of `crawl/simplecrawler.js`, differing MODE/KAFKA/headless settings per file (see table in §7). **Not mentioned in README.** | HIGH |
| `eventTest.sh APPNAME` | Manual single-shot run of `crawl/event_checker.js` (MODE=3). **Not mentioned in README.** | HIGH |
| `evoToTest.sh APPNAME` | Manual single-shot run of `crawl/evolutionarycrawler.js` (no pm2). **Not mentioned in README.** | HIGH |
| `token_test.sh APPNAME` | Manual single-shot run of `crawl/token_capture.js` (cookie/token capture, non-headless). **Not mentioned in README.** | HIGH |
| `evoCrawler.ps1` / `simCrawler.ps1` | Windows/PowerShell equivalents; interactively `Read-Host`-prompt for `APPNAME`, run TestCafe directly (no pm2, no Kafka, no monit). **Not mentioned in README at all.** | HIGH |
| `crawl/Crawler.sh` / `crawl/XSS.sh` / `crawl/IDOR.sh` `APPNAME` | Not run directly by the user — invoked indirectly via `os.system("./" + MODE + ".sh " + APPNAME)` inside `monit.py`, which itself is launched by `start_process.sh`. | HIGH (traced via monit.py source) |
| `inputs_detection/extract_injected_inputs.py` | `screen`-launched by `start_process.sh` only when `-i 1`. Runs an infinite polling loop against `data/log.txt`; shells out to `c_insert.sh`. | HIGH |

## 3. Key files

| File | Approx role | Size | Confidence |
|---|---|---|---|
| `start_process.sh` | **Main entrypoint.** Parses `-i/-a/-m/-s`; optionally restarts Kafka; launches `monit.py` and (optionally) the insertion observer, both in detached `screen` sessions. | 1.5KB / 46 lines | HIGH |
| `crawl/monit.py` | 24h watchdog: runs the mode shell script (`Crawler.sh`/`XSS.sh`/`IDOR.sh`) via `os.system`, then polls `pqueue.json`/`queue.json` every 10 min for 143 iterations (~23.8h), restarting hung pm2 processes, then stops both pm2 processes and marks cache files `"finished"`. | 3.4KB / 105 lines | HIGH |
| `crawl/Crawler.sh`, `crawl/XSS.sh`, `crawl/IDOR.sh` | Per-mode launchers. Wipe `data/$APPNAME`, recreate subfolders, `pm2 start simCrawler.sh --name aSC_$1` then (after a sleep) `pm2 start evoCrawler.sh --name aEC2_$1` (IDOR also starts two `nav.sh` replayer processes `bSC_$1`/`bEC_$1`). Each hardcodes its own `MODE=`/`REPLAY=`/`INPUTS_DETECTION=` env values. | 1.2–1.6KB each | HIGH |
| `crawl/simCrawler.sh`, `crawl/evoCrawler.sh`, `crawl/coordinator.sh`, `crawl/nav.sh`, `crawl/cus_nav.sh` | Thin one-line wrappers: `node ../node_modules/testcafe/bin/testcafe.js 'chrome --headless' <script.js> -e -u ...`. These are the actual pm2 process bodies (pm2 runs the `.sh`, which runs `testcafe`, which runs the `.js`). | 130–330B each | HIGH |
| `start_kafka` | Standalone ZooKeeper+broker bootstrap via `screen`. Duplicate of `start_process.sh`'s `-s 1` branch (minus the `pts-*` teardown loop). Undocumented. | 209B | HIGH |
| `crawl/start_monitor.sh` | 1-line alternate `monit.py` launcher, positional-arg calling convention incompatible with `monit.py`'s current `argparse` (`--APP`/`--MODE`). Likely dead/bit-rotted. | 43B | HIGH |
| `process_verify.py` | Standalone health-check CLI: `python3 process_verify.py APPNAME` → checks `data/APPNAME/a_scconfig.json`. | 476B | HIGH |
| `cotest.sh` / `mac_cotest.sh` | Manual coordinator-only runs (differ in `ENABLE_KAFKA` and global-vs-local testcafe binary — see §7). | ~450–490B | HIGH |
| `simtest.sh` / `mac_simtest.sh` / `privacy_test.sh` | Manual simplecrawler-only runs, each with **different** `MODE`/`REPLAY`/headless flags — not simple OS ports of each other (see §7). | ~490–540B | HIGH |
| `eventTest.sh` | Manual `event_checker.js` run, MODE=3, targets `data/$1_bw/` (different data-folder naming than every other driver). | 493B | HIGH |
| `evoToTest.sh` | Manual `evolutionarycrawler.js` run; `NODE_OPTIONS="--max-old-space-size=5121"` (off-by-one vs the `5120` used everywhere else — likely copy/paste typo). | 657B | HIGH |
| `token_test.sh` | Manual `token_capture.js` (cookie/token harvesting) run, non-headless, `INDEPENDENT=1`. | 434B | HIGH |
| `evoCrawler.ps1` / `simCrawler.ps1` | Windows manual single-process runs. No pm2, no Kafka orchestration, no `NODE_OPTIONS` memory bump, aggressive low timeouts (`--ajax-request-timeout 500 --selector-timeout 100` in `evoCrawler.ps1` vs 4000/2000 elsewhere). | ~520B each | HIGH |
| `README.md` | Root setup/run doc: DB/binlog setup, Kanboard example app, npm/system deps, `login_information.json` config, `start_process.sh` usage, coverage collection, form-count collection. | 8.1KB | HIGH |
| `experiments/README.md`, `experiments/README copy.md` | Near-duplicate/templated variants of the root README's DB+benchmark setup, with their own drift from both the root README and each other (see §8). `README copy.md` looks like a leftover parameterized draft of `README.md`. | 5.2KB / 2.6KB | MEDIUM (content compared; provenance/purpose of the duplicate is inferred) |
| `.gitignore` | Excludes `data`, `kafka*`, `node_modules`, `package*` (incl. `package.json` itself, `package-lock.json`), `cookies*`, `*.tar.gz`, `vendor*`, `composer*`, `cov/*`, `buffers/*`, `screenlog*`. | 127B | HIGH |
| `LICENSE` | MIT, copyright "DLgroup" 2024. | 1.0KB | HIGH |
| `testcafe-current.tgz` | Vendored custom TestCafe build. `package/package.json` inside confirms **base version 1.13.0** (`engines.node >=10.0.0`), forked from DevExpress/testcafe with no visible EvoCrawl-specific patch notes/changelog in the tarball. | 1.1MB | HIGH (extracted and read the embedded `package.json`) |
| `inputs_detection/docker_log_convert.sh`, `loop_insert.sh`, `c_insert.sh` | Referenced from the root README's Input-Insertion-Detection section; wired to `extract_injected_inputs.py` (started by `start_process.sh -i 1`). Full internals owned by the inputs_detection subsystem report; only wiring covered here. | 130–400B each | HIGH (wiring only) |

## 4. Public surface / exports

This subsystem exports **no importable JS/Python API** — it is pure process orchestration. Its "public surface" is:
- **CLI surface**: `start_process.sh -i -a -m -s [-h]` (getopts-based, no long options).
- **pm2 process names it creates** (consumed by `pm2 monit`/`pm2 ls`/`pm2 stop` and by `monit.py`'s restart logic): `aSC_$APPNAME`, `aEC2_$APPNAME` (all modes), plus `bSC_$APPNAME`/`bEC_$APPNAME` (IDOR.sh replayers only). SMTC/grep-grounded: `crawl/monit.py:17-19` builds `SC_process = "aSC_" + APPNAME`, `EC_process = "aEC2_" + APPNAME` and later issues `pm2 restart <name>` / `pm2 stop <name>` against exactly these names — HIGH confidence.
- **`screen` session names** other tooling/operators must know to interact with: `pts-zookeeper`, `pts-broker`, `pts-monit-$webapp`, `pts-insert-observer` (from `start_process.sh`) — HIGH confidence, read directly.
- **Kafka broker address `0.0.0.0:9092`**, hardcoded identically in `crawl/coordinator.js`, `crawl/event_checker.js`, `crawl/evolutionarycrawler.js`, `crawl/simplecrawler.js` (grep-confirmed, 4 occurrences) — this is the de-facto contract between orchestration (which starts the broker) and the crawler JS (which connects to it); there is no central config file for this address.
- **Data-folder contract**: `DATA_FOLDER=$PWD/../data/$APPNAME/` (or `data/$APPNAME/` from repo root in the manual drivers) is the interface between orchestration and every crawler/replay/inputs_detection component — all downstream state (`a_scconfig.json`, `pqueue.json`, `queue.json`, `next_gen.json`, `ev_crawler_cache.json`, `sim_crawler_cache.json`, etc.) is addressed relative to it.

## 5. Data flow

```
README manual steps ─┐
                      ├─▶ docker mysql-test (binlog on) ─▶ /var/lib/mysql/mysql-bin.0*
                      ├─▶ docker kanboard_ins (app under test)
                      └─▶ login_information.json (creds, selectors) [utils-evo/, owned elsewhere]

./start_process.sh -i I -a APP -m MODE -s S
  │
  ├─[S=1]─▶ screen pts-zookeeper / pts-broker  (kafka_2.13-2.8.1/bin/*.sh)
  │            wipes /tmp/kafka-logs/*, kills ALL "pts*" screens first (see §7 landmine)
  │
  ├────────▶ screen pts-monit-APP: `python3 crawl/monit.py --APP APP --MODE MODE`
  │            │
  │            ├─▶ os.system("./MODE.sh APP")   # Crawler.sh | XSS.sh | IDOR.sh
  │            │      rm -rf data/APP ; mkdir data/APP/{sim_log,ev_log,sim_set,ev_set,...}
  │            │      pm2 start simCrawler.sh --name aSC_APP   (env: DATA_FOLDER, MODE, REPLAY, ENABLE_KAFKA=1, ...)
  │            │      pm2 start evoCrawler.sh  --name aEC2_APP (env: ..., INPUTS_DETECTION, TRACK_DEPENDENCY)
  │            │      [IDOR only] pm2 start nav.sh --name bSC_APP / bEC_APP  (replayers)
  │            │        └─▶ node testcafe.js crawl/simplecrawler.js|evolutionarycrawler.js|../replay/replayer.js
  │            │              reads/writes data/APP/{a_*.json, sim.log, sim_responses/, ev_responses/,...}
  │            │              if ENABLE_KAFKA: connects Kafka client to 0.0.0.0:9092, produces to
  │            │                KAFKA_PAGETOPIC / KAFKA_ALLTOPIC / 'triad-topic' (vuln findings)
  │            └─▶ every 10 min for ~23.8h: reads data/APP/pqueue.json + queue.json + next_gen.json,
  │                   `pm2 restart aEC2_APP` / `aSC_APP` if hung, then on timeout:
  │                   `pm2 stop aEC2_APP` / `aSC_APP`, marks ev/sim_crawler_cache.json stat="finished"
  │
  └─[I=1]──▶ screen pts-insert-observer: `python3 inputs_detection/extract_injected_inputs.py`
               loop: waits on data/flag.json status=="waiting" → `sh c_insert.sh`
               (docker exec mysql-test .../docker_log_convert.sh → mysqlbinlog decode → data/log.txt)
               → parses data/log.txt for per-app insertion markers → writes data/insertions.json
```

Operator-facing outputs: `data/$APPNAME/*` (crawler state/logs/found-vulnerability JSON, e.g. `sc_vulnerable.json`, `ev_vulnerable.json`), `pm2 logs`/`pm2 monit`, and (if `-i 1`) `inputs_detection/data/insertions.json`. Confidence: HIGH — traced through direct reads of every script named above; the crawler-internal write targets (`sc_vulnerable.json` etc.) are grep-confirmed inside `simplecrawler.js`/`evolutionarycrawler.js` but their full internal logic is out of scope (non-goal).

## 6. External dependencies

| Dependency | README-stated version | Vendored in repo? | Pinned anywhere in repo? | Confidence |
|---|---|---|---|---|
| Node.js | "latest stable" via `npm install -g n; n stable` | No | **No** — `n stable` is a moving target, not a pinned version | HIGH (README read verbatim) |
| npm | unversioned (`apt install npm`) | No | No | HIGH |
| pm2 | unversioned (`npm install pm2`) | No | No — and **no `package.json` exists in the repo at all** (see §7) | HIGH |
| difflib (npm pkg, used by `evolutionarycrawler.js`/`simplecrawler.js`/`replay/*.js`/`utils-evo/utils.js`) | unversioned | No | No | HIGH (grep-confirmed 6 call sites) |
| jsdom | `19.0.0` (pinned in README prose only) | No | No (no lockfile/manifest) | HIGH |
| rrweb | `2.0.0-alpha.1` (pre-release, pinned in README prose only) | No | No | HIGH |
| testcafe (custom fork) | "testcafe-current.tgz" | **Yes**, 1.1MB, base version confirmed **1.13.0** via embedded `package.json` | Effectively pinned by vendoring, but no changelog of what was patched | HIGH |
| kafkajs | `1.14.0` (pinned in README prose only) | No | No | HIGH |
| OpenJDK | `8` (`openjdk-8-jre`) | No | N/A (system pkg) | HIGH |
| Apache Kafka | `kafka_2.13-2.8.1` | **No** — `.gitignore` explicitly excludes `kafka*`; README gives the extraction command (`tar -xzf kafka_2.13-2.8.1.tgz`) but **no download URL/source** | HIGH |
| MySQL | `5.7` via `mysql:5.7-debian` docker image | No (external docker pull) | Pinned in docker run command | HIGH |
| `screen` | **Not mentioned anywhere in README's dependency list**, but required by `start_process.sh`, `start_kafka`, `crawl/start_monitor.sh`, and (indirectly) the `-i 1` observer | N/A | Missing prerequisite entirely | HIGH (grep-confirmed 6 `screen -dmS` call sites; README dependency section read in full, zero hits for "screen") |
| `docker` | implied throughout (MySQL, Kanboard) but never listed as an explicit "install docker" step | N/A | Assumed pre-installed | MEDIUM |
| `sudo` + a plaintext password | `inputs_detection/c_insert.sh` hardcodes the literal placeholder string `'your_sudo_password'` | N/A | Never filled by the repo — `-i 1` observer flow is non-functional until a maintainer hand-edits this file | HIGH |

**`package.json` / `package-lock.json` do not exist anywhere in the tracked tree** (confirmed via repo-wide glob) and are explicitly listed in `.gitignore` (`package*`). This means **zero machine-checkable dependency pinning exists in the repository** — every version number above lives only as README prose that a human must manually satisfy with individual `npm install` commands. This is the single largest reproducibility risk in the subsystem.

## 7. Landmines & undocumented invariants (prioritized)

1. **No `package.json`/lockfile in the repo at all** (`.gitignore` excludes `package*`). All npm dependency versions (jsdom@19.0.0, rrweb@2.0.0-alpha.1, kafkajs@1.14.0, difflib, pm2) live only in README prose; nothing enforces them. A future `npm install X` with no version pin will silently pull latest and can break `require()` call sites that assume old APIs. **HIGH severity, HIGH confidence.**
2. **`-i`, `-a`, `-m`, `-s` are all optional in `getopts` (no leading `:` / required-flag enforcement) yet the script's logic assumes they're always set.** Omitting `-s` leaves `enable_s` empty, so `if [ $enable_s = 1 ]` degrades to `[ = 1 ]` — a bash syntax error (`unary operator expected`) that is silently swallowed (script has no `set -e`) and just skips the Kafka-restart branch. Omitting `-i` behaves the same way for the insertion-observer branch. **Nothing tells the operator a flag was silently ignored.** HIGH severity, HIGH confidence (read `start_process.sh:1-46` directly).
3. **`-m` is not validated against `{Crawler, XSS, IDOR}`.** It is concatenated verbatim into `"./" + MODE + ".sh " + APPNAME` inside `monit.py` and executed via `os.system`. A typo (`crawler` lowercase, `Xss`, etc.) fails silently inside a detached `screen` session — `monit.py`'s stdout (which nobody is watching) shows a shell "No such file" and the watchdog proceeds to the 24h polling loop against pm2 processes that were never started. HIGH severity, HIGH confidence.
4. **The Kafka-restart branch's teardown is unscoped and will kill unrelated running experiments.** `for session in $(screen -ls | grep pts | cut -d. -f1); do screen -S "${session}" -X quit; done` matches **any** screen session whose name contains `pts`, including `pts-monit-<otherApp>` and `pts-insert-observer` from a concurrently running, unrelated experiment — not just `pts-zookeeper`/`pts-broker`. Running `start_process.sh -s 1` for a second app while a first is mid-run will kill the first app's watchdog. HIGH severity, HIGH confidence (`start_process.sh:24-25`).
5. **The 24h stop is not actually 24h and not configurable via any flag.** `crawl/monit.py:ITERATIONS=143`, loop sleeps 600s per iteration ⇒ 143×600s = 85,800s ≈ **23.83h**, hardcoded as a Python literal with the comment `#set a really large number for bug finding experiments` — implying it was once even larger/unbounded for debugging and never reset to a clean 24h. Changing the run duration requires editing `monit.py` source, not a CLI flag. MEDIUM severity, HIGH confidence.
6. **`-i` (the insertion-detection flag) does NOT gate the crawler's own `INPUTS_DETECTION` behavior.** `-i 1` only starts the separate `extract_injected_inputs.py` screen observer. But `Crawler.sh`/`XSS.sh` hardcode `INPUTS_DETECTION=1` internally regardless of `-i`, while `IDOR.sh` never references `INPUTS_DETECTION`/`INSERT_FOLDER` at all. So `-i 0 -m Crawler` still tells the evoCrawler process to expect input-detection feedback that the (un-started) observer will never produce, and `-m IDOR` can never get insertion feedback no matter what `-i` is set to. HIGH severity, MEDIUM confidence (cross-read of `start_process.sh`, `Crawler.sh`, `XSS.sh`, `IDOR.sh`).
7. **The `-i 1` observer is non-functional out of the box**: `inputs_detection/c_insert.sh` requires `sudo` to read MySQL binlogs and has the literal unfilled placeholder `'your_sudo_password'` hardcoded in the script (`echo 'your_sudo_password' | sudo -S mysqlbinlog ...`). Until a maintainer manually edits this file with a real password, every `-i 1` run's observer silently fails each poll cycle (its `os.system` call errors, but `extract_injected_inputs.py`'s loop has no error handling and just proceeds). HIGH severity, HIGH confidence.
8. **Two inconsistent, hardcoded MySQL binlog paths.** `inputs_detection/docker_log_convert.sh` (the one actually wired through `c_insert.sh` → `extract_injected_inputs.py` → `start_process.sh -i 1`) uses `/var/lib/mysql/mysql-bin.0*`; the sibling, README-unreferenced `inputs_detection/loop_insert.sh` uses `/var/lib/mysql2/mysql-bin.0*`. A maintainer copying from the wrong script will silently find no binlogs. MEDIUM severity, HIGH confidence.
9. **Kafka broker address `0.0.0.0:9092` is hardcoded identically in 4 separate JS files** (`crawl/coordinator.js`, `event_checker.js`, `evolutionarycrawler.js`, `simplecrawler.js`) with no central config or env var override. Relocating the broker (e.g., multi-host setup) requires editing 4 files in lockstep. MEDIUM severity, HIGH confidence.
10. **Relative-path fragility: `cd kafka*/` in both `start_process.sh` and `start_kafka` assumes the Kafka tarball was extracted directly in the repo root**, producing exactly one `kafka*` directory match. The README's `tar -xzf kafka_2.13-2.8.1.tgz` step never states a working directory, and if extracted elsewhere (or if a second `kafka*`-named dir exists), the `cd` silently fails (no `set -e`) and every subsequent relative command in the script runs from the wrong CWD. MEDIUM severity, HIGH confidence.
11. **`pm2` is installed locally (`npm install pm2`, no `-g`) per README, but every mode script invokes bare `pm2 start ...`.** Without either a global install or `node_modules/.bin` on `PATH` (README never says to add it), the bare `pm2` command used throughout `Crawler.sh`/`XSS.sh`/`IDOR.sh`/`test.sh` will not resolve. MEDIUM severity, MEDIUM confidence (inferred from standard npm local-install semantics; not executed).
12. **`crawl/start_monitor.sh` is call-signature-incompatible with the current `monit.py`.** It invokes `python3 monit.py $1` (one positional arg) but `monit.py` now uses `argparse` with only `--APP`/`--MODE` optional flags (`args.APP`/`args.MODE` default to `None` if unset) — a positional `$1` will raise `argparse`'s "unrecognized arguments" and exit before entering the watchdog loop. This script is either dead, or was written against an older `monit.py` signature and never updated. No caller found elsewhere in the repo (grep across `.sh`/`.js`); **cannot rule out an external/manual caller** — flagging as "appears broken/unreferenced," not confirmed dead. HIGH confidence on the incompatibility itself; LOW confidence on whether anyone still invokes it.
13. **The Windows (`.ps1`) path is a structurally different execution model, entirely undocumented.** No pm2, no Kafka orchestration, no `monit.py` supervision/restart-on-hang, no `NODE_OPTIONS` memory bump (every `.sh` driver sets `--max-old-space-size=5120`; neither `.ps1` script does), and much lower TestCafe timeouts in `evoCrawler.ps1` (`--ajax-request-timeout 500 --selector-timeout 100` vs. 4000/2000 used by the Linux equivalent `evoToTest.sh`). A Windows user following only the README has no idea these scripts exist or that they behave so differently. HIGH severity (correctness/usability), HIGH confidence.
14. **The `mac_*` scripts have functionally diverged from their Linux namesakes, not just changed the browser invocation.** `mac_cotest.sh` sets `ENABLE_KAFKA=1` while `cotest.sh` sets `ENABLE_KAFKA=0` (same nominal purpose, different Kafka behavior). `mac_simtest.sh` uses `MODE=5` while `simtest.sh` uses `MODE=1` — and `MODE=5` actually matches `privacy_test.sh`, suggesting `mac_simtest.sh` was repurposed for privacy-testing on a Mac and never renamed. Both `mac_*` scripts call a bare `testcafe` binary (assumes **global** install) whereas the Linux scripts call `node node_modules/testcafe/bin/testcafe.js` (assumes **local** install) — another install-method inconsistency layered on top of the OS split. MEDIUM-HIGH severity for anyone trying to use these as reliable OS ports; HIGH confidence (direct diff of file contents).
15. **`evoToTest.sh` sets `NODE_OPTIONS="--max-old-space-size=5121"`** (5121, not 5120 as in every other driver) — almost certainly a copy/paste typo, functionally harmless (521MB vs 5120MB difference is negligible) but a signal of low script hygiene/no shared config. LOW severity, HIGH confidence (byte-for-byte read).
16. **`eventTest.sh` never creates its target directory tree** (`data/$1_bw/...`), unlike every other driver, and instead only `rm`s two specific files inside it (`a_sim_crawler_cache.json`, `sim.log`) before running. If invoked standalone (not after a prior sim run populated `data/$1_bw`), the `rm` commands fail silently (no `set -e`) and the subsequent TestCafe run may write into a non-existent directory tree. MEDIUM severity, HIGH confidence.
17. **Three orchestration scripts exist with zero README/documentation coverage**: `start_kafka`, `crawl/start_monitor.sh`, `process_verify.py`. Grepped the entire README corpus (`README.md`, `experiments/README.md`, `experiments/README copy.md`) for their filenames — zero matches. A new maintainer following only the docs will never discover these exist. HIGH confidence (exhaustive grep).
18. **The evolutionary-crawler restart-on-hang heuristic in `monit.py` is coverage-blind**: it treats the process as "hung" purely by comparing the *first* element of `pqueue.json`'s `_heap` (URL + generation) to the previous poll, 10 minutes apart. A crawler that is legitimately slow-processing a single URL for >10 minutes will be needlessly `pm2 restart`ed, losing in-memory evolutionary-search state that (per the crawler's own design, out of scope here) may not be fully checkpointed to disk between generations. MEDIUM severity, MEDIUM confidence (monit.py logic read directly; whether evoCrawler.js checkpoints state is out of scope/non-goal, so impact severity is inferred, not confirmed).

## 8. Doc-vs-reality drift

| README claim | Reality | Confidence |
|---|---|---|
| "Install pm2 package: `npm install pm2`" | No `package.json` exists to record this install; every mode script then calls bare `pm2` assuming it's resolvable on `PATH`, which a non-global `npm install pm2` does not guarantee. | HIGH |
| Dependency list (npm/node/pm2/difflib/jsdom/rrweb/testcafe/kafkajs/java/kafka) never mentions `screen`, though 4+ orchestration scripts require it (`screen -dmS`). | Missing prerequisite. | HIGH |
| "Get kafka server: `tar -xzf kafka_2.13-2.8.1.tgz`" | No download URL or source given; the tarball is explicitly `.gitignore`d (`kafka*`) and not vendored — a user must already have obtained it from elsewhere before this command works. | HIGH |
| "`node deduplication kanboard`" (root README, "Collect Number of HTML forms") | The actual file is `inputs_detection/deduplicate.js`, not `deduplication` — the command as written will fail (`Cannot find module 'deduplication'`). | HIGH (file confirmed to exist as `deduplicate.js` via directory listing; command text quoted verbatim from README) |
| `experiments/README.md`: "Command for starting the input insertions detection process: `python3 extract_injected_inputs.py [your_directory_for_storing_binary_logs]`" | `inputs_detection/extract_injected_inputs.py` takes **zero** `sys.argv` arguments — it hardcodes `folder_name = 'data'` and reads/writes `data/log.txt`, `data/flag.json`, `data/insertions.json` unconditionally. Passing a directory argument is silently ignored (no argparse/sys.argv use at all). This also **contradicts** the root `README.md`'s own invocation of the same script (`screen -dmS pts-insert-observer python3 extract_injected_inputs.py`, no argument) — the two README files disagree with each other, and both disagree with the code in different ways. | HIGH (script read in full: no `sys.argv` reference anywhere) |
| Root README's Input-Insertion-Detection section says nothing about `c_insert.sh` requiring `sudo`/a password | `experiments/README.md`'s version of the same section *does* mention it ("the `c_insert.sh` file require sudo privilege... update the sudo password field") — an important operational caveat present in one doc and silently missing from the primary root README that most users will read first. | HIGH |
| README's "Start the Experiments" section presents `start_process.sh` as *the* way to run crawls | The repo also ships 8 shell drivers + 2 PowerShell scripts that bypass `start_process.sh`/pm2/monit entirely for single-module manual runs, none mentioned in any README. These aren't alternate docs for the same flow — several have diverged in `MODE`/`ENABLE_KAFKA`/timeout values from what would be a faithful "quick manual version" of the pm2 flow (see landmines #13–14). | HIGH |
| `experiments/README copy.md` largely duplicates `experiments/README.md`'s DB/coverage sections almost verbatim but organizes them differently (e.g., merges the Kanboard-specific install steps into a generic "Enable Coverage Tracking on Benchmarks" section) and adds a `collect.py`/`target_path` detail absent from both other README files. | Its exact relationship to `experiments/README.md` (superseded draft? parallel doc for a generic-benchmark workflow?) could not be determined from content alone. | MEDIUM |

## 9. Open questions

1. **Is `crawl/start_monitor.sh` truly dead, or does something outside this repo (a CI pipeline, a colleague's local alias, the paper's experiment-automation scripts) still call it with the old positional-arg convention?** SMTC/grep found no in-repo caller. Needs the original authors or any external run-scripts to confirm.
2. **What exactly was patched in the vendored `testcafe-current.tgz` relative to upstream testcafe 1.13.0?** No changelog/diff/patch file is included; only the built `package/` tree was inspected (name/version/deps), not a source diff against the public 1.13.0 release. Answerable only by diffing against the actual upstream 1.13.0 npm tarball, which is out of scope for a read-only repo audit.
3. **Why does `-i` not propagate into `IDOR.sh`'s `INPUTS_DETECTION` env var at all**, while `Crawler.sh`/`XSS.sh` hardcode it to `1` unconditionally? Intentional (IDOR mode doesn't need insertion feedback) or an oversight? Only the original author can say; behavior is unambiguous from the code, intent is not.
4. **Is `experiments/README copy.md` a stale draft that should be deleted, or does it describe a still-relevant generic (non-Kanboard) benchmark workflow that `experiments/README.md` doesn't cover?** Cannot be resolved from content/git-history-free inspection alone (no git log was consulted, per read-only/no-tooling-beyond-listed constraints).
5. **Was the Kafka broker ever intended to be configurable (env var/config file) rather than hardcoded `0.0.0.0:9092` in 4 files?** No config file or env-var read for the broker address was found anywhere in the orchestration or crawler-entry code inspected.
6. **What is the actual intended value of `NODE_OPTIONS` memory limit on Windows**, given the `.ps1` scripts never set it and the README's `export NODE_OPTIONS=...` instruction is bash-only syntax? Would require the original Windows testers to confirm whether this was simply forgotten or memory pressure wasn't an issue on their test machines.

---

**Confidence summary: HIGH overall** — every claim in this report is grounded in a direct, full-content read of the named orchestration scripts, `monit.py`, `process_verify.py`, all three README files, `.gitignore`, `LICENSE`, and the extracted `package.json` inside the vendored `testcafe-current.tgz`; cross-file consistency checks (env-var propagation, filename/script-name matches, grep-confirmed call sites for `screen`, `pm2`, `kafkajs`, `difflib`, `0.0.0.0:9092`) were performed rather than assumed. The few MEDIUM/LOW-tagged items are explicitly flagged inline (mostly: inferred intent behind design choices, and questions only the original authors or an external caller could resolve) — no unverified claim is presented as fact.