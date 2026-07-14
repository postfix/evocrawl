# Subsystem Report: Input-Insertion Detection (`inputs_detection/`)

## 1. Purpose

This subsystem turns "did the crawler's typed-in form values actually get persisted into the target application's MySQL database" into a quantitative feedback signal for the evolutionary crawler's fitness function, and separately produces a manual-analysis artifact counting distinct HTML forms successfully submitted. It works by decoding MySQL binary logs (`mysqlbinlog --base64-output=decode-rows`) taken from the app's DB container, regex-scanning the decoded row data for uniquely-tagged strings the crawler injected into form fields, and writing the matches back out as JSON files that `crawl/evolutionarycrawler.js` polls. A second, decoupled pipeline (`parse.py` + `deduplicate.js`) cross-references those same injected strings against the crawler's per-URL "what did I type into this form" logs to compute the paper's "number of HTML forms submitted" metric. [confidence: HIGH — direct multi-file read, cross-validated with SMTC]

## 2. Entry points

| Mechanism | Command | Confidence |
|---|---|---|
| `screen` daemon, launched by top-level `start_process.sh` (only if `-i 1`) | `cd inputs_detection && screen -dmS pts-insert-observer python3 extract_injected_inputs.py` (start_process.sh:42-45) — runs forever, polling `data/a_flag.json` | HIGH (structural read of start_process.sh) |
| `docker cp` + in-container script, invoked once during setup and again by every extraction cycle | `docker cp docker_log_convert.sh mysql-test:/home` (README.md:129-131, one-time copy); then `c_insert.sh` does `docker exec -it mysql-test bash -c "/home/docker_log_convert.sh"` on every poll cycle | HIGH |
| Crawler-side toggle | `INPUTS_DETECTION=1` env var set in `crawl/Crawler.sh` / `crawl/XSS.sh` before `pm2 start evoCrawler.sh` (Crawler.sh:15,30; XSS.sh:15,30); read in `evolutionarycrawler.js:31` and gated at `evolutionarycrawler.js:1939` (`if(Number(INPUTS_DETECTION)==1 && APPNAME!='dokuwiki' && APPNAME!='gitlab')`) | HIGH (SMTC-confirmed call site + grep-confirmed env wiring) |
| Manual analyst CLI (form-count metric, not part of the automated feedback loop) | `python3 parse.py kanboard` then `node deduplicate.js kanboard` (README's literal text says `node deduplication kanboard` — see §8 drift), run manually after a crawl finishes, from inside `inputs_detection/` | HIGH for the code path; README's literal command is wrong (see §8) |
| Alternate/legacy binlog loop, not wired into `start_process.sh` | `loop_insert.sh <appname>` — a standalone loop that re-derives `data/log.txt` from `/var/lib/mysql2/mysql-bin.0*` and calls `collect_type.py` directly. No caller found anywhere else in the repo; contains a hardcoded literal `'your_sudo_password'` placeholder, strongly suggesting it's a manually-run, per-analyst template rather than an automated entry point | MEDIUM — appears unreferenced from any shell/CLI; could be a manual researcher tool, verify with paper authors |

## 3. Key files

| File | Approx role | Size | Confidence |
|---|---|---|---|
| `extract_injected_inputs.py` | Long-running poll loop: watches `data/a_flag.json`, on 'waiting' triggers `c_insert.sh` (binlog dump + copy), then regex-scans `data/log.txt` for app-tagged tokens (`s\<app2>` / `e\<app2>` + digits) and writes `data/a_insertions.json`. **This is the primary automated feedback producer.** | 2.7KB / 86 lines | HIGH (SMTC structural + full read) |
| `c_insert.sh` | Glue script run by `extract_injected_inputs.py` via `os.system('sh c_insert.sh')`: `docker exec`s `docker_log_convert.sh` inside the `mysql-test` container, then `docker cp`s the resulting `log.txt` out to `inputs_detection/data/` | 342B / 9 lines (mostly commented-out dokuwiki-specific lines) | HIGH |
| `docker_log_convert.sh` | The script actually copied into the MySQL container (`docker cp ... mysql-test:/home`). Runs `mysqlbinlog` on the newest `/var/lib/mysql/mysql-bin.0*` file, writes `/home/data/log.txt` **inside the container** | 136B / 2 lines | HIGH |
| `collect_type.py` | One-shot classifier (CLI: `python3 collect_type.py <folder> <appname>`): parses `data/log.txt`'s `mysqlbinlog` output for `### INSERT INTO \`table\`` / `@N=value` lines, and for every row containing an already-known injected value, records which column ordinal (`@N`) received it, into `data/a_type_inserts.json` grouped by table name | 2.7KB / 103 lines | HIGH (SMTC structural) |
| `parse.py` | One-shot (CLI: `python3 parse.py <appname>`): cross-references `../data/<app>/a_sim_form_texts.json` / `a_ev_form_texts.json` (per-form-URL typed-text logs written by the crawler) against `data/a_insertions.json`, and for every form URL where a ≥6-char injected string also appears in the typed texts, records the URL as a "successful submission". Writes `data/<app>/a_sXX.json`, `a_eXX.json`, and `data/<app>/all_<app>.json` | 1.7KB / 52 lines | HIGH |
| `deduplicate.js` | One-shot (CLI: `node deduplicate.js <appname>`): loads `data/<app>/all_<app>.json` (from `parse.py`) and `randoms.json`, strips per-app random/CSRF query params, numeric path segments, and app-mode-prefix tokens (`s<a2>`/`e<a2>`) from each URL, replacing them with a fixed placeholder, then dedupes into `data/<app>/de_<app>.json` — the reported "number of HTML forms" | 3.6KB / 99 lines | HIGH |
| `loop_insert.sh` | Standalone alternate driver: loops over `/var/lib/mysql2/mysql-bin.0*` (note: different path/container assumption than `docker_log_convert.sh`'s `/var/lib/mysql`), uses `sudo -S` with a **hardcoded placeholder password**, and directly invokes `collect_type.py`. No other file in the repo references it | 401B / 10 lines | MEDIUM (unreferenced — could be dead, template, or manual tool; see landmines) |
| `randoms.json` | Static per-app dictionary of known CSRF/session/random parameter names (e.g. `wordpress._wpnonce`, `kanboard.csrf_token`) consumed only by `deduplicate.js`'s `replaceRandom()` to normalize URLs before dedup | 681B / 35 lines | HIGH |

## 4. Public surface / exports

None of these files are `require()`'d/`import`'d as libraries by other subsystems — every cross-subsystem interaction happens through **files on disk**, not function calls or module exports. SMTC confirms `extract_injected_inputs.py`, `collect_type.py`, `parse.py`, `deduplicate.js` have no external JS/Python callers (structural — 0 references found outside their own file), consistent with them being standalone CLI scripts, not libraries. [confidence: HIGH — SMTC structural absence of references]

The only real "exported surface" is the **JSON file contract** other subsystems consume:
- `data/a_flag.json` — `{status: 'waiting'|'done'}` handshake flag, read/written by both `extract_injected_inputs.py` (Python) and `crawl/evolutionarycrawler.js::waitForInputExtractor` (JS) via `utils.loadLogFile`/`logObject` (SMTC-confirmed: `waitForInputExtractor` defined `crawl/evolutionarycrawler.js:677`, 2 references). [HIGH]
- `data/a_insertions.json` — `{"s<app2>": [...], "e<app2>": [...]}` dict of confirmed-inserted tokens, read by `crawl/evolutionarycrawler.js::analyze_seq_population` (line 1786) and by `collect_type.py`/`parse.py`. [HIGH]
- `data/<app>/all_<app>.json`, `data/<app>/de_<app>.json` — form-URL analysis artifacts consumed only manually per README (no programmatic consumer found in-repo). [MEDIUM — absence-of-reference is not proof, but grep across `experiments/` and `crawl/` found nothing]

## 5. Data flow

```
[MySQL 5.7 container "mysql-test", --log-bin enabled]
   writes binlog files to /var/lib/mysql/mysql-bin.0*  (README.md:8-11)
        |
        v
[c_insert.sh, run by extract_injected_inputs.py via os.system]
   docker exec mysql-test  ->  docker_log_convert.sh (COPIED into container at /home)
        `mysqlbinlog --base64-output=decode-rows --verbose <latest binlog> > /home/data/log.txt`  (inside container)
        |
        v
   docker cp mysql-test:/home/data/log.txt  ->  inputs_detection/data/log.txt   (host)
        |
        v
[extract_injected_inputs.py :: process_file()]
   regex-scans data/log.txt for lowercase substrings "s<app2>"/"e<app2>" + trailing digits
   (these tokens are the crawler's own injected fuzz strings, see below)
   merges into data/a_insertions.json = {"skan": [...], "ekan": [...], ...}
        |
        v  (crawler side, polling)
[crawl/evolutionarycrawler.js :: waitForInputExtractor(t)]
   flips data/a_flag.json status to 'waiting' (triggers next extraction cycle), waits up to 10s for 'done'
[crawl/evolutionarycrawler.js :: analyze_seq_population(t, new_seq_population, ...)]
   reads data/a_insertions.json['e'+APPNAME[0]+APPNAME[1]]
   for each candidate mutation sequence, if its typed_texts matches an inserted token:
       fs += SEQ_REWARD_INSERT (20)  and  fs += SEQ_REWARD_FORM (80)   <- fitness bump feeds GA selection
   (evolutionarycrawler.js:1785-1817; gated by INPUTS_DETECTION==1 at line 1939)
```

**Where the injected tokens originate** (closes the loop): `utils-evo/utils.js::GenerateTypeString(elementattr, elementtag, cm, xss_mode, appname)` (utils.js:12) builds `fuzz_string = cm[0] + appname[0] + appname[1] + <6-digit timestamp suffix>` — e.g. for Kanboard + evolutionary crawler, `"eka482913"`. This is what testcafe types into form fields (`evolutionarycrawler.js:1234`, `simplecrawler.js:586`). `extract_injected_inputs.py`'s `appname` list (`["wordpress","drupal","kanboard","humhub","hotcrp","phpbb","opencart","dokuwiki","impresscms"]`) and its `"s"+app[0:2]` / `"e"+app[0:2]` prefixes are the exact same construction, so a match in the decoded binlog row proves the crawler's own typed value reached the DB. [confidence: HIGH — cross-file read + SMTC-confirmed `GenerateTypeString` callers (4 caller chains)]

**Secondary pipeline ("number of HTML forms" metric, README §Collect Number of HTML forms):**
```
crawl/{simplecrawler,evolutionarycrawler}.js write data/<app>/{sim,ev}_form_texts.json
  (prefixed "a_" by USER_MODE, i.e. data/<app>/a_sim_form_texts.json / a_ev_form_texts.json)
        |
        v
[parse.py <app>]  (run manually, from inputs_detection/)
   loads ../data/<app>/a_sim_form_texts.json, a_ev_form_texts.json, data/a_insertions.json
   for each form URL, checks if any injected token (>=6 chars) appears among the texts typed at that URL
   writes data/<app>/a_s<app2>.json, a_e<app2>.json, and data/<app>/all_<app>.json (union of URLs)
        |
        v
[deduplicate.js <app>]  (run manually: `node deduplicate.js <app>`)
   loads data/<app>/all_<app>.json + randoms.json
   strips per-app CSRF/random query params, numeric path segments, and s/e-app-prefix tokens from each URL
   dedupes  ->  data/<app>/de_<app>.json   <- the reported "number of HTML forms submitted"
```
[confidence: HIGH for the mechanics, MEDIUM for "who reads de_<app>.json afterwards" — appears to be a terminal, human-read artifact for the paper's tables, no programmatic consumer found]

**`collect_type.py`'s output** (`data/a_type_inserts.json`, keyed by DB table name -> list of column ordinals that received a confirmed injected value) has **no consumer found anywhere in the repo** — it looks like a secondary/exploratory classification (e.g., "which columns across which tables did the crawler manage to write to") that was either used ad-hoc for the paper's analysis or is unused. [confidence: LOW-MEDIUM — absence of reference is not proof; flag for verification]

## 6. External dependencies

- **`mysqlbinlog`** (MySQL client tools, matching the `mysql:5.7-debian` server image per README.md:11) — invoked with `--base64-output=decode-rows --verbose`; this is the single load-bearing external binary for the entire subsystem.
- **Docker CLI** (`docker exec`, `docker cp`) — used to reach into the `mysql-test` container; no docker SDK, just shell-outs.
- **`sudo`** — only in `loop_insert.sh`, with a literal placeholder password baked in (`echo 'your_sudo_password' | sudo -S ...`) — a security landmine (see §7).
- **`screen`** — used by the parent `start_process.sh` to daemonize `extract_injected_inputs.py`; not invoked from inside `inputs_detection/` itself.
- Python: **stdlib only** (`re`, `os`, `sys`, `json`, `time`) — no `requirements.txt` in this directory; no pip packages.
- Node: **stdlib only** (`fs`) for `deduplicate.js` — no local `package.json`; relies on nothing from the repo-root `node_modules`.
- No Kafka/pm2 dependency inside `inputs_detection/` itself — those are consumed only by `crawl/` on the other side of the JSON-file handoff.
[confidence: HIGH — directory listing confirmed no local manifest files; import statements read directly]

## 7. Landmines & undocumented invariants

1. **Container/path mismatch between `docker_log_convert.sh` and `loop_insert.sh`.** `docker_log_convert.sh` (the one actually deployed per README) reads `/var/lib/mysql/mysql-bin.0*` inside container `mysql-test`. `loop_insert.sh` reads host path `/var/lib/mysql2/mysql-bin.0*` (a `2` suffix, different mount) and never references `mysql-test`. These are inconsistent conventions for the "same" binlog location — a maintainer following one script's convention will break the other. [MEDIUM — direct read, cause unclear without author]
2. **`/home/data/` must pre-exist inside the `mysql-test` container** before `docker_log_convert.sh` can redirect its `mysqlbinlog` output there (`> /home/data/log.txt`) — the README's setup steps (README.md:128-132) only `mkdir data/` on the **host** side (`inputs_detection/data/`), never create `/home/data` inside the container. Bash `>` redirection does not create missing parent directories, so first run silently fails unless the analyst has separately created `/home/data` in the container. [MEDIUM — inferred from bash redirection semantics + README completeness check]
3. **Detection tokens are only 3-character prefixes (`s`/`e` + 2 app-name letters) matched anywhere, case-insensitively, in the decoded binlog text**, e.g. `"eka"` for Kanboard-evolutionary. Given the diversity of natural-language column content that could land in a CMS/forum/wiki database, this has a real risk of false-positive matches on unrelated substrings that happen to contain e.g. `"eho"` (hotcrp-evo) or `"eop"` (opencart-evo) followed by digits, inflating the fitness reward with spurious "insertion detected" signals. No sanitization/anchoring (e.g. word boundaries) is applied. [MEDIUM — derived from reading `process_line()`'s regex logic in both `extract_injected_inputs.py` and `collect_type.py`]
4. **`collect_type.py` silently drops the first ever match per identifier**: `inserted_inputs += successful_injections[search_load_sim][1:]` (collect_type.py:53-54) slices off index `0` of each app-mode's match list before using it to classify column types. Since the list is built by simple `.append()` with no sentinel/placeholder first element, this discards one legitimately-detected inserted value per run for no apparent reason — looks like an off-by-one bug. Only affects the secondary `type_inserts.json` classification, not the primary crawler feedback path (`evolutionarycrawler.js` uses the full un-sliced list). [MEDIUM — direct code read, behavior confirmed, intent unconfirmed]
5. **Hardcoded plaintext sudo password placeholder** in `loop_insert.sh:8` (`echo 'your_sudo_password' | sudo -S ...`) — a literal template string, not sanitized/parameterized; if run as-is it will fail auth, and if a real password is ever pasted in and the file committed, it's a credential leak. [HIGH — literal text confirmed]
6. **Hardcoded app roster** — the 9 supported app names (`wordpress, drupal, kanboard, humhub, hotcrp, phpbb, opencart, dokuwiki, impresscms`) are duplicated verbatim as a literal list in *both* `extract_injected_inputs.py` and `collect_type.py`; adding a 10th benchmarked app requires editing both files (README's `[benchmark_name]` in `experiments/README.md` implies broader extensibility than the code actually supports without a source edit) — and by extension `randoms.json` needs a matching entry too or `deduplicate.js`'s `replaceRandom()` will throw on `random_names[appname]` being `undefined`. [HIGH — literal duplication confirmed by direct read of both files + `randoms.json`]
7. **`INPUTS_DETECTION` explicitly excludes `dokuwiki` and `gitlab`** (`evolutionarycrawler.js:1939`) — consistent with dokuwiki using flat-file storage and gitlab likely using Postgres, not MySQL, matching the README's claim that only MySQL binlogs are supported — but this exclusion list is a silent hardcoded special-case, not configuration; adding a non-MySQL app requires another source edit at this exact line. [HIGH]
8. **Blocking `os.system('sh c_insert.sh')` inside the poll loop** (`extract_injected_inputs.py:78`) means every extraction cycle synchronously waits on `docker exec` + `docker cp` (network/container I/O) before the crawler's 10-second poll window (`waitForInputExtractor`, 1s × 10 retries) can see `status=='done'`; if the docker roundtrip is slow the crawler simply times out and proceeds with `inserted_inputs==false` treated the same as "no feedback" (`analyze_seq_population` returns the un-mutated `new_seq_population` early) — a silent degrade-to-no-signal rather than an error. [MEDIUM — timing inferred from code structure, not empirically measured]
9. **Global unbounded-growth state**: `successful_injections` is loaded from and merged back into `data/a_insertions.json` every cycle forever (`extract_injected_inputs.py` runs in an infinite `while(1)` per README's explicit note that "the process will not stop until manual interruption") — the per-app token lists only grow, never pruned/rotated, for the lifetime of a (potentially 24-hour, per `monit.py`) run. [LOW-MEDIUM — inferred from loop structure; not measured for actual growth rate]
10. **Ordering/handshake invariant**: `data/a_flag.json` must be manually deleted/reset (or first-run-created fresh) — `extract_injected_inputs.py` unconditionally writes a fresh `{'status':'waiting'}` at startup (line 68-70 area) which will immediately race with a concurrently-running crawler that may be mid-poll expecting `'done'`; the two processes must be started with the observer first for the invariant "extractor sets waiting, crawler flips it back to waiting, crawler waits for done" to hold — `start_process.sh` does start the observer with a `sleep 15` before continuing (start_process.sh:39-45), but nothing enforces the crawler doesn't start before that sleep completes if launched out of band. [MEDIUM — inferred from control-flow read across two files/processes]
11. **`DST_FOLDER` in `deduplicate.js:5` is computed but never used** — dead local, harmless but signals the code wasn't fully cleaned up (there may once have been a per-app "de_forms/" output subfolder that got flattened to a single `de_<app>.json` file). [HIGH — grep-confirmed zero further uses]

## 8. Doc-vs-reality drift

1. **README's `node deduplication kanboard` command does not match any file** — the actual file is `deduplicate.js`; there is no file named `deduplication` (with or without extension) anywhere in `inputs_detection/`. Running the README's literal command fails with `MODULE_NOT_FOUND` / "Cannot find module". The correct invocation is `node deduplicate.js kanboard`. This appears in **three places**: `README.md:175`, `experiments/README.md:87`, `experiments/README copy.md:42` — consistently wrong, so it's a repo-wide doc bug, not a one-off typo. [HIGH — direct comparison of README text vs. actual filename via glob]
2. **`experiments/README.md`'s invocation of `extract_injected_inputs.py [your_directory_for_storing_binary_logs]`** (experiments/README.md:47-48) implies the script takes a positional folder argument, but the current `extract_injected_inputs.py` hardcodes `folder_name = 'data'` (a literal, not `sys.argv`) — the script never reads `sys.argv[1]` at all (unlike `collect_type.py`, which does take `sys.argv[1]`/`sys.argv[2]`). Passing an argument on the CLI is silently ignored. [HIGH — direct read of both README and script]
3. **README's claim that "the current `inputs_detection/extract_injected_inputs.py` only supports mysql binary logs"** (README.md:123) is accurate and matches the code (hardcoded `mysqlbinlog` invocation, MySQL-specific `### INSERT INTO` line parsing in `collect_type.py`) — this one is **not** drift, listed here for completeness since it's the framing claim the investigation was asked to verify. [HIGH]
4. **README never mentions `collect_type.py` or `loop_insert.sh` at all** — the documented workflow (README.md:122-178) only walks through `extract_injected_inputs.py` (automated feedback) and `parse.py`/`deduplicate.js` (manual form-count metric); `collect_type.py`'s `data/a_type_inserts.json` output and `loop_insert.sh`'s alternate binlog loop are undocumented entirely. Combined with finding no consumer for `type_inserts.json` (§5), this suggests these two files may be a leftover/parallel experimental path not part of the paper's documented pipeline. [MEDIUM — absence in README confirmed by full-text read; can't confirm intent without author]

## 9. Open questions

1. **Who/what consumes `data/a_type_inserts.json` (from `collect_type.py`)?** No reference found anywhere in the repo (grepped `experiments/`, `crawl/`, root). Could be: (a) dead/experimental, (b) read manually by the researchers for a paper table not captured in any script, (c) fed into an external/offline analysis notebook not in this repo. **Who could answer**: the paper authors, or a copy of the actual analysis scripts used for the paper's tables (not present in this artifact repo).
2. **Is `loop_insert.sh` ever actually invoked**, and by whom/what, given the `/var/lib/mysql2` path mismatch with the documented `mysql-test`/`/var/lib/mysql` setup? Possibly a legacy script from an earlier experiment configuration (e.g., before `docker_log_convert.sh` existed) that predates the documented in-container approach. **Who could answer**: git blame / commit history (not inspected — out of scope per read-only mapping instructions), or the original authors.
3. **Empirical false-positive rate of the 3-character token-matching heuristic (landmine #3)** — could only be assessed by actually running the pipeline against a live binlog, which is out of scope for this read-only assessment. **Who could answer**: running the system end-to-end against a seeded database, or the paper's own validation methodology (if documented outside this repo).
4. **Whether `/home/data/` is pre-created some other way** (e.g. baked into the `mysql:5.7-debian` image, or created by an undocumented manual step) that the README omits (landmine #2) — could not verify without actually building/running the Docker setup, which is disallowed under the read-only constraint. **Who could answer**: running the actual `docker run`/`docker exec` sequence, or the paper authors.

**Confidence summary**: Overall **HIGH-MEDIUM** — the core feedback mechanism (binlog -> token match -> `a_insertions.json` -> crawler fitness reward) is grounded in direct multi-file reads cross-validated by SMTC structural lookups (`GenerateTypeString`, `waitForInputExtractor`, `process_file` all resolved at Structural/Decision tier with confirmed caller counts); the secondary form-count pipeline (`parse.py`/`deduplicate.js`) and the doc-drift findings are equally well-grounded (direct text comparison). The main residual uncertainty is around `collect_type.py`/`type_inserts.json`'s actual consumer and `loop_insert.sh`'s live-usage status, both tagged LOW-MEDIUM and listed as open questions rather than as