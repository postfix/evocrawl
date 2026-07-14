# Subsystem 06: Experiments / Target-App Harness (`experiments/`)

## 1. Purpose

Provides Dockerfile-based recipes for standing up **target web applications** (the systems EvoCrawl crawls/attacks) with **per-request PHP code-coverage instrumentation** baked in, plus a MySQL setup guide with binary logging enabled (feeds the separate `inputs_detection` subsystem). This is packaging/ops scaffolding for the applications *under test*, not the crawler itself: it exists so the paper's experiments can (in principle) be reproduced against Kanboard, WordPress, and "other" PHP benchmarks. Confidence: HIGH (direct read of all files in scope).

## 2. Entry points

All invocation here is **manual, human-driven shell/Docker commands** documented in READMEs — there is no script that drives these Dockerfiles automatically (no Makefile, no CI, no `docker-compose.yml` in `experiments/`). Confidence: HIGH (glob of `experiments/**` shows only README.md/Dockerfile pairs, no orchestration script).

- **MySQL setup** (shared prerequisite, documented identically in root `README.md`, `experiments/README.md`, and `experiments/README copy.md`):
  `docker run -d --name mysql-test -e MYSQL_ROOT_PASSWORD=root --network bridge -v <dir>:/var/lib/mysql mysql:5.7-debian mysqld --datadir=/var/lib/mysql --server-id=1 --log-bin=/var/lib/mysql/mysql-bin.log --binlog-ignore-db=mysql --binlog-ignore-db=information_schema`
- **Kanboard**: `cd experiments/kanboard && docker build . -t <img> && docker run --name <c> -p 8300:80 -d --network bridge <img>`, then manual `docker exec` to copy `config.default.php`→`config.php` and hand-edit DB settings.
- **WordPress**: `cd experiments/wordpress && docker build . -t <img> && docker run --name <c> -p 8200:80 -d --network bridge <img>`, then browser-driven WP install wizard at `localhost:8200/`.
- **cov-tracking (generic/"other benchmarks")**: `cd experiments/cov-tracking && docker build . -t <img> && docker run --name <c> -p 8080:80 -d --network bridge <img>`, then `docker exec -it <c> bash` and **manually** upload/install the target app into `/var/www/html` per that app's own install docs — this Dockerfile ships no application, only the PHP/Apache/xdebug/coverage base.
- **Coverage aggregation** (all three harnesses, identical pattern): `docker exec -it <container> bash; cd /var/www/codecoverage; python3 collect.py`.
- Cross-subsystem entry points that *consume* these containers (out of scope here, owned by other mapping tasks, referenced for orientation only): root `start_process.sh -i <0|1> -a <APPNAME> -m <Crawler|XSS|IDOR> -s <0|1>` → `crawl/monit.py --APP <app> --MODE <mode>`; `inputs_detection/extract_injected_inputs.py <bin-log-dir>` reads the MySQL binlogs this container setup produces. Confidence: MEDIUM (confirmed these files exist via glob — `start_process.sh`, `crawl/monit.py`, `crawl/XSS.sh`, `crawl/Crawler.sh`, `inputs_detection/extract_injected_inputs.py`, `inputs_detection/c_insert.sh` — but did not read their internals; that's other agents' territory).

## 3. Key files

| File | Role | Size | Confidence |
|---|---|---|---|
| `experiments/kanboard/Dockerfile` | Builds Ubuntu+Apache2+PHP7.4 image, installs Kanboard v1.2.22 from a pinned GitHub release zip, clones an external coverage-instrumentation repo, wires xdebug+auto_prepend_file | 20 lines | HIGH |
| `experiments/wordpress/Dockerfile` | Same base recipe; installs WordPress 6.1.1 en_CA from wordpress.org, pulls coverage instrumentation from an **anonymous.4open.science** double-blind-review zip URL | 20 lines | HIGH |
| `experiments/cov-tracking/Dockerfile` | Same base recipe minus any target app — generic "bring your own PHP app" coverage-tracking image for the other apps referenced in `login_information.json` | 17 lines | HIGH |
| `experiments/kanboard/README.md` | Kanboard-specific install/config walkthrough (build, run, `config.php` DB settings, default admin creds) | 19 lines | HIGH |
| `experiments/wordpress/README.md` | WordPress-specific install walkthrough (build, run, browser wizard) | 9 lines | HIGH |
| `experiments/cov-tracking/README.md` | Generic walkthrough for "other" benchmarks: build/run/exec, then manually install app into `/var/www/html` | 10 lines | HIGH |
| `experiments/README.md` | Top-level experiments overview — but content is actually a near-verbatim **Kanboard-only** walkthrough (DB setup → Kanboard install/config → input-insertion detection → `monit.py` → coverage collection → form counting). Does **not** mention `wordpress/` or `cov-tracking/` folders at all. | 84 lines | HIGH |
| `experiments/README copy.md` | A second top-level overview, sharing lines 1–18 verbatim with `README.md` (the MySQL/binlog setup section) but then diverging into a short, **generic** "Enable Coverage Tracking on Benchmarks" section that correctly points to `wordpress/`, `kanboard/`, and `cov-tracking/` folders, then defers app-start instructions to the root README. | 39 lines | HIGH |

## 4. Public surface / exports

Not applicable in the SMTC/code sense — this subsystem is Dockerfiles + Markdown, no JS/Python/exports for `smtc` to index (confirmed: `smtc inspect file` not attempted since these aren't source languages it parses; Dockerfiles/Markdown are outside its structural-layer scope). The subsystem's "public surface" toward the rest of the repo is purely **filesystem-path and network-port contracts**:

- Container listens on `:80` internally; README-documented external port mappings are **conventions, not enforced**: 8300 (Kanboard), 8200 (WordPress), 8080 (cov-tracking generic) — but `login_information.json` (in `utils-evo/`, owned by another subsystem) hardcodes **different** ports/hosts per app (e.g. `kanboard` → `http://evocrawl-test.csl.toronto.edu:8300/`, `wordpress` → `http://localhost:8080/wp-login.php` — note WordPress is expected on port **8080** there, not the README's 8200 — a real port-convention mismatch, see Landmines).
- `/var/www/html` — path inside every container where the target app's source lives; this is the path the coverage instrumentation (`auto_prepend_file`) and xdebug watch, and the path `collect.py`'s `target_path` variable must match.
- `/var/www/codecoverage/` — path inside every container holding the (externally-fetched) coverage harness: `codecoverage.php` (the `auto_prepend_file` entry hook) and `collect.py` (the aggregation script), plus a `coverages/` subfolder (world-writable, `chmod 777`) where per-request coverage dumps land.
- MySQL binlog directory (host-mounted at `/var/lib/mysql` inside the `mysql-test` container) — consumed by `inputs_detection/extract_injected_inputs.py` (another subsystem) as its coverage-adjacent "database insertion feedback" signal.

Confidence: HIGH for paths/ports as literally written in the files; MEDIUM for the port-mismatch claim (derived from cross-referencing two files owned by different subsystems).

## 5. Data flow

```
[human operator]
   │ docker build / docker run (per README)
   ▼
[target container: ubuntu/apache2 + php7.4 + xdebug]
   │  entry point wired via Apache conf:
   │  php_value auto_prepend_file "/var/www/codecoverage/codecoverage.php"
   │  (every PHP request first executes codecoverage.php, then the real app script)
   │  xdebug.mode=coverage (xdebug tracks executed lines per request)
   ▼
[crawler traffic hits :80 inside container] ──> per-request coverage file ──> /var/www/codecoverage/coverages/*
   │                                                                                  │
   │ (separately) app writes to MySQL over network ──> mysql-test container           │
   │              binlog ( --log-bin ) written to host-mounted /var/lib/mysql        │
   ▼                                                                                  ▼
[inputs_detection/extract_injected_inputs.py, out of scope] reads binlogs      [operator runs `python3 collect.py` inside
   → produces input-insertion feedback for the evolutionary search               container to aggregate all per-request
                                                                                  coverage files into one report]
```

- **Inputs**: crawler HTTP requests (from the out-of-scope crawler subsystem) hitting the exposed port; DB writes from the target app to the mysql-test container.
- **Processing**: xdebug line-coverage instrumentation is activated at the PHP-interpreter level via `20-xdebug.ini` (`xdebug.mode=coverage`); the `auto_prepend_file` Apache directive forces `codecoverage.php` to run before every request, presumably to start/stop xdebug coverage capture and dump results per-request (the actual `codecoverage.php` logic is **not in this repo** — see below).
- **Outputs**: per-request coverage dump files under `/var/www/codecoverage/coverages/` inside the container (format/naming unknown — file not present locally); an aggregated report produced by `collect.py` (also not present locally, format unknown); MySQL binary logs under the host-mounted volume, consumed downstream by `inputs_detection`.

Confidence: MEDIUM — the wiring mechanism (auto_prepend_file + xdebug coverage mode) is HIGH-confidence (literally in the Dockerfiles), but the actual behavior of `codecoverage.php`/`collect.py` is **not verifiable** since neither file exists anywhere in this repo (see Landmine #1) — that's an open question, not an inference I can ground.

## 6. External dependencies

| Dependency | Where | Pinned? | Confidence |
|---|---|---|---|
| Base image `ubuntu/apache2:2.4-20.04_beta` | all 3 Dockerfiles | Yes, exact tag (a `_beta` tag — inherently unstable/may be retagged or removed upstream) | HIGH (literal) / LOW (long-term availability unverifiable, no network check performed) |
| `ppa:ondrej/php` APT PPA | all 3 Dockerfiles | No version pin — pulls whatever PHP 7.4 packages the PPA currently serves | HIGH |
| `php7.4*` package set (cli, json, common, mysql, zip, gd, mbstring, curl, xml, bcmath, xdebug, +sqlite for kanboard/cov-tracking) | all 3 Dockerfiles | Version floated to PPA's current 7.4.x | HIGH |
| Kanboard v1.2.22 (GitHub release zip) | `kanboard/Dockerfile` | Yes, exact release tag | HIGH |
| WordPress 6.1.1 en_CA (wordpress.org zip) | `wordpress/Dockerfile` | Yes, exact version | HIGH |
| `github.com/gxy1113/codecoverage` (git clone, no ref pin ⇒ tracks default branch HEAD) | `kanboard/Dockerfile` | **No** — floating on whatever `gxy1113/codecoverage`'s default branch is at build time | HIGH |
| `https://anonymous.4open.science/api/repo/codecoverage-6E84/zip` | `wordpress/Dockerfile`, `cov-tracking/Dockerfile` | This is a **double-blind peer-review anonymized-hosting link**, tied to a specific review submission ID (`codecoverage-6E84`) | HIGH (literal URL) |
| MySQL `5.7-debian` image | root/experiments READMEs (external to these Dockerfiles, used for the DB companion container) | Yes | HIGH |
| Apache2, xdebug, `a2enconf` (Debian/Ubuntu apache2-utils tooling) | all 3 Dockerfiles | System package versions floated | HIGH |

Confidence: overall HIGH for what's literally declared; the *reachability/liveness* of the two coverage-instrumentation sources is unverified (no network access performed in this read-only, source-only pass) — flagged as a landmine below rather than asserted as broken.

## 7. Landmines & undocumented invariants

1. **Coverage instrumentation source code is not in this repo, fetched from two different, non-equivalent external sources at build time — and one is a double-blind review artifact.** Kanboard's Dockerfile `git clone`s `github.com/gxy1113/codecoverage` (no commit pin — floats on HEAD). WordPress's and cov-tracking's Dockerfiles instead `wget` a zip from `https://anonymous.4open.science/api/repo/codecoverage-6E84/zip` — an **anonymized double-blind-review hosting link**. These services are notoriously time-boxed to the review period and frequently 410/404 once a paper is de-anonymized/published — which is exactly the state this artifact repo is now in. There is no guarantee the two sources even contain the same `codecoverage.php`/`collect.py` logic (different repos, different fetch mechanisms, never reconciled). **A maintainer rebuilding `wordpress/` or `cov-tracking/` today has a real chance the build fails at that `wget`/`unzip` step**, and even if `gxy1113/codecoverage` still resolves for Kanboard, its HEAD may have drifted from whatever version the paper's results were generated with. Confidence: HIGH (repo lacks any local copy — confirmed via glob for `codecoverage*`/`collect.py`/`*.php` returning zero matches — and the URL structure is unambiguous).
2. **`experiments/README.md` is Kanboard-only and silently omits WordPress and cov-tracking.** A user following just this file would never learn the `wordpress/` or `cov-tracking/` folders exist; that guidance only survives in `experiments/README copy.md` and the root `README.md`. This is real doc drift, not just staleness (see §8). Confidence: HIGH.
3. **`experiments/README copy.md` is a stray duplicate/fork, not a benign backup.** It shares its first 18 lines verbatim with `README.md` (MySQL/binlog setup) then diverges completely — it is the more *complete/correct* generic overview (mentions all three Dockerfile folders), while `README.md` was apparently overwritten with kanboard-specific content lifted from the root README, losing the WordPress/cov-tracking pointers in the process. Recommend: fold copy.md's "Enable Coverage Tracking on Benchmarks" section back into `README.md` and delete `README copy.md`. Confidence: MEDIUM (content-comparison inference; can't know authorship/edit history without git blame, which is out of scope for a read-only pass).
4. **Hardcoded container port/host conventions conflict with the crawler's actual login config.** README ports are 8300 (Kanboard), 8200 (WordPress), 8080 (generic cov-tracking) — but `utils-evo/login_information.json` (a different subsystem) hardcodes `wordpress` → `http://localhost:8080/wp-login.php` (port 8080, not 8200) and `kanboard` → `http://evocrawl-test.csl.toronto.edu:8300/` (a specific lab hostname, not `localhost`). Anyone following the `experiments/wordpress/README.md` port convention (8200) verbatim will misconfigure the crawler unless they also edit `login_information.json`. Confidence: MEDIUM (cross-file inference across two subsystems; the JSON file is out of scope for deep analysis but was read for this cross-check).
5. **No `docker-compose`/network automation — container IP discovery is manual and fragile.** Kanboard's `config.php` needs the MySQL container's bridge-network IP ("something looks like 172.17.0.X") entered by hand; Docker does not guarantee this IP is stable across container restarts. No compose file or `--link`/user-defined network with DNS is used, so this is a recurring manual step every time containers are recreated. Confidence: HIGH (literal README instructions).
6. **`ubuntu/apache2:2.4-20.04_beta` is a beta-tagged base image with no digest pin.** All three Dockerfiles float on this beta tag; upstream can mutate or retire it without notice, and there's no `FROM ... @sha256:...` pin anywhere. Confidence: HIGH (literal), long-term-availability unverified (LOW, no network check).
7. **`cov-tracking/` ships zero application code by design** — it's a bare coverage-tracking shell; "self-contained" only in the sense of having Apache/PHP/xdebug ready. Every one of the ~10-13 other benchmark apps named in `utils-evo/login_information.json` (drupal, humhub, impresscms, matomo, hotcrp, gitlab, opencart, dokuwiki, phpbb, kibana, wackopicko) has **no Dockerfile, no install script, and no version pin anywhere in this repo** — a maintainer must source, version-pin, and install each one manually, matching only against `login_information.json`'s login URLs as a hint (and even those are `localhost`-only placeholders, not app-specific ports). Confidence: HIGH (confirmed via glob — no other app directories under `experiments/`).
8. **Ordering invariant, undocumented as such**: the MySQL binlog container must be started with `--log-bin` **before** any app data is written, or the input-insertion feedback loop (owned by `inputs_detection`) silently has nothing to read. None of the experiments READMEs call this out as a hard ordering requirement (it's implied only by the command sequence in the doc, not enforced or checked).
9. **`unzip zip -d /var/www/codecoverage`** (wordpress/cov-tracking Dockerfiles) — the downloaded file is literally saved as `zip` (the URL path is `.../zip` with no filename), then unzipped by that literal name; fragile if `wget` ever appends a `.1` suffix (e.g., on a rebuild without a clean layer) or if the anonymous.4open.science endpoint starts returning a different content-disposition. Confidence: HIGH (literal Dockerfile text).

## 8. Doc-vs-reality drift

- `experiments/README.md`'s title/intro ("This file describe the steps of installing databases and benchmarks for the experiments") promises multi-benchmark coverage but the body is 100% Kanboard-specific — it never names `wordpress/` or `cov-tracking/`. This directly contradicts `experiments/README copy.md`'s "Enable Coverage Tracking on Benchmarks" section, which correctly enumerates all three. Confidence: HIGH (both files read in full, section-by-section diff performed above).
- Root `README.md` states the paper ran EvoCrawl "on 10 different web applications" and that the repo provides "configuration steps for one of these tested applications" (Kanboard) — but `utils-evo/login_information.json` actually lists **13** app keys with login URLs (wordpress, drupal, humhub, impresscms, matomo, hotcrp, gitlab, opencart, dokuwiki, kanboard, phpbb, kibana, wackopicko), and this `experiments/` subsystem ships full Docker harnesses for only **2** of them (kanboard, wordpress) plus a generic shell (`cov-tracking/`) for the rest. The "one of these tested applications" framing in the root README undersells that WordPress also has a dedicated harness. Confidence: MEDIUM (root README claim is HIGH-confidence literal; the appXcount reconciliation is a cross-file inference).
- `wordpress/README.md` says "the website should provide enough information to help on filling in the database information" — true of the stock WP install wizard, but doesn't mention that xdebug/coverage instrumentation is already active from the very first request (including during the install wizard itself), which may pollute coverage baselines if a maintainer doesn't understand the mechanism first. Confidence: LOW/inference — plausible but not something I can prove without running it, which is out of scope (read-only mandate).

## 9. Open questions

- **What does `codecoverage.php` / `collect.py` actually do?** Neither file exists in this repo (confirmed via repo-wide glob). Their logic (how per-request coverage is captured, keyed, and later aggregated) is entirely opaque from this repo alone. Answered by: fetching `github.com/gxy1113/codecoverage` directly (if still live) and/or locating a surviving copy of the `anonymous.4open.science/api/repo/codecoverage-6E84` payload (likely dead post-deanonymization) — or asking the paper authors for an archived copy.
- **Is `README.md` or `README copy.md` the intended canonical file?** Git history (`git log`/`git blame`, out of scope for this read-only pass) would show which was edited more recently and whether the divergence was intentional (e.g., a WIP edit left uncommitted-cleanup) or accidental. Recommend the architect decide during the requirements/roadmap phase whether to merge-and-delete.
- **Do the 8300/8200/8080 port conventions in these READMEs actually match what `crawl/`'s scripts (`XSS.sh`, `Crawler.sh`, `monit.py`) and `utils-evo/login_information.json` expect at runtime?** Partially checked (§7 landmine 4) — WordPress shows a mismatch (8080 vs 8200); the other apps' ports are entirely unconstrained by anything in this repo. Answered by: `MapOrchestration`/`MapUtils` findings on `crawl/` and `utils-evo/`.
- **Was this subsystem ever actually run end-to-end for the paper's results, or is it a reconstructed/simplified writeup after the fact?** Can't tell from static files; would need author interview or CI/build logs (none present).

## Confidence summary

**MEDIUM-HIGH overall** — file contents, Dockerfile mechanics, and cross-file doc comparisons are HIGH-confidence (direct reads); the coverage-instrumentation *behavior* and long-term *external-dependency reachability* are unverifiable from this repo alone and are called out explicitly as open questions rather than asserted.