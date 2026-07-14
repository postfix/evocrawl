---
author: architect
responsible: architect
kind: codebase-map
status: current
scope: dependencies + toolchain
grounding: HIGH (README verbatim + .gitignore + vendored tarball inspected); reachability of external sources LOW
---

# EvoCrawl — Stack & Dependency Inventory

> **Headline:** there is **no machine-checkable dependency management in the repository.**
> `.gitignore` excludes `package.json`, `package-lock.json`, `node_modules`, `kafka*`,
> `*.tar.gz`, `vendor*`, `composer*`, `cov/*`, `buffers/*`. Every version below lives only
> as **README prose** a human must satisfy by hand-running individual `npm install`
> commands. Reproducing the exact dependency graph is not possible from the repo alone.
> (HIGH — confirmed via repo-wide glob + `.gitignore` read.)

## Runtime / languages

| Layer | What | Version basis | Confidence |
|---|---|---|---|
| Node.js | crawl + replay engines (TestCafe fixtures) | README: `npm i -g n && n stable` — **unpinned moving target** | HIGH |
| Node heap | `NODE_OPTIONS=--max-old-space-size=5120` (5 GB) set by every `.sh` driver (5121 typo in `evoToTest.sh`; **unset** in both `.ps1`) | script literals | HIGH |
| Python 3 | `monit.py` (stdlib argparse), `inputs_detection/*.py` (stdlib re/os/sys/json/time), `replay/graph-drawer.py` | no `requirements.txt` anywhere | HIGH |
| Bash | ~30 orchestration/driver scripts; **no `set -e`** in the ones read | — | HIGH |
| PowerShell | `*.ps1` Windows variants — structurally divergent, undocumented | — | HIGH |

## npm dependencies (README prose only — no manifest)

| Package | README version | Pinned in repo? | Notes | Confidence |
|---|---|---|---|---|
| testcafe (**custom fork**) | vendored `testcafe-current.tgz` (1.1 MB, repo root) | vendored only | embedded `package.json` says base **1.13.0**; source comments say `testcafe@1.10.1`; **no patch/changelog** of what was forked | HIGH |
| jsdom | `19.0.0` | No (prose) | `utils.js::extractTextFromHTML` | HIGH |
| rrweb | `2.0.0-alpha.1` (pre-release) | No (prose) | client `rrweb-record.min.js` injected per fixture | HIGH |
| kafkajs | `1.14.0` | No (prose) | cross-process page queue; imported-but-unused in `analyze.js` | HIGH |
| difflib | unpinned | No | IDOR `SequenceMatcher` diffing; **dead `require` in `utils.js::compareAnchorArrays`** | HIGH |
| pm2 | unpinned, `npm install pm2` (no `-g`) | No | but every driver calls **bare `pm2`** → PATH resolution risk | MEDIUM |
| string-similarity | **not in README** | No | required by `analyze.js` — undocumented dep | HIGH |

## System / external dependencies

| Dependency | Version | Vendored? | Notes | Confidence |
|---|---|---|---|---|
| Apache Kafka | `kafka_2.13-2.8.1` | **No** (`.gitignore: kafka*`) | README gives `tar -xzf` step but **no download URL/source**; scripts `cd kafka*/` assume extraction at repo root | HIGH |
| OpenJDK | `8` (`openjdk-8-jre`) | No | required by Kafka | HIGH |
| MySQL | `5.7` (`mysql:5.7-debian` docker, binlog on) | No (docker pull) | binlog is the DB-insertion feedback source | HIGH |
| Docker | implied throughout | No | never listed as an explicit install step | MEDIUM |
| `screen` | any | N/A | **missing from README dep list** but required by 4+ orchestration scripts | HIGH |
| `mysqlbinlog` | matches MySQL 5.7 | N/A | sole load-bearing binary for `inputs_detection/` | HIGH |
| `sudo` | — | N/A | `inputs_detection/c_insert.sh` + `loop_insert.sh` hardcode literal `'your_sudo_password'` placeholder → `-i 1` non-functional until hand-edited | HIGH |
| Python matplotlib + seaborn | unpinned | No | **not in README**; required by `replay/graph-drawer.py` | HIGH |

## Target-app coverage instrumentation (NOT in this repo)

Core to the fitness function, but the coverage harness (`codecoverage.php`, `collect.py`)
is **fetched off-repo at Docker build time from two non-equivalent sources**:
- `kanboard/Dockerfile`: `git clone github.com/gxy1113/codecoverage` — **no ref pin** (floats on HEAD).
- `wordpress/` + `cov-tracking/Dockerfile`: `wget https://anonymous.4open.science/api/repo/codecoverage-6E84/zip` — a **double-blind peer-review anonymized link**, typically dead post-publication.
- Base image `ubuntu/apache2:2.4-20.04_beta` — **beta tag, no digest pin**; PHP 7.4 via `ppa:ondrej/php` (floating).

(HIGH for what's literally declared; LOW on long-term reachability — no network check performed.)

## Reproducibility verdict

**Currently non-reproducible from a clean checkout.** To even *attempt* a run a maintainer
must, entirely from prose/tribal knowledge: reconstruct the npm dependency set with exact
versions, obtain the Kafka tarball from an unstated source, install undocumented deps
(`screen`, `string-similarity`, matplotlib/seaborn, docker), hand-edit a sudo password into
`c_insert.sh`, and hope the off-repo coverage-instrumentation sources are still live. This
is the single largest risk surface and the natural anchor for the milestone's build goal.
