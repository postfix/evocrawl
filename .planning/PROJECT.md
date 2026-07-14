# Project: EvoCrawl

## What This Is

EvoCrawl is a **research artifact**: an evolutionary-search web-application crawler and
vulnerability scanner accompanying the paper *"EvoCrawl: Exploring Web Application Code and
State using Evolutionary Search."* It drives a headless Chrome browser (a custom-forked
TestCafe + rrweb + jsdom) over a target PHP web app and runs a **genetic algorithm over
sequences of UI interactions** to maximize a fitness function combining code coverage,
form-submission success, and confirmed database-input insertions — discovering deeper
application state than a naïve crawler. The same engine detects **XSS** (injected sink
oracle) and **IDOR** (differential access across privilege levels). It is orchestrated by
Bash + a Python watchdog under pm2, with Kafka for cross-process page-queue sharing and
MySQL binary-log parsing for the DB-insertion feedback signal.

Codebase: ~95 files, primarily Node.js + Bash + Python (no Go, despite the checkout path).
License MIT. Full architecture in `.planning/codebase/`.

## Core Value

**The evolutionary search finds application states and vulnerabilities a conventional
crawler misses.** Everything else — orchestration, feedback loops, target harnesses —
exists to serve that search and to make its results measurable and reproducible.

For the **current milestone (v1.0 — Assess & Document)** the core value is narrower and
concrete: **turn the inherited artifact into an honestly-documented, reproducible-from-a-
clean-checkout system** — its true state mapped, its docs matching reality, and its known
landmines triaged — so any future build milestone starts from ground truth instead of a
divergent README.

## Requirements

### Validated (inferred from existing code — what the artifact already does)

- ✓ Evolutionary/genetic search over per-page UI interaction sequences (`crawl/evolutionarycrawler.js`) — existing
- ✓ Baseline BFS crawler that seeds the work queue (`crawl/simplecrawler.js`) — existing
- ✓ Fitness feedback from coverage + form-success + DB-insertion signals — existing
- ✓ Reflected/DOM XSS detection via injected sink oracle (`attack-js/event.js`, `xss_az`) — existing
- ✓ IDOR detection via lock-step replay as a lower-privilege user + response diffing (`replay/`) — existing
- ✓ MySQL binlog → token-match DB-insertion feedback (`inputs_detection/`) — existing
- ✓ Per-app hardcoded TestCafe login for 12 target apps (`utils-evo/login.js`) — existing
- ✓ Kafka-based cross-process page-queue sharing (`coordinator.js`, `pageurls-topic`) — existing
- ✓ pm2 + `monit.py` orchestration with a ~24h watchdog (`start_process.sh`) — existing
- ✓ Dockerized target-app harnesses (Kanboard, WordPress) with xdebug per-request coverage (`experiments/`) — existing

### Active (this milestone: v1.0 Assess & Document)

- [ ] A complete, source-grounded, confidence-tagged architecture map of the inherited system
- [ ] Project documentation (README + contributor docs) reconciled to actual code behavior
- [ ] A clean checkout is reproducible: dependency versions pinned, all prerequisites listed, coverage-instrumentation sourcing resolved or documented
- [ ] Silent-failure orchestration hardened and hardcoded environment coupling externalized (the cheap fix-tail)
- [ ] Known dead/stale code and scientific-correctness smells documented and triaged (keep / fix-now / defer)

### Out of Scope (this milestone)

- Algorithmic changes to the evolutionary search — this milestone documents/de-risks, it does not re-engineer the science
- New vulnerability detectors or new target-app support — no feature growth
- Porting/rewriting EvoCrawl in another language — the checkout path is incidental
- Fixing *every* dead-code item or correctness smell — only triage + the cheap fix-tail; deep repair is a future milestone
- Re-running the paper's 10-app experiments to reproduce results — reproducibility here means "a clean checkout can be built and started," not "paper numbers reproduced"

## Key Decisions

| Decision | Rationale | Outcome |
|---|---|---|
| First milestone is **Assess & Document**, not a feature build | Inherited research artifact with severe doc↔reality drift and no reproducible build; must establish ground truth before any build | Accepted |
| Map the codebase **before** requirements/roadmap | Brownfield: requirements must be grounded in the real system, not assumptions | Done — `.planning/codebase/` |
| Include a small **fix-tail** (make docs true, not aspirational) | Documenting a broken contract without the cheap fixes leaves the docs lying | Accepted — scoped to reproducibility + orchestration safety + env-externalization |
| Deep algorithmic/correctness repair **deferred** | Large, risky, and not needed to make the artifact honest + runnable | Deferred to a future milestone |

## Context

- **Regime:** brownfield. The codebase exists and is substantial; understanding precedes change.
- **Substrate:** SMTC structural layer confirmed live on JS/Python (used to ground the map); LSP/Decision tier not verified this session — code-behavior claims are graded HIGH (structural/full-read) or MEDIUM (inference), never overclaimed.
- **Config:** interactive mode, standard granularity, full quality gates (research + plan-check + verifier), planning docs committed to git. See `.planning/config.json`.
- **Biggest risk surface:** the system is **not reproducible from a clean checkout** (no dependency manifest; coverage harness fetched off-repo from a likely-dead review URL; unstated prerequisites). See `.planning/codebase/STACK.md` and `LANDMINES.md`.

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition:**
1. Requirements invalidated? → move to Out of Scope with reason
2. Requirements validated? → move to Validated with phase reference
3. New requirements emerged? → add to Active
4. Decisions to log? → add to Key Decisions
5. "What This Is" still accurate? → update if drifted

**After each milestone:**
1. Full review of all sections
2. Core Value check — still the right priority?
3. Audit Out of Scope — reasons still valid?
4. Update Context with current state

---
*Last updated: 2026-07-14 after initialization (brownfield, assess-and-document milestone)*
