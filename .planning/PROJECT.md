# Project: EvoCrawl (Rust rewrite)

> Working name; binary name TBD. A real product, not the research POC. The original
> EvoCrawl (JS/Python, `.planning/reference/evocrawl-poc/`) is **reference for ideas only**
> — we do not touch or ship it.

## What This Is

A fast, self-contained **security-testing web crawler** written in **Rust**, distributed as
a single statically-linked binary. It crawls a target web application — reaching
**authenticated** surface and, when needed, **JavaScript-rendered** surface — and enumerates
the application's attack surface (reachable URLs, forms, inputs, parameters, endpoints) as
structured output that a scanner layer can act on.

It **borrows the ideas** proven in the EvoCrawl research POC — coverage/state-guided
exploration, auth-aware crawling of real web apps, input exercising, and (later) XSS/IDOR
detection — and turns them into a deployable, maintainable engineering product with none of
the POC's reproducibility, packaging, or hygiene debt.

## Core Value

**Reach the surface other crawlers can't — authenticated and JS-rendered — and do it as one
fast, dependency-free binary.** A security crawler is only as good as the surface it can
actually see; auth support and a browser fallback are what separate a toy from a tool. The
single-static-binary constraint is what makes it deployable anywhere (CI, containers, air-
gapped) without a runtime babysitter.

For **v1.0 (foundation milestone)** the core value is concrete and shippable: **an
authenticated crawler with a **tiered content-analysis ladder** (HTTP → static-JS → bounded QuickJS) that produces a complete,
structured attack-surface inventory of a target app, as a single static Rust binary.** The
evolutionary state-exploration and the active vuln detectors (XSS/IDOR) are the product
vision built ON this foundation — later milestones.

## Current Milestone: v3.0 Evolutionary Crawl (paper-grounded, coverage-feedback exploration)

**Goal:** Bring the EvoCrawl paper's core contribution — **evolutionary/genetic search over sequences of web interactions, guided by a fitness function**, to reach deeper server-side state than link-following — into the Rust product, grounded in the NDSS 2025 paper (`.planning/reference/paper/`; `github.com/dlgroupuoft/evocrawl`). **Hybrid substrate** (co-driver design-fork resolution): the default build stays a **single static musl binary** (evo search over HTTP-form + Tier-4 QuickJS interaction sequences, black-box fitness); an **opt-in Tier-5 browser sidecar** unlocks the paper's faithful DOM-interaction search (JS events, MutationObserver dependency tracking, execution-based XSS) when present. **No target instrumentation ever required** — fitness uses black-box proxies only.

**Target features (mapped to the paper §III):**
- **Evolutionary Search Module (ESM):** genetic search over interaction *sequences* (genes = element+action pair); crossover, mutation, random combination; fitness-guided selection
- **Black-box fitness:** approximate the paper's rewards *without* target instrumentation — inferred successful-submission (status/redirect/new-content), new endpoints/params/state transitions, response-novelty (the paper's DB-binlog + coverage-agent signals are NOT required)
- **Dependency tracking + gene elimination:** infer element-reveal ordering, prune navigating genes
- **Page-Collection interplay:** evo-discovered surface flows back into the crawl frontier + the v2 detection engine (XSS/IDOR)
- **Hybrid rendering:** default single-static (HTTP + Tier-4 QuickJS genes); **opt-in Tier-5 browser sidecar** for faithful DOM-interaction genes + execution-based XSS
- Deterministic/reproducible runs (seeded RNG) despite stochastic search

**Explicitly deferred beyond v3.0:** grey-box target instrumentation (DB-binlog/coverage-agent fitness = lab-mode fidelity), cross-object IDOR, redb resumable frontier, non-Linux targets. (The Tier-5 browser is *opt-in this milestone* per the hybrid decision, not deferred.)

## Product Constraints (locked)

- **Language:** Rust, async (tokio ecosystem).
- **Distribution:** single **statically-linked binary** (`x86_64-unknown-linux-musl`); rustls, not native OpenSSL. Self-contained default build.
- **Performance:** high-concurrency, memory-efficient crawling.
- **Rendering:** a **tiered analysis ladder**, not a browser bolt-on — cheapest-first, escalate only when justified: (1) HTML extraction → (2) static JS analysis → (3) deterministic handlers → (4) **bounded QuickJS execution** (instrumented JS logic engine, hard memory/stack/time limits — not a browser; embeds statically). **Tier 5** (real-DOM render via CDP/WebDriver or WPE/Servo + taint) enters v3.0 as an **opt-in out-of-process sidecar**: the default build stays single-static, the sidecar is the only component that breaks self-containment, and it is **never required**.
- **Authentication (first-class, all five):** form login (capture+reuse session cookies), HTTP Basic/Digest, Bearer token / API key, cookie/session import, OAuth2.

## Requirements

### Validated

**v1.0 Foundation Crawler (SHIPPED 2026-07-14)** — all 27 requirements validated (CRAWL / EXTRACT / AUTH ×5 / SEC-01/02 / RENDER tiers 1–4 / OUT / BUILD): authenticated concurrent crawler, attack-surface extraction, tiered analysis ladder (HTTP → static-JS → handlers → bounded QuickJS), structured JSON/summary output, single static musl binary. See MILESTONES.md / MILESTONE-AUDIT.md.

**v2.0 Scanner (SHIPPED 2026-07-15)** — all 23 requirements validated (REVIEW ×3 / ENGINE ×5 / XSS ×4 / IDOR ×4 / SEC-03/04 / OUT-03/04/05 / BUILD-04/05): independent v1 security review (1 High F13-01 remediated), pluggable detection engine + send-monopoly harness, reflected/stored XSS (structural oracle), IDOR/BOLA cross-identity replay, SARIF 2.1.0 output, single static musl binary held. See MILESTONES.md / MILESTONE-AUDIT.md.

### Active (v3.0 — Evolutionary Crawl: paper-grounded, coverage-feedback exploration)

- [ ] Evolutionary/genetic search over interaction sequences (genes, crossover, mutation, fitness selection) per the EvoCrawl paper §III
- [ ] Black-box fitness proxies (no target instrumentation): inferred form-submission + new-surface/state-transition + response-novelty rewards
- [ ] Dependency tracking + gene elimination to prune the sequence search space
- [ ] Evo-discovered surface integrates with the v1 crawl frontier + v2 detection engine
- [ ] Hybrid substrate: single-static default (HTTP + Tier-4 QuickJS genes) + opt-in Tier-5 browser sidecar for faithful DOM-interaction genes & execution-based XSS
- [ ] Deterministic/reproducible runs (seeded RNG); default build stays a single static musl binary

### Out of Scope for v3.0 (deferred to later milestones)

- **Grey-box target instrumentation** (the paper's DB-binlog form-submission reward + Xdebug/Coverband code-coverage fitness) — requires controlling+instrumenting the target; v3 is black-box-proxy only. Optional lab/CI grey-box mode deferred.
- **Cross-object IDOR** (object-enumeration BOLA across identities' surfaces) — deferred
- **redb/persist resumable frontier** — deferred (pairs with large evo runs)
- **Full live-DOM XSS taint beyond the opt-in sidecar's execution oracle** — deferred
- **File-upload interaction / multipart submission** (the paper's w3 reward) — no send path in the harness; dropped from the fill reward, deferred (red-team MAJOR-11)
- Windows/macOS / non-Linux release engineering — Linux musl static default remains the target

## Key Decisions

| Decision | Rationale | Outcome |
|---|---|---|
| Greenfield Rust rewrite, POC = reference only | POC is a non-reproducible research artifact; we borrow ideas, not code | Accepted |
| v1.0 = crawler + auth + tiered analysis (HTTP→static-JS→QuickJS) + attack-surface output; detection deferred | Risk-first: the scanner is worthless without a crawler that reaches the surface | Accepted |
| Single static musl binary, rustls | Deployability + the user's headline constraint; avoids OpenSSL/C-lib coupling | Accepted |
| Rendering is a cost-graduated ladder ending in bounded QuickJS, not a headless browser | Headless Chrome is slow/memory-hungry and breaks single-binary; QuickJS runs bounded JS logic and links statically. Full browser (Servo/WebKit) deferred to Tier 5/v2 | Accepted |
| Tier-5 real-DOM tier = a lazy WPE WebKit (JavaScriptCore) *or* Servo out-of-process worker | QuickJS (Tier-4) is a bounded logic engine and can't render a real DOM / SPA (React/Vue/Angular); a real browser engine is required. WPE (headless embedded WebKit, no GTK) or Servo, run as a reusable-ephemeral-page sidecar so the default binary stays single+static. Engine choice = design-fork; also the DOM-XSS taint substrate | **Deferred to v3** (was slated v2) — recorded; pairs with the v3 DOM-XSS detector |
| Support all 5 auth mechanisms in v1 | Auth was the user's explicit headline requirement; auth surface is the whole point | Accepted |
| v2.0 = independent v1 security review (first, gating) + active reflected/stored XSS + IDOR detection on the existing surface; DOM-XSS/Tier-5/evo-search deferred to v3 | Risk-first close-out of the deferred review before untrusted-target use; detection stays single-static-binary by covering only server-observable contexts (no live DOM) | Accepted |
| v3.0 = paper-grounded evolutionary crawl (NDSS 2025 EvoCrawl); hybrid substrate — single-static default + opt-in Tier-5 browser sidecar; black-box fitness proxies only | "Stay close to the paper," but the paper is intrinsically browser+grey-box (TestCafe/rrweb/DB-binlog/coverage-agent); the hybrid keeps the deployability guarantee by default while making the faithful DOM search available via an opt-in sidecar; black-box fitness keeps it a general-purpose scanner (no target instrumentation) | Accepted (v3.0 kickoff 2026-07-15, co-driver design-fork resolution) |

## Context

- **Regime:** brownfield (Rust) as of v1.0 close — a real, shipped codebase in `src/` (23 modules, 106 tests). The POC remains idea-reference only. The codebase-archaeologist is active from here.
- **Reference:** `.planning/reference/evocrawl-poc/` — the SMTC-grounded map of the original EvoCrawl (what its crawl engine, auth, feedback loop, and detectors actually do). Mine it for *ideas* (fitness signals, IDOR triad diffing, form/input exercising, per-app login) and for *anti-patterns to avoid* (no dep pinning, hardcoded env, silent-failure orchestration — see its LANDMINES.md).
- **Config:** interactive mode, standard granularity, full quality gates (research + plan-check + verifier), planning docs committed. `.planning/config.json`.
- **Substrate note:** SMTC first-classes Rust — code intelligence will be strong once source exists.

## Evolution

Evolves at phase transitions and milestone boundaries.

**After each phase transition:** requirements validated → move to Validated with phase ref;
invalidated → Out of Scope with reason; new ones → Active; decisions → Key Decisions;
"What This Is" drifted → update.

**After each milestone:** full review; Core Value still right?; audit Out of Scope; update Context.

---
*Last updated: 2026-07-15 — v3.0 Evolutionary Crawl (paper-grounded, hybrid substrate) milestone started; v2.0 Scanner shipped + moved to Validated.*
