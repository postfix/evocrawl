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

## Current Milestone: v2.0 Scanner (active detection)

**Goal:** Turn the v1 attack-surface crawler into a scanner that actively finds **reflected + stored XSS** and **IDOR**, after an independent security review hardens the v1 foundation. Stays a single static musl binary.

**Target features:**
- Independent security review of v1.0 (deferred from v1 close) + fix-tail — **first phase, gates untrusted-target use**
- A detection engine (shared injection/replay harness) over the existing attack-surface
- Reflected + stored XSS detector (context-aware reflection oracle; no live browser)
- IDOR/BOLA differential-access detector (replay across identities)
- Structured, reproducible findings integrated into the report output

**Explicitly deferred to v3:** DOM-based XSS + Tier-5 real-DOM rendering (Servo/WPE-WebKit sidecar), evolutionary/coverage-feedback search, redb persistence, non-Linux targets.

## Product Constraints (locked)

- **Language:** Rust, async (tokio ecosystem).
- **Distribution:** single **statically-linked binary** (`x86_64-unknown-linux-musl`); rustls, not native OpenSSL. Self-contained default build.
- **Performance:** high-concurrency, memory-efficient crawling.
- **Rendering:** a **tiered analysis ladder**, not a browser bolt-on — cheapest-first, escalate only when justified: (1) HTML extraction → (2) static JS analysis → (3) deterministic handlers → (4) **bounded QuickJS execution** (instrumented JS logic engine, hard memory/stack/time limits — not a browser; embeds statically). Tier 5 (Servo/WebKit full render + taint) is deferred to v2 and is the only tier that breaks single-binary self-containment.
- **Authentication (first-class, all five):** form login (capture+reuse session cookies), HTTP Basic/Digest, Bearer token / API key, cookie/session import, OAuth2.

## Requirements

### Validated

**v1.0 Foundation Crawler (SHIPPED 2026-07-14)** — all 27 requirements validated (CRAWL / EXTRACT / AUTH ×5 / SEC-01/02 / RENDER tiers 1–4 / OUT / BUILD): authenticated concurrent crawler, attack-surface extraction, tiered analysis ladder (HTTP → static-JS → handlers → bounded QuickJS), structured JSON/summary output, single static musl binary. See MILESTONES.md / MILESTONE-AUDIT.md.

### Active (v2.0 — Scanner: active detection)

- [ ] Independent security review of v1.0: threat model + source→sink taint of auth/credential handling, SEC-01/02, QuickJS Tier-4 sandbox, redirect/SSRF — **first, gates everything**
- [ ] Detection engine: pluggable detectors on a shared injection/replay harness over the v1 attack-surface, respecting scope + rate + destructive guards
- [ ] Active **reflected + stored XSS** detection (payload injection + context-aware reflection oracle; DOM-XSS deferred)
- [ ] Active **IDOR/BOLA** detection (differential-access replay across identities)
- [ ] Structured findings output (type + severity + evidence + reproduction) in the JSON report and human summary
- [ ] Stays a single static musl binary (no Tier-5 browser engine this milestone)

### Out of Scope for v2.0 (deferred to later milestones)

- Evolutionary/genetic state-exploration search + coverage-feedback fitness (needs target instrumentation) — v3
- **DOM-based XSS** and **Tier-5 real-DOM rendering** (Servo/WPE-WebKit sidecar) + live-DOM taint — the only self-containment-breaker; v3, pairs with DOM-XSS
- redb/persist resumable frontier — v2-optional, deferred
- Distributed/multi-node crawling, Kafka-style coordination — not needed for a single-binary product
- Windows/macOS / non-Linux release engineering — Linux musl static binary remains the target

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
*Last updated: 2026-07-15 — v2.0 Scanner (active detection) milestone started; v1.0 shipped + moved to Validated.*
