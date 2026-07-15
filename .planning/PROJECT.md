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

## Product Constraints (locked)

- **Language:** Rust, async (tokio ecosystem).
- **Distribution:** single **statically-linked binary** (`x86_64-unknown-linux-musl`); rustls, not native OpenSSL. Self-contained default build.
- **Performance:** high-concurrency, memory-efficient crawling.
- **Rendering:** a **tiered analysis ladder**, not a browser bolt-on — cheapest-first, escalate only when justified: (1) HTML extraction → (2) static JS analysis → (3) deterministic handlers → (4) **bounded QuickJS execution** (instrumented JS logic engine, hard memory/stack/time limits — not a browser; embeds statically). Tier 5 (Servo/WebKit full render + taint) is deferred to v2 and is the only tier that breaks single-binary self-containment.
- **Authentication (first-class, all five):** form login (capture+reuse session cookies), HTTP Basic/Digest, Bearer token / API key, cookie/session import, OAuth2.

## Requirements

### Validated

(None yet — greenfield. Requirements are hypotheses until shipped and validated.)

### Active (v1.0 — Foundation crawler)

- [ ] Async HTTP crawl engine: concurrent fetch, URL frontier + dedup, scope control, depth/limit control, politeness/rate-limiting, robots handling
- [ ] HTML extraction: links, forms, inputs, parameters, endpoints (the attack surface)
- [ ] Authentication subsystem covering all five mechanisms, with an auth-aware session that stays logged in during a crawl
- [ ] Tiered content-analysis ladder: HTML → static JS analysis → deterministic handlers → bounded QuickJS execution (Tiers 1–4 stay a single static binary; Tier 5 rendering deferred)
- [ ] Structured attack-surface output (machine-readable JSON + a human summary)
- [ ] Single statically-linked musl binary produced by a reproducible build; CLI/config to drive a crawl

### Out of Scope for v1.0 (product vision — later milestones)

- Evolutionary/genetic state-exploration search (EvoCrawl's core idea) — v2 foundation must exist first
- Active vulnerability detection (XSS, IDOR, etc.) — v2/v3, built on the attack-surface output
- Coverage-feedback fitness (needs target instrumentation) — later
- Tier-5 full rendering (Servo/WebKit) + taint analysis — the only self-containment-breaker; deferred with the vuln-detection work
- Distributed/multi-node crawling, Kafka-style coordination — not needed for a single-binary v1
- Windows/macOS release engineering — Linux musl static binary is the v1 target

## Key Decisions

| Decision | Rationale | Outcome |
|---|---|---|
| Greenfield Rust rewrite, POC = reference only | POC is a non-reproducible research artifact; we borrow ideas, not code | Accepted |
| v1.0 = crawler + auth + tiered analysis (HTTP→static-JS→QuickJS) + attack-surface output; detection deferred | Risk-first: the scanner is worthless without a crawler that reaches the surface | Accepted |
| Single static musl binary, rustls | Deployability + the user's headline constraint; avoids OpenSSL/C-lib coupling | Accepted |
| Rendering is a cost-graduated ladder ending in bounded QuickJS, not a headless browser | Headless Chrome is slow/memory-hungry and breaks single-binary; QuickJS runs bounded JS logic and links statically. Full browser (Servo/WebKit) deferred to Tier 5/v2 | Accepted |
| Tier-5 (v2) real-DOM tier = a lazy WPE WebKit (JavaScriptCore) *or* Servo out-of-process worker | QuickJS (Tier-4) is a bounded logic engine and can't render a real DOM / SPA (React/Vue/Angular); a real browser engine is required. WPE (headless embedded WebKit, no GTK) or Servo, run as a reusable-ephemeral-page sidecar so the default binary stays single+static. Engine choice = v2 design-fork | v2 — recorded |
| Support all 5 auth mechanisms in v1 | Auth was the user's explicit headline requirement; auth surface is the whole point | Accepted |

## Context

- **Regime:** greenfield (Rust). The POC is idea-reference, not code to extend — the codebase-archaeologist is dormant until v1.0 close.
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
*Last updated: 2026-07-14 after re-scope to greenfield Rust product (was: assess-and-document of POC)*
