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

## Current Milestone: v4.0 Durability & Deep Detection

**Goal:** Burn down the v4 backlog — make the crawler *durable* (resumable frontier), the detection *deeper* (cross-object IDOR + full live-DOM XSS taint), and the interaction surface *wider* (file-upload/multipart) — without breaking the single-static-musl default or the black-box discipline.

**Target features:**
- **redb resumable frontier:** persistent, resumable crawl/evo frontier that survives interruption and restarts where it left off. Opt-in (persistence flag), off by default; redb is pure-Rust embedded so the single-static-musl default holds.
- **Cross-object IDOR:** object-enumeration BOLA across identities' surfaces — extends the v2 same-object IDOR detector to enumerate and differentially replay sibling objects.
- **File-upload / multipart interaction:** a new multipart send path so upload forms become exercisable and the paper's w3 fill reward returns to the evo harness. Routes through the v2 send-monopoly gates (no bypass).
- **Full live-DOM XSS taint:** real taint tracking in the opt-in Tier-5 browser sidecar beyond today's execution oracle. Sidecar-only; never touches the default build.
- Single-static-musl default and black-box fitness discipline both held throughout.

**Explicitly deferred beyond v4.0:** grey-box target instrumentation (DB-binlog form-submission reward + Xdebug/Coverband code-coverage fitness = lab-mode fidelity); non-Linux (Windows/macOS) release engineering. The Linux musl static default remains the target.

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

**v3.0 Evolutionary Crawl (SHIPPED 2026-07-15)** — all 16 requirements validated: paper-grounded GA interaction-sequence search (genes/crossover/mutation/fitness), black-box fitness proxies (canary-echo primary + calibration gate), dependency tracking + gene elimination, evo-discovered surface integrated into crawl frontier + v2 detection engine, hybrid substrate (single-static default + opt-in Tier-5 chromiumoxide sidecar with execution XSS + MutationObserver deps), seeded-RNG determinism. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v4.0 — Durability & Deep Detection, SHIPPED 2026-07-16)

**v4.0 (22 requirements)** — all validated: cross-object IDOR/BOLA (userC-triad honesty contract),
file-upload/multipart interaction (paper w3 restored), redb resumable frontier (off-by-default
`persist` feature), full live-DOM XSS taint (opt-in sidecar), honest v4 output + banned-dep-class CI
gate. Single-static-musl default + send-monopoly + black-box discipline held throughout. 276
(default) / 283 (`persist`) tests green; independent security review **PASSED** (no High/Critical, 2
Info closed with tests); MILESTONE-AUDIT = **PASS**. **ldd/reproducible-musl-release legs deferred to
CI (musl C toolchain absent in the build env; banned-dep-CLASS verified via `cargo tree`).** See
MILESTONES.md / MILESTONE-AUDIT.md.

### No active milestone

v4.0 shipped; next milestone TBD (post-v4 DAST-platform trajectory sketched in ROADMAP.md, governed
by the 8 adoption guardrails).

### Out of Scope for v4.0 (deferred to later milestones)

- **Grey-box target instrumentation** (the paper's DB-binlog form-submission reward + Xdebug/Coverband code-coverage fitness) — requires controlling+instrumenting the target; v4 stays black-box-proxy only. Optional lab/CI grey-box mode deferred.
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
| v4.0 = burn down the v4 backlog: redb resumable frontier (opt-in) + cross-object IDOR (object-enumeration BOLA) + file-upload/multipart interaction + full live-DOM XSS taint (sidecar) | Extends each v3 subsystem at its known limitation: crawl gains durability, IDOR gains sibling-object enumeration (v2 is same-object only), the evo/send harness gains a multipart send path (restores the paper's w3 reward), the Tier-5 sidecar gains real taint. Single-static-musl default + black-box discipline both held; grey-box lab fitness stays deferred | Accepted (v4.0 kickoff 2026-07-16, co-driver) |
| **North-star:** unified evolutionary DAST platform (`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`) adopted as *directional* vision, NOT as-written conformance | 3 converging independent red-teams (`docs/ideal_modern_dast_architecture_REVIEW.md`): the spine (evolutionary reconstruction, relational authz §13, family oracles, coverage honesty) is right and mostly already shipped, but as-written it silently requires the browser (breaks single-static-musl), leaves "all DAST vulns" unearned, and mandates a 21-crate data-plane rewrite. Adopt incrementally under 8 guardrails; grow vuln coverage per-class; IDOR/BOLA = first campaign family, not the center | Accepted (2026-07-16, co-driver) — governs v5+ trajectory |

## Context

- **Regime:** brownfield (Rust); a real, shipped codebase in `src/` (≈27 modules incl. `detect/` + `evo/`; 221 default / 233 jstier4_qjs tests as of v3.0 close). The POC remains idea-reference only. The codebase-archaeologist is active.
- **Reference:** `.planning/reference/evocrawl-poc/` — the SMTC-grounded map of the original EvoCrawl (what its crawl engine, auth, feedback loop, and detectors actually do). Mine it for *ideas* (fitness signals, IDOR triad diffing, form/input exercising, per-app login) and for *anti-patterns to avoid* (no dep pinning, hardcoded env, silent-failure orchestration — see its LANDMINES.md).
- **North-star architecture:** `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (vision) + `docs/ideal_modern_dast_architecture_REVIEW.md` (architect review + adopt/defer guardrails) + `.planning/architecture-review/` (3 red-team passes). v4.0 is the first increment; the post-v4 trajectory is sketched in ROADMAP.md. Guardrails: browser/OAST/persistence stay opt-in; send-monopoly stays one chokepoint; every vuln family ships only with a real black-box oracle + honest coverage status; the unified model grows one primitive at a time (no big-bang rewrite); over-engineering deferred until a finding earns it.
- **Config:** interactive mode, standard granularity, full quality gates (research + plan-check + verifier), planning docs committed. `.planning/config.json`.
- **Substrate note:** SMTC first-classes Rust; daemon up. LSP semantic layer was cold through v3 — re-probe at phase-execution start and cap cert tiers at Structural if still cold (cargo build/test/clippy is authoritative for Rust).

## Evolution

Evolves at phase transitions and milestone boundaries.

**After each phase transition:** requirements validated → move to Validated with phase ref;
invalidated → Out of Scope with reason; new ones → Active; decisions → Key Decisions;
"What This Is" drifted → update.

**After each milestone:** full review; Core Value still right?; audit Out of Scope; update Context.

---
*Last updated: 2026-07-16 — v4.0 milestone kicked off; unified evolutionary DAST architecture adopted as directional north-star (reviewed + 3 red-team passes); v3.0 shipped + Validated.*
