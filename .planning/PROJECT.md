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

## Current Milestone: v8.0 OAST & blind/out-of-band injection

**Goal:** Extend the shipped v7 injection suite with the **blind / out-of-band** variants it deferred by name: add an out-of-band interaction capability (OAST) so the scanner confirms vulnerabilities the target reveals only via **timing** or an **external callback**, over the same v6-recovered protocol surface (HTTP + OpenAPI/REST + GraphQL + WebSocket), through the one gated `Harness` chokepoint. Ships blind SQLi/cmdi (time-based + OOB), SSRF, OOB XXE, and RFI — each with a real oracle + honest §9.3 coverage status; the single-static-musl default binary stays **byte-unchanged** (OAST client + listener feature-gated). First out-of-band capability in the product.

**OAST collaborator model (co-driver, v8.0 kickoff):**
- **Default — external-compatible client:** outbound polling against an interactsh-compatible / Burp-Collaborator-style collaborator; the static binary needs only a URL + token, no inbound server (deployability preserved).
- **Opt-in built-in listener (feature-gated):** self-hosted DNS/HTTP callback capture for self-contained OOB, off the default binary (sidecar/persist pattern).

**Target features:**
- **Time-based blind SQLi + cmdi:** response-time differential / statistical inference (SLEEP/`sleep` timing oracles); collaborator-independent, lands first (risk-first ordering).
- **OOB-callback blind SQLi + cmdi:** payload induces a target→collaborator interaction, correlated by a unique per-probe token.
- **SSRF oracle:** confirm a target-initiated request to the collaborator (canonical OAST family).
- **OOB XXE oracle:** external-entity callback confirmation.
- **RFI oracle:** remote file inclusion where an attacker-controlled include reaches the collaborator.
- **Deterministic OOB correlation:** unique-token minting + poll/match under the seeded-RNG test discipline; honest coverage when no collaborator is configured (`PolicyBlocked` / `Unavailable`, never a false-negative claim).
- Single-static-musl default (byte-unchanged) + one gated send chokepoint + black-box discipline + no-oracle-bypass + read-safe/non-destructive payloads + per-family firing negative controls all held throughout; any noisy/heavy OOB machinery feature-gated.

**Explicitly deferred beyond v8.0:** auth/session vuln families (JWT, OAuth-flow abuse, session fixation, CSRF, CORS, mass-assignment) → v9; business-logic/workflow families → v10; mutating/destructive OOB (payloads that write/delete target state; needs `allow_destructive` + cleanup); collaborator protocols beyond interactsh/Burp-style; evolutionary API/schema operation discovery (planned future milestone); the full typed-dependency hypergraph + the rest of the over-engineering cluster (guardrail 4); non-Linux release engineering.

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

### Validated (v5.0 — State-aware relational authorization, SHIPPED 2026-07-17)

**v5.0 (19 requirements)** — all validated (PRINCIPAL ×2 / REVISION ×4 / STATE ×4 / AUTHZ ×5 / OUT-08 /
SEC-06 / BUILD-09/10): principal relation model (`RelationAttrs` + `RelationClass::derive` over the 8 §13.3
rows), target-revision pinning + drift-aware resume, the one new primitive (actor-independent `ControlState`
vs per-actor `ActorStateOverlay`, equality-only collapse ⇒ BOLA differential sound), and a widened
relational-authz matrix (cross-tenant / read-only BFLA / operator-gated lifecycle) under a generalized
honesty contract with an 8-row coverage table. **No new crate** (Cargo.lock byte-unchanged; persist adds
only redb); 341 (default) / 352 (`persist`) tests green; send-monopoly + banned-dep-class gates held with
firing negative controls; independent security review **PASSED** (no High/Critical; 3 Info tracked);
MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v6.0 — Protocol reconstruction, SHIPPED 2026-07-17)

**v6.0 (7 phases, 33–39)** — protocol-aware reach delivered: a uniform `ProtocolAdapter` contract (§9.2,
no adapter bypasses the gated send chokepoint) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) +
WebSocket adapter + honest §9.3 capability registry; typed dependency edges grown finding-gated from
`evo/deps.rs`. All adapters feature-gated so the single-static-musl default binary is byte-unchanged; a
latent `ws_send` scope-gate bug was found + regression-tested during P37. default 342/0, proto-ws 360/0,
full-proto 386/0; graph byte-unchanged; banned-dep + isolation gates PASS; independent security review
**PASSED** (no High/Critical); MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v7.0 — Injection oracle suite, SHIPPED 2026-07-17)

**v7.0 (6 phases, 40–45)** — server-side injection detection breadth delivered: seven in-band black-box
oracles (SSTI / reflected-cmdi / open-redirect / path-traversal / SQLi error+boolean / NoSQLi /
header-host) over the shipped + v6-recovered protocol surface, reusing the v2 detect engine + the one gated
`Harness` (zero new egress). **Zero new crates**; one off-by-default `inject` feature ⇒ default binary
byte-unchanged (local `nm` cfg-coverage gate; cargo-tree before==after). Honest §9.3 coverage (cmdi +
header/host `Degraded`; `NotObserved`≠`NotPresent`); blind/OOB deferred to v8. default 346/0, inject 424/0,
inject,proto 437/0; send-monopoly held (fires under `test-bypass`). Independent security review **PASSED**
(0 High/Critical; 1 Medium — char-boundary panic on hostile bodies — found + fixed at close 9ea96ed;
1 Info inherited); MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Out of Scope for v8.0 (deferred to later milestones)

- **Auth / session vuln families** (JWT alg/none + OAuth-flow abuse, session fixation, CSRF, CORS,
  mass-assignment) — v9.0 (next detection-breadth increment).
- **Business-logic / workflow families** (typed invariants, workflow bypass, source-to-sink chains) — v10.0.
- **Mutating / destructive OOB injection** (payloads that write/delete target state, or store-then-exfil
  chains) — blocked by the send-monopoly method + destructive gate; needs `allow_destructive` + cleanup obligations.
- **Collaborator protocols beyond interactsh / Burp-Collaborator-style** (custom DNS-only rigs, cloud-provider
  metadata mocks) — ship only when a target demands it.
- **Evolutionary API/schema operation discovery** (GA ↔ protocol-recovery cooperative loop) — the co-driver
  audit finding; still a planned future milestone.
- **Full typed dependency hypergraph** (§6.8) + the rest of the over-engineering cluster — deferred until a
  finding earns it (guardrail 4).
- **New protocol families** (gRPC/protobuf, AsyncAPI, WSDL/XML) — ship an adapter only when a target demands it.
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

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
| v6.0 = protocol reconstruction: uniform `ProtocolAdapter` contract (§9.2) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) + WebSocket adapter + honest capability registry (§9.3); typed dependency edges grown finding-gated | Next capability-dependency increment on the north-star trajectory (v3 evo + v5 model): the crawler can now reach relational/state surface but is blind to API/WS surface a modern app exposes. Adapters are feature-gated so the single-static-musl default is byte-unchanged; "no adapter bypasses the universal execution service" folds directly into the send-monopoly guardrail; honest capability status folds into the coverage guardrail. gRPC/AsyncAPI/hypergraph deferred until earned | Accepted (v6.0 kickoff 2026-07-17, co-driver) |
| v7.0 = injection oracle suite: per-class black-box oracles (SSTI / open-redirect / path-traversal-LFI / SQLi error+boolean / NoSQLi / header-host / reflected-cmdi) over the v6-recovered protocol surface; blind/OOB deferred to v8 | First detection-breadth increment since v2 (XSS/IDOR). Each family ships only with a real in-band oracle + honest coverage status; reuses the v2 detect engine + send-monopoly harness so the single-static-musl default stays byte-unchanged; deterministic/differential/reflection oracles only keeps the FP contract honest before OAST (v8) unlocks blind/OOB | Accepted (v7.0 kickoff 2026-07-17, co-driver) — north-star §v7 |
| v8.0 = OAST & blind/out-of-band injection: opt-in collaborator (external interactsh/Burp-compatible client default + feature-gated built-in listener) unlocking time-based blind SQLi/cmdi, OOB blind SQLi/cmdi, SSRF, OOB XXE, RFI | Completes the injection story v7 deferred BY NAME; the product's first OOB capability. Kept opt-in/feature-gated so the single-static-musl default stays byte-unchanged and deployable (the collaborator is the only component that reaches outside, like the Tier-5 sidecar); every OOB send still executes through the one harness chokepoint; each family ships only with a real oracle + honest coverage + a firing negative control | Accepted (v8.0 kickoff 2026-07-18, co-driver) — north-star §v8 |
| **Planned milestone — evolutionary protocol reconstruction** (not v7) | Audit finding (co-driver, 2026-07-17): v6's spec-free/introspection-free API recovery is **deterministic evidence-fusion + bounded probing** (`openapi.rs`/`graphql.rs::recover_from_surface`, `probe_fallback`), NOT the evolutionary search algorithm — which was correct per v6's OPENAPI-02/GRAPHQL-02 + the north-star's evidence-fusion framing for API recovery (the evo engine reconstructs STATE/sequences, shipped v3). GA-driven API/schema **operation discovery** (north-star §8 cooperative loop, evolved candidate ops/fields ↔ protocol recovery) is a genuine deferred capability | Scoped as a planned future milestone (ROADMAP trajectory table); NOT part of v7 injection suite |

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
*Last updated: 2026-07-18 — v8.0 (OAST & blind/out-of-band injection) kickoff: extend the v7 injection suite with blind/OOB variants (time-based + OOB blind SQLi/cmdi, SSRF, OOB XXE, RFI) via an opt-in OAST collaborator (external-compatible client default + feature-gated built-in listener); single-static-musl default byte-unchanged; one gated harness held. v7.0 SHIPPED+CLOSED. NEXT: requirements → roadmap → discuss-phase 46.*
