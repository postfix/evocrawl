# Constraint-Fit Red-Team — `ideal_modern_dast_architecture_unified_evolutionary_v3.md`

**Reviewer:** ConstraintFitRedTeam (independent second pass; the doc's §1 REV-01..28 is the authors' *own* internal review — this is not that).
**Scope:** Does the proposed architecture FIT the locked EvoCrawl product constraints, and how large is the delta from the shipped v1–v3 code?
**Method:** architecture §/line cited against `.planning/PROJECT.md` locked constraints and the real `src/` tree (read-only).
**Date:** 2026-07-16

---

## Verdict

**ADOPT AS DIRECTIONAL NORTH-STAR — DO NOT ADOPT AS-WRITTEN AS THE CONFORMANCE CONTRACT.**

The architecture's *principles* are compatible with the locked constraints (native-HTTP-first, one execution chokepoint, non-destructive defaults, seeded reproducibility) and largely mirror decisions EvoCrawl already made. But three things block a clean adoption:

1. **The document is internally inconsistent about whether the browser is required** (§3.1/§1.2 "expensive, targeted, when justified" vs §26 "nine *inseparable* capabilities" incl. state-aware browser execution + closing conformance clause line 2376). Under the §26 reading, the shipped single-static-musl default build "is not this architecture" — a direct collision with a locked constraint. → **BLOCKER-1.**
2. **The central asset is a net-new versioned semantic model + execution core that *replaces*, not extends, the shipped flat frozen `AttackSurface`.** Adoption is a data-plane rewrite (~8 of 21 crates net-new and load-bearing), not an increment. → **MAJOR-1.**
3. **The "universal execution service" preserves the send-monopoly *principle* but multiplies the number of send planes** (native HTTP, browser, raw transport, OAST, protocol adapters), which the current single-file/source-scan monopoly cannot police. → **MAJOR-2.**

Determinism (§3.4/§23/REV-23) and black-box + non-destructive defaults (§13/§19.1) are **reconcilable** with the locked constraints — the architecture is honest there and matches the code's own posture — provided reversible-writes and persistence stay opt-in (they currently are; see MAJOR-3 for the honesty gap).

---

## 1. Single-static-musl default vs. browser-centrality

### Locked constraint (PROJECT.md §Product Constraints, Key Decisions)
> "Default build = ONE static `x86_64-unknown-linux-musl` binary (rustls, no C/OpenSSL/*-sys/browser). The browser is an OPT-IN out-of-process sidecar, **never required**." (PROJECT.md:50–52, Key Decisions row on Tier-5).

Grounded in code: `Cargo.toml:1–8` (workspace: `evocrawl` core NEVER depends on `evocrawl-sidecar`; graphs "physically disjoint", BUILD-06); `Cargo.toml:43,46` (reqwest `rustls-no-provider`, rustls `ring`); `Cargo.toml:69` (`default = ["jstier2"]`, pure-Rust); browser lives only in `sidecar/` (`sidecar/Cargo.toml`, `sidecar/src/main.rs`) reached via `src/evo/sidecar_executor.rs` over dep-free JSON-stdio (`proto/`).

### Capability → default-buildable vs. sidecar/opt-in map (§26 nine capabilities)

| # | §26 capability | Default single-static-musl buildable? | Notes / evidence |
|---|---|---|---|
| 1 | Cooperative evolutionary whole-application crawling | **DEFAULT** (extends `src/evo/*`, `src/crawl.rs`, `src/frontier.rs`) | Pure-Rust GA already ships (`evo/mod.rs`). Surface-collection + sequence-evolution both present. |
| 2 | Unified but typed semantic model (projections) | **DEFAULT** (pure data) but **NET-NEW** | Buildable without a browser; but does not exist — see MAJOR-1. |
| 3 | **State-aware browser execution** | **SIDECAR / OPT-IN ONLY — breaks single-static if promoted to default** | Correctly opt-in today (`sidecar/`, `--sidecar`). §26 lists it as *inseparable* → the collision (BLOCKER-1). |
| 4 | Protocol-neutral operation & resource reconstruction (REST/GraphQL/WS/gRPC/SOAP) | **PARTIAL**: REST/HTTP default; GraphQL/WS parse default-buildable; **gRPC/SOAP risk *-sys/C or protobuf deps** | Must be feature-gated like `jstier4_qjs` to hold musl-static (MINOR-1). REST/GraphQL are net-new but musl-clean. |
| 5 | Versioned control-state model (overlays, belief, revisions) | **DEFAULT** (pure data) but **NET-NEW** | Buildable browser-less; does not exist. |
| 6 | Universal isolated execution service | **DEFAULT core + browser worker opt-in** | Core envelope/capsule runtime is pure-Rust; browser executor is the only non-default plane. Extends `harness.rs` (MAJOR-2). |
| 7 | Replayable mixed-executor state recipes (Pareto archive) | **DEFAULT to *store*; browser recipes need sidecar to *replay*** | Recipe data structure is pure-Rust; recipes that "mix browser" (§8.17) are unreplayable browser-less → degrade honestly via §9.3/§22. |
| 8 | Relational authorization + language-neutral invariant testing | **DEFAULT** | IDOR extends `detect/idor.rs`; invariant engine (§14) net-new, pure-Rust. |
| 9 | Evidence-grounded validation + *optional* bounded semantic assistance (LLM) | **DEFAULT core; LLM must be external/out-of-process** | Oracles pure-Rust. §3.4/§18 keep the LLM optional and non-executing; an in-process model runtime would break musl-static — architecture already says model runtimes are isolated workers (§4.1), so compatible. |

**Result:** 7 of 9 capabilities are default-buildable browser-less. Only cap.3 (and the replay half of cap.7) require the sidecar. This is *fully consistent* with the locked "browser never required" — **as long as the doc admits browser-less conformance.** It does not.

### Is the architecture honest that the browser stays opt-in? — NO (BLOCKER-1)

The doc says three different things:

- **§1.2 (line 60):** "Native HTTP exploration is the default; a real browser is an expensive, targeted capability." ✅ matches constraint.
- **§3.1 (lines 146–158):** browser only "when justified" + "scheduler MUST account separately for request budget and browser-seconds budget." ✅ matches constraint (native-first).
- **§26 (lines 2317–2321):** "built around **nine inseparable capabilities**" — #3 is "state-aware browser execution."
- **§25.10 MVP (lines 2300–2302, 2310):** MVP *includes* "browser and native HTTP execution", "SPA targets", "reflected, stored, and **DOM** XSS confirmation" — DOM XSS is browser-only. These are in-MVP, not deferred.
- **§26 closing conformance clause (line 2376):** "**If an implementation models only network operations, it is not this architecture.**"

Line 2376 + "inseparable" (2317) + the MVP bundling (2300–2310) mean: an implementation that ships the default browser-less single-static binary does not conform to this architecture. That is a **direct contradiction of the locked constraint** that the default build is browser-less and the browser is "never required."

The architecture *does* contain the escape hatch — the capability registry (§9.3, REV-08, lines 1146–1159) and coverage statuses (§22.2, "unsupported / unavailable / degraded", lines 2062–2074) let an implementation report browser capability as unavailable and still be honest. **But §26 and the MVP boundary never invoke it.** As written, the strongest normative section of the document overrides its own degradation mechanism.

**BLOCKER-1 — The architecture silently promotes the browser from opt-in to *required*.** §26 "inseparable" + line 2376 + §25.10 MVP make browser execution a conformance requirement, contradicting PROJECT.md:52 ("never required") and the single-static default.
**Fix (small):** amend §26 to state the nine capabilities are the *complete* target surface but a conforming deployment MAY report any capability (esp. #3) as `unavailable` via §9.3/§22 and remain conformant at reduced coverage; redraw the §25.10 MVP so browser/SPA/DOM-XSS are an *opt-in MVP profile*, with a browser-less native-HTTP profile as the default MVP. Delete/qualify line 2376 ("models only network operations") — as written it forbids the shipped product.

---

## 2. Send-monopoly fit

### Locked constraint
> "Send-monopoly — every send through one gated harness (scope→method→destructive→budget→rate)." (PROJECT.md task context; shipped as `src/detect/harness.rs`.)

Grounded: `harness.rs:1–5` ("the ONLY file under `src/detect/` that may import reqwest or call `.send()`/`.execute()`"); gate chain enforced per-inject (`harness.rs:214–219, 233 inject / 247 inject_as / 323 submit_form_multi / 427 replay_as / 494 observe`); evo egress routes through the harness, not reqwest (`evo/default_executor.rs:10–13`, `evo/execute.rs:214–224` bypass is a `#[cfg(test-bypass)]` negative control only); enforced statically by `.smtc/analyzers/send-monopoly.yaml` (taint sources = modules `detect`,`evo`; sinks = `send`,`execute`).

### Does §7 map onto the existing harness? — PRINCIPLE YES, IMPLEMENTATION = REWRITE + DILUTION RISK (MAJOR-2)

§7.1 (line 604): "No crawler, protocol adapter, LLM helper, attack engine, validator, or cleanup worker may interact with the target directly. All target interactions pass through one policy-enforcing execution service." — this *is* the send-monopoly, generalized. Good directional fit.

But two structural facts make it a rewrite, not a re-label:

1. **The service is multi-executor.** §4 / §7 list Native HTTP **| Browser | Raw Transport | Protocol Adapters | OAST | Waits**. The current monopoly is *one gate function in one file*, provable by a *single-file source-scan / 2-source taint spec*. A service with raw-transport + OAST + N protocol adapters has **N send sites**, each of which must independently be brought under the envelope/lease/effect gate. The `send-monopoly.yaml` spec (sources capped at 2 module scopes) does not scale to that shape and would need to become a runtime-envelope discipline, not a static import check.
2. **The browser plane already dilutes the monopoly today.** `evo/sidecar_executor.rs:16–18`: the sidecar "issues no HTTP itself — the only egress is the browser's, which the sidecar gates *client-side via CDP interception*." So egress is **already two-plane** (Rust harness for HTTP; CDP interception for the browser), and the SMTC spec covers only `detect::`/`evo::` reqwest — **not** the browser's actual network egress. §7 formalizes this reality and *adds more planes* (raw transport, OAST). The monopoly is preserved as a *policy plane* but is enforced by convention across processes, not by one function.

The concrete rewrite: `harness.rs` today is `ScanConfig` + a per-inject gate chain returning `HarnessResult`. §7 requires `ExecutionEnvelope` (§7.2, 20 fields incl. read/write sets, leases, cleanup_obligations, effect classes), `ExecutionCapsule` (§7.3, lease unit of isolation), an 8-state execution lifecycle (§7.4), classified retries (§7.5), and durable cleanup (§7.6). None of that exists. `Identity` (harness.rs:24–36, isolated client+jar+auth) partially maps to actor/tenant leases, but envelopes/capsules/leases/cleanup are net-new.

**MAJOR-2 — Send-monopoly principle preserved but implementation is a harness rewrite, and the number of send planes grows (raw transport + OAST + per-adapter), which the current single-file/static-taint enforcement cannot cover.** Browser egress already sits outside the Rust monopoly (CDP plane), a precedent the architecture extends. **Fix:** make "every executor is a monopoly member" an explicit conformance rule; replace the single-file source-scan with a runtime envelope-admission gate + per-executor egress attestation, and extend the SMTC spec to enumerate every executor entry point (not just `detect`/`evo`).

---

## 3. Black-box + non-destructive-default reconciliation

### Locked constraints
> "Black-box only — no target instrumentation." + "Non-destructive by default — destructive/write actions are opt-in." (PROJECT.md task context; shipped: `src/destructive.rs` blocklist + default-deny, `evo/default_executor.rs:49–60` `submit_forms` default `false` mapping to `allow_destructive`, IDOR replay GET-only `detect/idor.rs:29–32`).

### Black-box — CONSISTENT
The architecture is black-box-honest: §2.3 non-goals (lines 134–142) explicitly disclaim "infer source-level code coverage without instrumentation" and "prove complete coverage"; §25.1 (line 2178) "instrumentation is used for measurement only and is unavailable to the scanner's search logic unless a separate grey-box condition explicitly enables it." This matches PROJECT.md's deferral of grey-box instrumentation (PROJECT.md:73–75). No conflict.

### Non-destructive default — CONSISTENT *by table*, but the flagship engine's best mode is a gated write (MAJOR-3 honesty gap)

§19.1 effect classes (lines 1947–1955) default table:

| Class | Default | Reconciles with locked "non-destructive default"? |
|---|---|---|
| Passive / Read-only | Enabled | ✅ = current crawl/observe/GET-replay |
| **Reversible write** (scanner-tagged temp resource) | **Controlled** | ✅ *iff* "Controlled" = opt-in gate (maps to `allow_destructive`) — NOT default-on |
| Externally visible (email/SMS/webhook) | Disabled unless approved | ✅ |
| Destructive (delete non-scanner data, publish, payment) | Disabled | ✅ = `destructive.rs` blocklist |
| Resource-intensive | Disabled | ✅ = budgets/rate (`ratelimit.rs`, harness budget gate) |
| Raw protocol ambiguity (smuggling/desync) | Dedicated approval + transport | ✅ (net-new transport-raw, gated) |

So the *default posture* is compatible: reads enabled, writes/destructive gated. The reconciliation holds **provided "Controlled" is implemented as opt-in** (as `allow_destructive` already is).

**The gap:** §13.2 (line 1452) "scanner-created fresh resources are **preferred**" and §13.5 core experiment (line 1495) `create_or_bind_fresh_resource(...)` make **resource creation the preferred/normal path of the flagship IDOR/BOLA engine**. That is a reversible-write = "Controlled" = *off by default*. Therefore, in the default non-destructive profile, the MVP's headline "current relational multi-user IDOR/BOLA engine" (§25.10 line 2308) **silently degrades to existing-resource GET differential replay — i.e. essentially today's v2 same-object detector** (`detect/idor.rs`), not the create/rebind/cleanup engine §13.5 describes. The doc never states this degradation.

Separately, §7.6 (lines 686–695) makes cleanup a **durable obligation** with persistence, retries, deadlines, quarantine; §5.1 (line 283) requires a "durable execution-state store." The shipped product is **stateless by default** — persistence (redb) is a v4 *opt-in, off-by-default* flag (PROJECT.md:39, `Cargo.toml:86` "persist (redb) remains a v2-optional/experimental flag — intentionally not declared"). Durable cleanup/evidence stores as MUSTs push persistence into the default path.

**MAJOR-3 — Reversible-write/create-cleanup and durable cleanup+evidence stores are compatible with the constraints only if kept opt-in, but the doc (a) makes created resources the *preferred* mode of the flagship BOLA engine without flagging that the default-safe profile degrades it, and (b) states durable execution-state/evidence stores as MUSTs, implying persistence in a product that is stateless-by-default.** **Fix:** state explicitly that the default-safe profile runs BOLA in existing-resource read-differential mode (create-mode is an opt-in write capability); and mark durable execution-state / evidence stores as required *only when* reversible-write or resumability is enabled, else in-memory (musl-clean), matching the redb-opt-in posture.

---

## 4. Determinism

### Locked value
> "Deterministic/seeded." (PROJECT.md task context; shipped: `evo/mod.rs:15–23` single seeded `ChaCha8Rng`, sorted-generation barrier; `evo/execute.rs:24–26` outcome a pure function of seed+canned responses.)

### CONSISTENT — no contradiction (recorded as a non-finding / MINOR clarification)
REV-23 (line 49) and §3.4 admit "absolute determinism [is] impossible" for black-box targets and instead require "**seeded, reproducible search decisions and evidence capture; measure target flakiness and promote only replay-stable states.**" This is **exactly** the posture the shipped code already documents: `evo/mod.rs:22–23` — "Live runs are replayable-after-the-fact via the logged seed (best-effort), **not** bit-reproducible — only seed + canned/stub responses are (RT:MAJOR-6)."

The project value is "seeded determinism of the *scanner's decisions*", not "determinism of the *target*". The architecture draws the same line. **No conflict.** If anything the architecture is *more* rigorous (flakiness measurement, replay-stability gating) than what ships today, and that is a welcome extension, not a contradiction.

---

## 5. Delta from shipped code — INCREMENT or REWRITE?

### Central-asset delta (the decisive question)
- **Shipped:** a **flat, frozen `AttackSurface`** (`src/report.rs:227–252`) built from a `CrawlReport`, listing pages/forms/normalized endpoints (`src/surface.rs`) + additive `EvoProvenance` (`report.rs:54–74`). It is a serde struct, **frozen before scanning** (ENGINE-04a: `detect/mod.rs:8`, "the surface is frozen before scanning; no re-crawl occurs"), consumed by `detect::run_scan(surface: AttackSurface, ...)` (`detect/mod.rs:168–173`) which loops detectors over candidates once.
- **Architecture:** a **versioned semantic model** with synchronized typed projections (§10.1), atomic multi-projection transactions (§10.3), evidence admission (§10.2), control-state identity *separate from* actor overlays and belief states (§6.3–6.4), a **typed dependency hypergraph** (§6.8), **resource identity hypotheses** with merge/split/lineage/invalidation (§6.7), target-revision pinning + drift (§6.1), and continuous discovery *during* pinned campaign epochs (REV-05, REV-24).

This is a **REWRITE of the data plane, not an increment.** It also *inverts a shipped invariant*: ENGINE-04a freezes the surface and forbids re-crawl during a scan; the architecture's model **mutates during campaigns** (revision-pinned, atomically updated). `detect::run_scan`'s "frozen surface, flat candidate list" contract must be replaced by revision-pinned campaigns querying a live versioned store. The existing subsystems survive as *inputs/adapters* feeding a net-new core.

### Component delta table (§23.1 21 crates → shipped `src/`)

| §23.1 crate | Status | Grounding in `src/` |
|---|---|---|
| `model-contracts/` (typed IDs, states, ops, resources, invariants) | **NET-NEW** | No typed-ID/enum contract crate today; types are per-module structs (`surface.rs`, `report.rs`, `evo/gene.rs`). |
| `scan-control/` (lifecycle, policy, budgets, capability registry) | **EXTENDS** (partial) | Budget/scope/destructive/rate exist (`detect/harness.rs` ScanConfig, `scope.rs`, `destructive.rs`, `ratelimit.rs`, `config.rs`, `main.rs`); lifecycle epochs + **capability registry net-new**. |
| `target-revision/` (fingerprint + invalidation) | **NET-NEW** | No revision fingerprint / drift detection anywhere. |
| `actor-registry/` (principals, sessions, credential adapters, leases) | **EXTENDS** | `auth.rs`, `session.rs`, `oauth.rs`, `login.rs`, harness `Identity` (`harness.rs:24–147`) give isolated auth contexts; **principal↔session-generation model + rebinding (§6.2/REV-11) + leases net-new**. |
| `execution-core/` (envelopes, capsules, retries, waits, cleanup) | **EXTENDS → partial rewrite** | `detect/harness.rs` gate chain exists; **envelopes/capsules/leases/lifecycle/classified-retries/durable-cleanup net-new** (see MAJOR-2). |
| `transport-http/` | **EXISTS** | `detect/harness.rs` send path + `fetch.rs` + reqwest-rustls (`Cargo.toml:43`). |
| `transport-raw/` (exact framing) | **NET-NEW** | No raw-socket framing; reqwest only. |
| `browser-worker/` | **EXISTS** | `sidecar/` (chromiumoxide) + `proto/` + `evo/sidecar_executor.rs`. |
| `protocol-adapters/` (REST/GraphQL/WS/gRPC/SOAP/event) | **PARTIAL** | REST/HTTP via `crawl.rs`/`extract.rs`; **GraphQL/WS/gRPC/SOAP/event net-new** (musl risk MINOR-1). |
| `recon/` (evidence fusion + candidate gen) | **EXTENDS** | Discovery in `jsanalyze.rs`, `extract.rs`, `ladder.rs`, `handlers.rs`, `qjs.rs`; **provenance/confidence/freshness evidence fusion (§9.1/REV-03) net-new**. |
| `surface-collector/` (low-cost links/forms/routes/events) | **EXTENDS** | `crawl.rs`, `frontier.rs`, `extract.rs`, `surface.rs`. |
| `evolutionary-crawler/` (pops, fitness, selection, variation, repair, restoration) | **EXISTS** (extends) | `evo/mod.rs`, `evo/fitness.rs`, `evo/gene.rs`, `evo/deps.rs`, `evo/execute.rs`, `evo/*_executor.rs`; **restoration recipes + multi-objective QD archive (§8.11, REV-27) partial/net-new**. |
| `semantic-planner/` (optional typed LLM proposals) | **NET-NEW** | No LLM boundary today. |
| `world-model/` (event admission, reconciliation, graph revisions) | **NET-NEW (load-bearing)** | Replaces the flat `report.rs`/`surface.rs` model — the biggest single delta. |
| `scheduler/` (weighted fair queues + leases) | **EXTENDS** | `frontier.rs` + `ratelimit.rs`; **weighted-fair-queue/aging/queue-budgets (REV-09) + leases net-new**. |
| `campaign-runtime/` (DAG compile + execute) | **EXTENDS** | `detect/mod.rs` `run_scan` + `DetectorRegistry` (flat loop); **campaign DAG + epochs net-new**. |
| `authz-engine/` (relational authz + IDOR/BOLA) | **EXTENDS** | `detect/idor.rs` (same-object GET differential); **relation matrix (§13.3) + created resources + rebinding net-new** (v4 cross-object IDOR is a step toward this). |
| `invariant-engine/` (DSL/IR, generation, execution, shrinking) | **NET-NEW** | No property/invariant engine (§14). |
| `oracle-registry/` (family-specific validation) | **EXTENDS** | `detect/xss.rs`, `detect/idor.rs`, `detect/findings.rs` are informal family oracles; **registry + declared controls + finding lifecycle (§15) net-new**. |
| `evidence-store/` (immutable evidence + redaction) | **NET-NEW** | `findings.rs` `ReproducibleRequest` redaction exists (`harness.rs:618–643`) but **no immutable evidence store/admission**. |
| `knowledge-projector/` (human/model-readable views) | **NET-NEW** | None. |
| `reporting/` (findings, coverage, reproducible bundles) | **EXISTS** (extends) | `report.rs` + `detect/sarif.rs`; **coverage dimensions/statuses/gaps (§22) net-new**. |

**Tally: ~6 EXIST (some extend), ~7 EXTEND, ~8 NET-NEW.** Crucially, the net-new set — `world-model`, `model-contracts`, `evidence-store`, `invariant-engine`, `target-revision`, `semantic-planner`, `knowledge-projector`, `transport-raw` — is the architecture's **load-bearing spine** (the "central asset" of §26, lines 2329–2347). The existing subsystems (crawl, evo, detect, sidecar, auth) are real and reusable but become *feeders* into a data-plane + execution-core that must be built from scratch.

**MAJOR-1 — Adopting the unified versioned semantic model is a REWRITE of the data plane and execution core, not an increment on the shipped flat frozen `AttackSurface`.** ~8 of 21 crates are net-new and load-bearing, and the ENGINE-04a frozen-surface / one-pass `run_scan` invariant is *inverted* (model mutates during revision-pinned campaigns). **Fix / roadmap guidance:** sequence adoption as (a) introduce `model-contracts` + a minimal `world-model` behind the existing `AttackSurface` as a projection, (b) migrate `detect::run_scan` to revision-pinned campaigns, (c) grow authz/oracle/invariant engines on top — each a milestone, not a single cutover. Do NOT frame this as "extend v3"; it is a v-next platform.

---

## Findings summary

| ID | Severity | Title |
|---|---|---|
| BLOCKER-1 | **BLOCKER** | Architecture silently promotes the browser from opt-in to *required* (§26 "nine inseparable" + line 2376 "models only network operations → not this architecture" + §25.10 MVP), contradicting the locked single-static-musl / "browser never required" constraint. |
| MAJOR-1 | **MAJOR** | Unified versioned semantic model is a data-plane + execution-core REWRITE (~8/21 crates net-new, load-bearing), not an increment on the flat frozen `AttackSurface`; inverts the ENGINE-04a frozen-surface invariant. |
| MAJOR-2 | **MAJOR** | §7 "universal execution service" preserves the send-monopoly *principle* but multiplies send planes (native HTTP, browser, raw transport, OAST, per-adapter); the current single-file/2-source-taint monopoly enforcement cannot cover it, and browser egress already sits outside the Rust monopoly (CDP plane). |
| MAJOR-3 | **MAJOR** | Non-destructive default holds *only if* reversible-write stays opt-in, but the flagship BOLA (§13.5) makes created resources its *preferred* mode without flagging that the default-safe profile degrades it to existing-resource GET differential; durable cleanup/execution-state/evidence stores are stated as MUSTs, implying persistence in a stateless-by-default product (redb is v4 opt-in). |
| MINOR-1 | MINOR | Protocol adapters cap.4 (gRPC/protobuf/SOAP) risk pulling `*-sys`/C/non-musl deps into "default" coverage; must be feature-gated like `jstier4_qjs` to hold musl-static. Architecture keeps adapters pluggable but never states the musl-static constraint on them. |
| MINOR-2 | MINOR | Determinism (§3.4/REV-23) is *consistent* with the project's seeded-determinism value and matches the shipped evo honesty (best-effort replay, not bit-reproducible) — recorded to prevent a false "conflict" reading; the architecture is if anything stricter (flakiness gating). |
| MINOR-3 | MINOR | 21-crate refactor from a 1-package (+2 member) workspace is large structural churn; architecturally allowed (§4.1 single-host OK, §23.2 infra behind traits) but a real cost to price into the roadmap. |

**Constraints checked, break status:**
- Single-static-musl default / browser-never-required → **BROKEN as-written** (BLOCKER-1); fixable via §9.3/§22 escape hatch the doc already owns but doesn't invoke.
- Send-monopoly → **preserved in principle, diluted/rewritten in practice** (MAJOR-2).
- Black-box → **held** (consistent, MINOR-2 style clarity).
- Non-destructive default → **held if reversible-write stays opt-in**; honesty gap on flagship-BOLA degradation + persistence-by-default implication (MAJOR-3).
- Determinism → **held** (MINOR-2).
