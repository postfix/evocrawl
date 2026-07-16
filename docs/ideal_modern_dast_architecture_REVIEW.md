---
title: "Architect Review — Ideal Modern DAST Architecture (v3 unified evolutionary)"
reviews: docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md
author: architect
date: 2026-07-16
verdict: ADOPT AS DIRECTIONAL NORTH-STAR; DO NOT ADOPT AS-WRITTEN AS THE CONFORMANCE CONTRACT
red_team_passes:
  - .planning/architecture-review/coverage-redteam.md
  - .planning/architecture-review/constraint-fit-redteam.md
  - .planning/architecture-review/consistency-redteam.md
---

# Architect Review — Ideal Modern DAST Architecture

This is the independent review of `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`
(the "architecture doc"), a north-star specification for a unified evolutionary state-reconstruction
DAST platform in which IDOR/BOLA is one campaign family and the goal is to cover the full vulnerability
surface findable by DAST. The doc already carries an internal review (§1, REV-01..28); this is a
**second, independent pass** — one architect synthesis over **three independent red-team passes**
(coverage, constraint-fit, consistency), each grounded in the real shipped code.

## Verdict

**ADOPT the architecture as the project's directional north-star. DO NOT adopt it as-written as the
conformance contract.** All three red-teams converge on this independently:

| Pass | Verdict |
|---|---|
| Coverage | CONDITIONAL — adopt the reconstruction + reporting spine; reject the "all DAST vulns" framing and §17 as written |
| Constraint-fit | ADOPT AS NORTH-STAR — not as-written; one locked constraint broken (browser silently required), central model is a data-plane rewrite |
| Consistency | SHIP-WITH-CHANGES — internally coherent, but §26 "inseparable" contradicts §25.10 MVP; the "MVP" is 80-90% of the platform |

The direction is right and, encouragingly, **most of the adopted spine is already shipped in v1–v3**
(native-HTTP-first, cooperative evolutionary crawl, a single gated send chokepoint, evidence + seeded
determinism, family-specific oracles with negative controls, honest fidelity labels). The architecture
is best read as the **destination**, not the **contract**: we walk toward it one grounded increment at a
time, keeping every locked product constraint intact.

## What we ADOPT (the spine — and we already ship most of it)

| Architecture principle | Status in EvoCrawl today | Adopt |
|---|---|---|
| §3.6/§8 Cooperative evolutionary crawling is the primary algorithm | Shipped (v3 `evo::` + coordinator ESM) | Yes — it's our baseline |
| §3.1 Native-HTTP first, browser opt-in when justified | Shipped (default musl vs opt-in Tier-5 sidecar) | Yes |
| §7 One policy-enforcing execution service (send chokepoint) | Shipped (`detect::harness` send-monopoly + SMTC spec) | Yes — as a **principle**, not the envelope/capsule rewrite |
| §3.5/§22.2/REV-18 Evidence-first, coverage statuses, honesty | Shipped (`report::SignalFidelity`, docs guard, redacted reproducers) | Yes |
| §15 Family-specific oracles + negative controls + clean repetition | Shipped (XSS structural oracle; IDOR anon precondition; fireable controls) | Yes |
| §13 Relational authorization / BOLA as a campaign family over a shared model | Partial (v2 same-object IDOR; v4 P21 adds cross-object) | Yes — the right generalization; grow into it |
| §3.2/§6.3 State-not-URL; control-state vs actor-overlay separation | **Not yet** (flat `AttackSurface`) | Yes — the **one genuinely new primitive** worth adopting next |
| §14 Business logic as typed invariants; §16 source-to-sink chains | Not yet | Directionally — without the full IR/generator/shrinker engine up front |

## What we DO NOT adopt as-written (the guardrails)

These are the load-bearing corrections. Each cites the converging red-team finding.

1. **The browser MUST stay opt-in — never promote it to required.**
   §26's "nine inseparable capabilities" (incl. cap.3 state-aware browser execution), the closing
   clause "if an implementation models only network operations, it is not this architecture" (line
   2376), and the §25.10 MVP bundling browser/SPA/DOM-XSS all **silently break the locked
   single-static-musl default / "browser never required"** (PROJECT.md). *[ConstraintFit BLOCKER-1]*
   The doc already contains the fix it never invokes: the **capability registry (§9.3/REV-08) + coverage
   statuses (§22.2)**. Our adoption invokes them: the browser is a declared, opt-in capability; its
   absence is a reported coverage gap, not a conformance failure.

2. **"Covers all DAST vulns" must be EARNED per-class, not claimed.**
   §17 is non-normative ("may implement"), and §24's 32 acceptance criteria mandate **zero** injection/
   XSS/SSRF family — a scanner with none of them is "fully conformant." *[Coverage BLOCKER-2]* Injection
   is one undifferentiated bullet (SQLi/NoSQLi/cmd/LDAP/SSTI collapsed; SSTI unnamed; blind variants
   have only a self-down-weighted timing oracle). *[Coverage BLOCKER-3]* **Our adoption requires, per
   family: a normative capability declaration, a concrete black-box oracle, controls, effect class,
   default-on/off, and known blind spots — plus a vuln-class → coverage-status matrix (§22) so a report
   can honestly say which CWEs were tested.** No family ships until its oracle is real.

3. **Out-of-band vuln families (SSRF, blind SQLi/cmd, OOB XXE, RFI) require an OAST collaborator —
   which is opt-in and out-of-process, exactly like the sidecar.**
   OAST is load-bearing for ~5 families but architecturally unspecified (a §4 box + oracle tokens) and,
   as a self-hosted always-on service, contradicts the single-static self-contained deployment.
   *[Coverage BLOCKER-1]* Our adoption: OAST is a **declared opt-in capability** (like the Tier-5
   sidecar); without it, the OOB families report "requires OAST — not assessed," never a false clean.

4. **Do NOT dilute the send-monopoly into N send planes.**
   §7's universal execution service preserves the *principle* but multiplies executors (native HTTP,
   browser, raw transport, OAST, per-protocol adapters); our monopoly is one gate chain in one file
   policed by a 2-source SMTC taint spec that cannot police N executors. *[ConstraintFit MAJOR-2]* Note
   the browser sidecar's CDP egress **already** sits outside the Rust monopoly (mirrored gates over the
   wire) — a dilution precedent to contain, not extend. Every new executor/OAST channel MUST extend the
   gate chain + SMTC spec, never add a parallel unpoliced send path.

5. **The unified versioned semantic model is a data-plane REWRITE — adopt it incrementally, not
   big-bang.** §6/§10/§26 replace the shipped flat frozen `AttackSurface` (one-pass into
   `detect::run_scan`, the ENGINE-04a two-pass seam) with a mutable revision-pinned model; ~8 of the 21
   §23 crates are net-new and load-bearing, and it **inverts** the frozen-surface invariant.
   *[ConstraintFit MAJOR-1]* We add **one new model primitive at a time, each justified by a concrete
   finding it unlocks** — starting with control-state/actor-overlay separation — never a 21-crate
   refactor of a shipped 1-package (+2 member) workspace.

6. **Fresh-resource IDOR stays behind `allow_destructive`; the default profile is differential replay.**
   §13.2/§13.5 make scanner-**created** fresh resources the *preferred* mode, but a create is a
   reversible-write (off by default per the harness method gate) and overstates black-box reachability
   of a create/factory op. *[Coverage MAJOR-4 / ConstraintFit MAJOR-3]* Default-safe profile = existing-
   resource GET differential (≈ today's `idor.rs` + v4 cross-object enumeration); fresh-resource trials
   are an opt-in escalation.

7. **Defer the over-engineering cluster until a concrete finding justifies each piece.**
   The invariant IR engine (§14), dependency **hypergraph** (§6.8, vs our shipped edge-list
   `evo/deps.rs`), belief states (§6.4), resource lineage with merge/split (§6.7), Pareto/quality-
   diversity archive (§8.11/§8.15), and the 21-crate layout (§23) are gold-plating for a single-binary
   black-box scanner. *[Consistency MAJOR-2]* Each is a *later* increment, adopted only when a real
   limitation demands it.

8. **Reframe the MVP; split product-conformance from research-benchmark.**
   §26 "inseparable" forbids incremental adoption while §25.10 offers an MVP that is 80-90% of the
   platform — the doc contradicts itself. *[Consistency BLOCKER-1/BLOCKER-2]* Read §25.10 as a
   "target capability set (post-MVP)". The §25 benchmark (fixture layers × W1–W10 × B0–B7 × ~19
   ablations × seeds; B0–B7 ≈ 7 alternative crawlers to build) is research-paper-scale — split
   **product-conformance gates** (semantic, per-milestone) from the **research evaluation** (optional,
   paper-track). *[Consistency MAJOR-3]* Several §24 criteria are unfalsifiable (#22) or milestone-scale
   integration disguised as line items (#11, #30); #6≡#31 duplicate.

## Coverage matrix (from the coverage red-team)

Against OWASP Top-10 2021 + API Top-10 2023 + WSTG: **~11 covered, ~19 partial, ~6 missing.**
Notably weak or absent, and therefore explicit backlog for the vuln-coverage milestones:

- **Absent / implied-only:** open redirect; JWT (alg/none) + OAuth-flow abuse; mass-assignment write
  oracle; A06 component/version → CVE inventory; API10 unsafe upstream consumption; secret-in-JS
  exposure.
- **Present but unsound/contradictory oracle:** CSRF (no oracle; §13.4 preserves anti-CSRF tokens,
  but CSRF testing requires dropping them; token-absence ≠ sound oracle); deserialization/XXE
  ("safe canary" proves parser-reached, not exploitable — over-claims if reported "tested").
- **Named but collapsed / default-off:** SQLi/NoSQLi/cmd/LDAP/SSTI (one bullet, SSTI unnamed); request
  smuggling/desync, races, resource-intensive (GraphQL depth/batching, rate-limit) all default-disabled
  — the DEFAULT scan is far narrower than "all DAST vulns" advertises.

## Delta from the shipped codebase (grounded)

| Architecture component (§23) | Shipped mapping | Classification |
|---|---|---|
| execution-core / transport-http (§7) | `detect::harness` (gated send-monopoly) + `fetch`/`session` | **Extend** (principle exists; envelope/capsule/lease is new) |
| evolutionary-crawler / surface-collector (§8) | `evo::` (engine, executor, deps, fitness) + `crawl` coordinator | **Extend** (shipped) |
| authz-engine (§13) | `detect::idor` (same-object) + v4 P21 (cross-object) | **Extend** |
| oracle-registry (§15) | `detect::{xss,idor}` oracles + controls | **Extend** |
| evidence-store / reporting (§22) | `report::` (`AttackSurface`, `SignalFidelity`, SARIF) | **Extend** |
| browser-worker (§3.1) | `evocrawl-sidecar` + `proto` (opt-in) | **Extend** (shipped, stays opt-in) |
| actor-registry (§6.2) | `auth`/`session`/`login`/`oauth` + harness `Identity` | **Extend** |
| **world-model / model-contracts (§6, §10)** | flat frozen `AttackSurface` (no control-state/overlay/hypergraph/lineage) | **Net-new — the rewrite risk** |
| target-revision, semantic-planner, knowledge-projector, invariant-engine, transport-raw | — | **Net-new** |

Current workspace: **1 package + `proto` + `evocrawl-sidecar`** vs the architecture's 21 crates. The gap
is real; we close it by extension, not refactor.

## Adoption decision (what this changes for the roadmap)

- **The architecture doc becomes the project's north-star vision** (referenced from PROJECT.md +
  ROADMAP.md), governed by the eight guardrails above.
- **v4.0 stays as planned** — it is a defensible first increment toward the north-star: cross-object
  IDOR/BOLA (Phase 21) is the first extension of the §13 relational-authz engine; the multipart/upload,
  redb, and taint work all advance capabilities in the spec. No v4 rework required.
- **The ROADMAP gains a post-v4 trajectory** — honestly-scoped milestones that widen vuln coverage and
  deepen the model **one grounded increment at a time**, each keeping the browser/OAST/persistence
  opt-in, the send-monopoly a single chokepoint, and per-family oracles real before a family ships.
- **We do NOT commit to** the 21-crate refactor, the unified-model big-bang, the invariant IR engine,
  or the research-scale benchmark as product gates. They are deferred until a concrete finding earns them.
