# Consistency / Scope / Testability Red-Team — `ideal_modern_dast_architecture_unified_evolutionary_v3.md`

**Reviewer:** ConsistencyRedTeam (independent second pass; the doc's §1 REV-01..28 is the *authors'* self-review — this is the pass they structurally cannot do on themselves).
**Scope of this review:** internal consistency (residual/new contradictions), testability of §24 acceptance criteria, scope realism / over-engineering, MVP realism (§25.10), benchmark realism (§25), and whether the thing can be delivered incrementally.
**Doc:** 2385 lines, 26 sections. **Product it must fit:** EvoCrawl — shipped v1–v3, v4 in flight; ONE static musl binary default, black-box only, send-monopoly, non-destructive default, seeded/deterministic. Current code = **1 crate + `proto` + `sidecar`** (27 `src/` modules).

---

## VERDICT: SHIP-WITH-CHANGES (2 BLOCKER, 5 MAJOR, 3 MINOR)

The rewrite is genuinely more internally consistent than a first-draft architecture: it has one owner per concern (§1.3), it separates control state from actor overlay cleanly (§6.3), and its FP-avoidance discipline (evidence→controls→clean-repetition→family oracle, §3.5/§13/§15) is exactly the discipline EvoCrawl already ships and that the source paper proves is load-bearing (phpBB 374/385 FP mode). The residual *contradictions* are mostly clarity/vocabulary gaps, not logic breaks. **The blocking problems are not consistency — they are scope and deliverability:** the "MVP" (§25.10) is ~most of the platform, and §26 declares the nine capabilities *inseparable* while §25.10 offers an MVP — the document contradicts itself on whether it can be built incrementally at all. Those two must be resolved before this can steer a roadmap. The invariant-engine / hypergraph / belief-state / 21-crate / QD-archive scope must be explicitly demoted to "end-state, deferred" or delivery stalls.

---

## BLOCKERS

### BLOCKER-1 — §25.10 "MVP" is not an MVP; it is ~80–90% of the §26 platform
**Evidence.** §25.10 lists the MVP as: SPA+browser execution; DOM/form/network discovery; **OpenAPI *and* GraphQL import**; **typed dependency hypergraph** (§6.8); **control-state/actor-overlay model** (§6.3); cooperative evolutionary mixed-action workflows; **stable state recipes** (Pareto archive §8.17); "the current relational multi-user IDOR/BOLA engine"; **workflow-bypass *and* invariant campaigns** (§12/§14); reflected+stored+**DOM** XSS; deterministic evidence/seeded/replay/cleanup. It defers only WebSocket sequences, service-worker reconstruction, race scheduling, distributed execution, and auto invariant-mining — i.e. the *exotic tail*.

Grounded against what actually exists (PROJECT.md, ROADMAP.md, `src/`):
- OpenAPI import — **not built.** GraphQL import + recovery (§9.5) — **not built.**
- Typed dependency **hypergraph** — **not built** (`src/evo/deps.rs` is a producer-consumer edge list, 7 KB).
- Control-state/actor-overlay **model** — **not built** (no formal `ControlState` graph anywhere in `src/`).
- Stable state recipes / Pareto archive — **not built.**
- "current relational multi-user IDOR/BOLA engine" — v2 ships **same-object** IDOR (`src/detect/idor.rs`, 13.9 KB); **cross-object** BOLA is v4 Phase 21, *not yet shipped*; **multi-tenant** is not built.
- Workflow-bypass campaigns — **not built.** Invariant campaigns — **not built** (no invariant engine; family detectors only).
- DOM XSS confirmation — v4 Phase 24, *in progress*, sidecar-only.

So the "MVP" = **everything shipped in v1–v3 + all of v4 + OpenAPI + GraphQL + a control-state graph + a hypergraph + a Pareto recipe archive + workflow-bypass + a full invariant engine + multi-tenant BOLA.** The MVP boundary defers the *cheap* tail and keeps the *expensive* core — the exact inversion of what "minimum viable" means.

**Honest estimate.** Reaching a fraction of this took the team four milestones (v1→v4). The stated MVP is a **multi-year program**, not a milestone. Presenting it as "the MVP" will cause a roadmap to commit to an unbounded first increment.

**Recommended resolution.** Rename §25.10 to "**Target capability set (post-MVP)**." Define a *true* first increment that starts from what EvoCrawl HAS and adds exactly one architectural primitive:
- Keep: shipped send-monopoly execution envelope (§7 ≈ `harness.rs`), evidence + seeded determinism, family-specific oracles/negative controls (§13/§15) — all already load-bearing and proven.
- Add the single highest-leverage new primitive: the **control-state / actor-overlay separation (§6.3)**, because the relational-authorization family (the product's differentiator) genuinely needs per-actor overlays over a shared control state, and it is testable in isolation (acceptance #1, #2, #24).
- Everything else (hypergraph, belief states, invariant IR, resource lineage, Pareto archive, OpenAPI/GraphQL, workflow-bypass) becomes a *later* increment, each justified by a concrete finding it unlocks — not front-loaded into "MVP."
- Note: the v4 milestone already in flight (cross-object BOLA + multipart + resumable frontier + DOM taint) is a defensible *concrete* first increment; the §25.10 list should be reconciled with it, not floated above it.

### BLOCKER-2 — §26 "nine inseparable capabilities" + five "if it lacks X it is not this architecture" clauses directly contradict the §25.10 MVP and any incremental adoption
**Evidence.** §26: "The ideal modern DAST is built around **nine inseparable capabilities**," then five closing clauses: *"If an implementation models only network operations, it is not this architecture. If UI and protocol exploration run independently without causal correlation, it is not this architecture. … If fuzzing that requires state begins without a valid state recipe, it is not stateful whole-application DAST."* Meanwhile §25.10 explicitly offers an MVP that *lacks* several of the nine (e.g. no WebSocket, deferred invariant-mining), and REV-24/§12.1 sanction bounded early campaigns.

**Why it's blocking.** A product team's first question is "how do we adopt this incrementally?" §26's inseparability answer is: *you can't* — by its own definition, **every increment before the last "is not this architecture."** This is a self-contradiction with §25.10 and with the whole notion of a roadmap. It also makes acceptance #30 ("a mixed browser/protocol workflow can be reconstructed, replayed, mutated, and minimized as one evidence-linked plan") a gate that no partial system can pass, because §26 has declared partial systems out of conformance.

**Recommended resolution.** Reframe §26 explicitly as the **end-state target**, and demote the five negative clauses from conformance gates to aspirational end-state assertions. State that incremental implementations are conformant-in-progress against a named subset of §24, not "not this architecture." Otherwise §26 and §25.10 cannot both stand.

---

## MAJOR

### MAJOR-1 — "mutation" is overloaded across two layers, so §3.3 "valid-first, mutation-second" reads as contradicting REV-19 (evo primary) and §8.16 (mutate every generation)
**Evidence.** REV-19 makes cooperative **evolutionary** search the *primary* crawling algorithm (not a late fallback). §8.16's `EXPLORE_FRONTIER` calls `mutate_crossover_repair_and_seed(survivors, …)` **every generation, from gen 0** — mutation is continuous and central to reconstruction. But §3.3 is titled "**Valid-first, mutation-second**" and states "Aggressive mutation then occurs around replayable valid sequences," phrased as a global principle governing "the scanner."

There are **two distinct things both called "mutation":**
1. **Evolutionary variation operators** during reconstruction (§8.12), kept *valid* by `MUTATE_AND_REPAIR` (§8.13) — these run from gen 0 and ARE the primary algorithm.
2. **Aggressive/security mutation** in campaigns (§12.4), which REV-24/§12.1 correctly delay until a valid recipe exists.

The architecture is *actually* coherent (reconstruction mutation is repaired-valid; security mutation is delayed), but §3.3 never names the distinction and states the principle globally, so a reader reconciling §3.3 against REV-19 / §8.16 sees a contradiction: "mutation is second" vs "the primary algorithm mutates continuously from the start."

**Recommended resolution.** In §3.3, disambiguate: "**valid-first** applies to *aggressive/security* mutation (§12); *evolutionary reconstruction* variation (§8.12) runs continuously but is dependency-repaired to preserve validity (§8.13)." One sentence removes the apparent contradiction. This is a clarity fix, not a logic fix — but as written it will mislead independent implementers about ordering (the exact failure REV-19/REV-24 were meant to prevent).

### MAJOR-2 — Over-engineering: a cluster of research-grade subsystems will stall delivery; several solve problems the product does not yet have
Triaged **load-bearing vs gold-plating** for a single-binary black-box Rust scanner:

**Load-bearing (keep / already embryonic):**
- **Universal execution service (§7)** — EvoCrawl already ships this as the send-monopoly harness; proven, testable (SMTC spec). Keep.
- **Evidence-before-model + family oracles + negative controls + clean repetition (§3.5/§13/§15)** — this IS EvoCrawl's FP discipline (triad oracle); the paper proves it load-bearing. Keep.
- **Control-state / actor-overlay separation (§6.3)** — load-bearing for relational-authz correctness. Keep (but the *formal graph* is heavier than today's need — introduce minimally).
- **Typed dependency *concept* (§6.8)** — `deps.rs` already tracks producer-consumer edges. Keep the typed edges.
- **Seeded determinism (§8.16)** — already shipped. Keep.

**Gold-plating (defer; each is a subsystem with no current demand):**
- **Scanner-owned invariant IR + generator + shrinker (§14)** — *the single largest over-build.* A full property-based-testing engine: 14 invariant categories, stateful model-based scenarios, typed shrinkers, a language-neutral IR, an `InvariantCompiler`/`ScenarioGenerator`/`ScenarioShrinker`/`PropertyRunner` trait suite — explicitly forbidding reuse of proptest/Hypothesis/QuickCheck (§14.1). This duplicates mature libraries as a from-scratch multi-quarter effort. The product today has *hand-written family detectors* (XSS/IDOR) and they work. **Defer to a much later milestone; MVP keeps family detectors.**
- **Typed dependency HYPERGRAPH (§6.8)** — hyperedges (multi-prerequisite) × 12 `dependency_type`s × 8 `scope`s. Hyperedges matter only when one dependency has multiple *simultaneous, non-chainable* prerequisites — rare. The current edge list works. **Defer the hypergraph; keep typed edges.**
- **Belief states (§6.4)** — set-of-possible-states with discriminating actions. Zero belief-state machinery exists and no finding is currently blocked for lack of it. Latent-state disambiguation is a research feature. **Defer.**
- **Versioned resource-identity hypotheses with merge/split/lineage/ownership-transfer (§6.7)** — a full entity-resolution subsystem. v4 P21's actual need is "parse the numeric id at a locus, enumerate a delta window." Merge/split/lineage is justified only by composite/indirect refs that black-box numeric/suffix ids don't exhibit. **Defer; keep the simple id-locus model, add lineage when a real finding needs it.**
- **Pareto / MAP-Elites quality-diversity archive (§8.11, §8.15)** — the shipped evo uses fitness + calibration gate and works. §8.11 itself makes QD *optional* ("when quality diversity is enabled"). **Keep optional as the doc allows; keep out of MVP.**
- **Protocol-neutral operation model for WebSocket/gRPC/gRPC-Web/SOAP/SSE/GraphQL-subscriptions + capability registry (§6.6, §9)** — EvoCrawl is HTTP + forms + opt-in browser. Each non-HTTP adapter is a net-new subsystem with no current demand. **Defer all but HTTP;** OpenAPI/GraphQL import is plausible near-term, the rest is aspirational.
- **21 crates (§23.1)** — vs the current 1 crate + `proto` + `sidecar`. Splitting into 21 crates *before* the abstractions are proven ossifies boundaries and adds build/version/CI friction for zero present benefit. **Defer; keep modules, extract a crate only when a boundary is proven** (as `proto`/`sidecar` already were, correctly). §23 is explicitly non-normative — good — but a roadmap that reads §23 as a target will over-decompose.

**Bottom line:** the architecture repeatedly solves problems the product doesn't have yet (belief states, resource lineage, hypergraph, invariant IR). Each is defensible for the *end-state*; none belongs in the first increment. The doc needs a "load-bearing now vs end-state" column, or delivery will chase the whole platform at once.

### MAJOR-3 — §25 benchmark plan is research-paper-scale, infeasible as a product gate
**Evidence.** §25 specifies: **2 fixture layers** (§25.2 deterministic instrumented fixtures across ~11 app shapes with complete declared ground truth incl. belief-state discriminators + concurrency constraints; §25.3 pinned real apps) × **10 information conditions W1–W10** (§25.4) × **8 baselines B0–B7** (§25.5) × **~19 ablations** (§25.8) × **multiple seeds** with **~11 reconstruction-metric families** (§25.6) + **~8 security-metric families** (§25.7) + **paired stats / CIs / seed-variance** (§25.9).

The **baselines are the killer**: B0–B3, B5, B7 are *deliberately crippled variants of your own system that you must build and maintain* — B0 breadth collector, B1 stateful-no-population, B2 evo-no-dependency-enforcement, B3 dependency-best-first-no-evolution, B5 stateless fuzzing, B7 split UI/API. That is **~7 alternative crawlers** as a standing maintenance burden — a second product. And §25.2's Layer-1 fixture authoring (11 app shapes × full ground-truth + seeded violations across authz/workflow/browser-state/injection/upload/race) is itself a multi-person-quarter effort *before one benchmark number is produced*.

§25.9 already correctly softens numeric thresholds to "preregistered hypotheses" + semantic gates (resolving REV-28 with no residual). Good — but the **matrix size**, not the thresholds, is the infeasibility.

**Recommended resolution.** Split the evaluation explicitly:
- **Product conformance suite (every CI run):** the §24 acceptance criteria on a *small* set of deterministic fixtures + a handful of pinned real apps. This is the gate.
- **Research benchmark (one-off artifact, not a milestone gate):** the full W×B×ablation matrix. Label it as a paper artifact. Do not require B0–B7 as maintained baselines for product conformance.

Without this split, "benchmark realism" makes the architecture ungateable by a product team.

### MAJOR-4 — Acceptance-criteria testability: one is unfalsifiable as a passing test; four are negative-universal guardrails; two smuggle the whole platform into a checkbox
Triage of §24's 32 criteria (full table below). Problem cases:

- **#22 "Rust can replace its browser, database, property generator, or protocol library without changing architectural semantics"** — **NOT turnable into a passing test.** "Without changing semantics" across *arbitrary* replacements is a for-all-libraries property; you can demonstrate *one* swap behind a trait, but a green test never proves the universal. This is an architecture-review assertion masquerading as a conformance test. **Reword** to a concrete, falsifiable form: "at least one alternative implementation of each of {browser, db, generator, protocol} trait passes the same conformance subset."
- **#6, #17, #31, #8 — negative-universal guardrails.** #6 "observed authz *cannot silently* become expected policy," #17 "target text *cannot* alter scope/policy/executor," #31 "UI visibility/denial/role-behavior *cannot silently* become normative authz," #8 "scheduler *cannot* starve …". A passing test proves the guardrail holds for the tested inputs, not for all. These are testable **as guardrails** (arch/taint check that no code path performs the promotion; bounded-wait/aging test for #8) and falsifiable by a counterexample — but they cannot be "demonstrated" universally as §24's preamble ("conformance tests demonstrate all of the following") implies. #8 is additionally a *liveness* property (bounded starvation) that needs an adversarial-load harness, not a checkbox. Also note #6 and #31 are the *same* guardrail stated twice.
- **#11 and #30 — whole-platform integration acceptances dressed as single criteria.** #11 requires the entire IDOR/BOLA pipeline (owner control + rebinding + relation trials + negative controls + side-effect checks + clean repetition + minimization + cleanup). #30 requires a mixed browser/protocol workflow "reconstructed, replayed, mutated, and minimized as one evidence-linked plan" — that is essentially *the whole MVP working end-to-end*. Testable in principle, but each hides milestone-scale scope behind one line item; a roadmap that treats them as single acceptance gates will badly under-size them.

**Objectively conformance-testable (the good majority, ~24):** #1,#2 (designed fixtures), #3 (send-monopoly-style arch check — EvoCrawl already does this), #4,#5,#7,#9,#10,#12 (triad-oracle fixture — already shipped discipline),#13,#14,#15,#16 (trivial for EvoCrawl — no LLM),#18,#19,#20,#21,#23,#24,#25,#26,#27,#28,#29,#32. These are genuinely good, mostly reducible to a deterministic fixture + assertion.

### MAJOR-5 — Nothing in §10.3/§10.4 constrains a campaign from pinning a *declared partial projection*, which weakens REV-13's coherence guarantee
**Evidence.** REV-13/§10.3 sanctions "declared partial projection with unresolved dependencies" as the atomicity escape hatch, and acceptance #18 checks only that a partial projection is *exposed*. §10.4 lets every campaign pin a `world-model revision`. **No rule says the pinned revision must be a *coherent* (non-partial) projection for the projection(s) the campaign reads.** So a campaign could pin a snapshot whose authorization/resource projection is a declared-partial with unresolved dependencies — and REV-13's whole point (no campaign runs against an inconsistent model) is silently reintroduced through the escape hatch.

Note: this is *not* the contradiction the task hypothesized ("does partial projection undermine atomicity?"). It does not — the partial state is itself committed atomically with a marker, so atomicity holds. The residual is the **consumer side**: partial-projection × snapshot-pinning is unspecified.

**Recommended resolution.** Add to §10.4: "A campaign MUST NOT pin a revision whose *campaign-relevant* projections are in a declared-partial state; it blocks or replans until those projections are coherent." Add a conformance criterion for it (extends #18).

---

## MINOR

### MINOR-1 — "Epoch" (REV-05/REV-24) vs "continuous / alternate" (§3.6, §8.3, §12.1) vocabulary is coherent under an MVCC reading but never defined
REV-05 wants "explicit discovery, campaign, validation, model-update **epochs**" and pins campaigns to *immutable* revisions; §3.6/§8.3 want evolutionary search that runs **continuously** and "does not wait for a breadth queue to plateau"; §12.1 says "discovery and campaigns may **alternate** in pinned epochs." These reconcile cleanly if epochs are *per-frontier MVCC*: a campaign reads a frozen snapshot while discovery concurrently writes *new* revisions, and §10.4's "material invalidation pauses/replans" handles conflicts. But the doc never states whether epochs are **globally serialized** (implying discovery stops during a campaign — contradicting §3.6 "continuous") or **per-frontier concurrent** (the coherent reading). **Define it in one sentence in §12.1.** As written, an independent implementer could reasonably build the serialized version and violate REV-19's continuous-evolution intent.

### MINOR-2 — §6.3 `ControlState.stable_client_state_class` vs §6.8 client-state as an *actor-overlay/session-generation* scope
§6.3 places `stable_client_state_class` *inside* actor-independent control state, but §6.8 lists "browser storage and client context" dependencies with `scope` values "actor overlay, session generation." Client state (localStorage, tokens) is frequently actor/session-specific, so which side owns it is fuzzy. The doc's implicit answer is "the *class* is actor-independent, the *instance* is overlay" (parallel to the resource rule in §6.7), but it never says so for client state the way it does for resources (§6.7 last paragraph). **Add the parallel sentence** so REV-02/REV-20's separation isn't quietly re-muddied for client state.

### MINOR-3 — §26's central-model equation lists `ControlStatesAndBeliefStates` as co-equal, implying belief states are core rather than the optional/uncertainty feature §6.4 describes
§6.4 belief states are an *uncertainty representation* ("when observations do not identify one control state"), and §3.7 makes "unknown a valid result" — belief states are the *degenerate/uncertain* case, not a first-class model pillar. But §26's `ApplicationModel = … + ControlStatesAndBeliefStates + …` elevates them to a named summand co-equal with everything else, reinforcing the BLOCKER-1 impression that belief states are MVP-core. Cosmetic, but it feeds the scope-inflation reading. **Fold belief states under control states in the §26 equation.**

---

## §24 acceptance-criteria testability triage (all 32)

| # | Criterion (abbrev) | Verdict |
|---|---|---|
| 1 | Two principals share control state, keep separate overlays | ✅ Testable (fixture) |
| 2 | Hidden-state splits; role-visible-only does not | ✅ Testable (designed fixture) |
| 3 | Every mutating action via effect-declared envelope | ✅ Testable (arch/send-monopoly check — shipped pattern) |
| 4 | Timeout after unknown non-idempotent mutation → no unsafe retry | ✅ Testable |
| 5 | Campaigns pin revisions; stop/replan on drift | ✅ Testable |
| 6 | Observed authz cannot *silently* become policy | ⚠️ Guardrail only (negative-universal); dup of #31 |
| 7 | Resource hypotheses merge/split/transfer/invalidate | ✅ Testable (but see MAJOR-2: subsystem may not exist) |
| 8 | Scheduler cannot starve cleanup/validation/surface/evo | ⚠️ Liveness; testable only as bounded-wait under adversarial load |
| 9 | Unsupported protocol → capability gap, not implied coverage | ✅ Testable |
| 10 | Browser states replayable or explicitly marked non-replayable | ✅ Testable |
| 11 | Full IDOR/BOLA pipeline (8 sub-steps) | ✅ Testable but milestone-scale (whole engine) |
| 12 | 200/403/404/body-diff alone cannot validate BOLA | ✅ Testable (triad oracle — shipped) |
| 13 | Invariants in neutral IR, run without 3rd-party framework | ✅ Testable (but see MAJOR-2: engine may not exist) |
| 14 | Generated scenarios serialized to scanner-owned plans | ✅ Testable (structural) |
| 15 | Shrinking preserves failure identity, re-runs fresh | ✅ Testable |
| 16 | LLM unavailability doesn't disable deterministic scan | ✅ Testable (trivial — no LLM today) |
| 17 | Target text cannot alter scope/policy/executor | ⚠️ Guardrail only (negative-universal; taint/arch-checkable) |
| 18 | Evidence+facts commit coherently or declared partial | ✅ Testable (see MAJOR-5: consumer side under-constrained) |
| 19 | Cleanup obligations survive worker/process failure | ✅ Testable (kill/restart) |
| 20 | Reports distinguish 6 coverage statuses | ✅ Testable (schema) |
| 21 | Finish with explicit gaps, no complete-coverage claim | ✅ Testable |
| 22 | Swap browser/db/generator/protocol lib w/o changing semantics | ❌ **Unfalsifiable as a passing test** — reword to "≥1 alt impl per trait passes conformance subset" |
| 23 | Surface collection restores/isolates seed + declares effects | ✅ Testable |
| 24 | Concrete ids/session-gens don't fragment control-state id | ✅ Testable (fixture) |
| 25 | Evo starts continuously, not gated on surface plateau | ✅ Testable |
| 26 | Crossover: suffix reqs + checkpoints + clean replay + det. tie-break | ✅ Testable |
| 27 | QD mode exposes descriptors, cells, insertion policy | ✅ Testable |
| 28 | Browser↔protocol substitution scoped, equivalence-tested, reversible | ✅ Testable |
| 29 | Nondeterminism via replay stats/flakiness classes | ✅ Testable (flaky fixture) |
| 30 | Mixed browser/protocol workflow reconstruct+replay+mutate+minimize as one plan | ✅ Testable but ≈ whole-MVP integration |
| 31 | UI visibility/denial/role-behavior cannot *silently* become policy | ⚠️ Guardrail only; dup of #6 |
| 32 | Benchmark output distinguishes fixture ground truth from real-app measurement | ✅ Testable (schema/label) |

**Summary:** ~24 objectively conformance-testable (many are exactly EvoCrawl's shipped discipline). **1 unfalsifiable (#22).** **4 negative-universal guardrails (#6, #8, #17, #31)** — testable as guardrails, not as universal demonstrations; #6≡#31 is a duplicate. **2 (#11, #30)** are milestone-scale integrations disguised as single line items.

---

## Residual-contradiction findings (spot-check of the "hardest" REV items)

| Probe | Finding |
|---|---|
| REV-02/REV-20 (control-state vs actor-overlay) vs §6.3/§6.9 | **Coherent.** §6.3 separates cleanly; §6.7 correctly excludes concrete resource instances from control-state identity; #1/#2/#24 test it. Residual only for *client state* (MINOR-2) — the resource-style "class vs instance" sentence is missing. |
| REV-19/REV-24 (evo primary; valid-first) vs §3.3 "valid-first, mutation-second" vs §8.16 | **Apparent contradiction from overloaded "mutation" (MAJOR-1).** Actually coherent (reconstruction variation is repaired-valid; security mutation is delayed) but §3.3 states it globally and never names the two layers → misleads implementers on ordering. |
| REV-05 (epochs) vs §12.1 "discovery and campaigns may alternate" / §3.6 "continuous" | **Coherent under per-frontier MVCC; undefined in the doc (MINOR-1).** Risk: an implementer builds globally-serialized epochs and violates REV-19's continuous evolution. |
| REV-13/REV-18 (atomic + honesty) vs §10.3 "declared partial projection" | **Partial projection does NOT undermine atomicity** (the partial state commits atomically with a marker; that was always REV-13's escape hatch, mirrored by #18). **But the consumer side is under-constrained (MAJOR-5):** nothing stops a campaign from pinning a partial projection, quietly reintroducing the inconsistency REV-13 forbids. |
| REV-28 (numeric gates → hypotheses) vs §25.9 | **Resolved, no residual.** §25.9 makes gates semantic and numerics preregistered — clean. |
| §26 inseparability vs §25.10 MVP | **New contradiction introduced by the rewrite (BLOCKER-2):** §26 declares the nine capabilities inseparable and any partial system "not this architecture," while §25.10 offers an MVP lacking several. |

---

## BLOCKER / MAJOR titles (for handback)

**BLOCKERS**
- BLOCKER-1 — §25.10 "MVP" is ~80–90% of the §26 platform, not a minimum viable increment (multi-year program mislabeled a milestone).
- BLOCKER-2 — §26 "nine inseparable capabilities" + "if it lacks X it is not this architecture" contradicts §25.10's MVP and forbids incremental adoption by its own definition.

**MAJORS**
- MAJOR-1 — "mutation" overloaded across reconstruction (§8.12, continuous, repaired-valid) and campaign (§12.4, delayed) layers; §3.3 "valid-first, mutation-second" reads as contradicting REV-19/§8.16.
- MAJOR-2 — Over-engineering cluster (invariant IR engine §14, dependency hypergraph §6.8, belief states §6.4, resource lineage §6.7, Pareto/QD archive §8.11/§8.15, 21 crates §23) is gold-plating for a single-binary black-box scanner; solves problems the product doesn't yet have; will stall delivery unless explicitly deferred.
- MAJOR-3 — §25 benchmark plan is research-paper-scale (2 fixture layers × W1–W10 × B0–B7 × ~19 ablations × seeds; B0–B7 ≈ 7 alternative crawlers to build+maintain); infeasible as a product conformance gate. Split product-conformance from research-benchmark.
- MAJOR-4 — §24 testability: #22 unfalsifiable as a passing test; #6/#8/#17/#31 negative-universal guardrails (with #6≡#31 duplicate); #11/#30 smuggle milestone-scale integration into single line items.
- MAJOR-5 — §10.3/§10.4 do not stop a campaign from pinning a *declared-partial* projection, silently weakening REV-13's model-coherence guarantee on the consumer side.
