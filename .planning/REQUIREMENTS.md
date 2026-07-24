# Requirements: EvoCrawl (Rust) — v19.0 evolutionary undocumented-operation discovery

> **STATUS: LOCKED — 2026-07-23.** Scope LOCKED by the co-driver (FORK 0): **"GA-driven
> undocumented-op/param/schema search over OpenAPI/REST + GraphQL — REUSE the existing evolutionary
> engine, do not rebuild it."** Shaped by a 4-agent intake research pass (reuse-map / technique /
> oracle / pitfalls — `.planning/research/v19-*.md`), an adversarial **requirements-interrogation
> (RESHAPE-NEEDED; 1 BLOCKER + 6 MAJOR + 4 MINOR — `.planning/REQUIREMENTS-INTERROGATION-v19.md`; ✎I),**
> and a **roadmap-red-team (RESHAPE-NEEDED; 1 BLOCKER + 3 MAJOR + 5 MINOR — `.planning/ROADMAP-REDTEAM-v19.md`;
> ✎RT — 10/10 reuse anchors re-verified, zero drift)** — all folded inline. The gates refuted three
> overstated draft claims and reshaped the roster; see the Reshape section.

Milestone type: **brownfield build** on the shipped v1.0–v18.0 foundation.

## Reshape (intake research + requirements-interrogation — source-verified)

The north-star §8 GA ↔ protocol-recovery cooperative op-discovery: v6 API recovery is deterministic
evidence-fusion + bounded probing; v15 wired the runtime discovery-dispatch loop but only over **known**
(spec/introspection) operations. v19 makes the **shipped GA** *search for undocumented surface* over
OpenAPI/REST + GraphQL. Research verdict: **FEASIBLE, reuse is clean, zero new crate, GraphQL ceiling
lifts** — with three honesty corrections the interrogation forced:

- **✎I-B1 (BLOCKER, folded): the GraphQL "binding fix" is unbuilt, not a one-liner — SPLIT UNDOC-04.**
  `graphql_synthesize` (`graphql.rs:757`) renders binding **keys** as selection-set subfields and
  **discards the value**; it has **no argument-rendering machinery**. Embedding a discriminator as an
  argument VALUE is therefore new code contingent on argument *discovery* — a different capability and
  witness from field-existence. Split: **UNDOC-04a** (field-existence type-error oracle — the real
  ceiling lift, buildable now) and **UNDOC-04b** (argument binding + reflection — contingent, may land
  Degraded).
- **✎I-M1 (MAJOR, folded): the REST oracle is NEW runtime code, not reuse.** The runtime discovery
  path (`realize_invokes`, `default_executor.rs:664-669`) confirms via **single-shot `canary_echo`**;
  the K=3 `reachability_verdict`/`discover_active` (`discover.rs:1102`) is NOT wired into `Engine::run`,
  and `status!=404` is **spec-recovery-only** (`openapi.rs:347/379`). UNDOC-03's calibrated differential
  + K=3 is honestly labelled **new runtime code plugged into the existing loop**, not a reused verdict.
- **✎I-refuted (folded into BUILD-35): "default BINARY byte-unchanged" is imprecise.** `a7753795…` is
  the **cargo-tree dependency-graph sha** (`banned_dep_gate.rs:397`); **no compiled-binary byte-diff
  gate exists**. The real invariant is *dependency-graph-sha unchanged* **+** *nm cfg-coverage proving
  zero discover-only symbols in the default rlib*. Corrected throughout.

## v19.0 Requirements

### Undocumented-discovery capability (UNDOC)

- [ ] **UNDOC-01**: **Opt-in undocumented-op candidate/gene-source.** A `#[cfg(discover)]`
  `seed_undoc_op_genes()` beside `seed_op_genes()` (`src/evo/discover.rs`, called in
  `crawl.rs::run_esm()`) mints undocumented candidates — REST path-mutation / hidden-param probing
  (OpenAPI) and GraphQL query-field / argument candidates (wordlist + `parse_field_suggestions`
  error-ladder) — as `Action::Invoke` genes into the EXISTING populations, riding the EXISTING
  `realize_invoke_metered`→`execute_for_discovery`→metered-Harness path (no new gated door; zero
  structural GA change). ✎I-M5: minting is behind a **runtime opt-in** (`--undoc-discovery`, OFF even
  within a `discover` build) so aggressive guessing never fires implicitly. ✎I-M6: HTTP-method-widening
  candidates are minted ONLY paired with the 405/`Allow`-header method-enumeration witness (UNDOC-03);
  absent that witness, method-widening is scoped OUT (never a bare guess) — minting activates in the
  P108 oracle phase, co-located with the witness (✎RT-m2). **✎RT-B1 (load-bearing) QUARANTINE:** a
  guessed candidate routed over the existing metered path would otherwise fire the shipped single-shot
  `canary_echo`→`calibrated_ops` (`default_executor.rs:664-669`) + the shipped `w_discover` reward
  (`fitness.rs:113`) + `recovered_ops_detail` promotion — a false confirm + steering signal BEFORE the
  calibrated oracle exists (the soft-404 hazard UNDOC-03 kills). So guessed candidates are ISOLATED
  from `calibrated_ops`/`w_discover`/`recovered_ops_detail` (non-canary bindings + `Guessed` provenance);
  ALL confirm-crediting is deferred to the UNDOC-03/04a oracles.

- [ ] **UNDOC-02**: **Novel-surface fitness term (ablation-derived).** A `#[cfg(discover)] w_novel_ops`
  dimension on `Weights` (+ `novel_undoc_ops` and `confirmed_undoc_ops` on `SequenceOutcome`,
  serde-default/skip-if-zero) rewards revealing surface not in the spec/introspection, appended at the
  **END** of `WeightedFitness::score()` via the `let-f` rebind chain (`fitness.rs:102-114` — never
  `let mut f`). Seeded-ChaCha determinism + the shipped fitness contract preserved. ✎I-M2: the
  `confirmed_undoc_ops` reward **depends on the UNDOC-03/04a oracles existing first** (ordering made
  explicit); `novel` (reveal) and `confirmed` (reveal+witness) carry distinct provenance. ✎I-m4/U2: the
  weight is **ablation-derived** (discovery-ON vs OFF delta attributable), NOT a free parameter.

- [ ] **UNDOC-03**: **REST Confirmed-witness oracle (new runtime calibrated differential).** A NEW
  runtime oracle (✎I-M1 — not the shipped single-shot `canary_echo`, not `status!=404`) wired into the
  discovery path: an undocumented REST **operation** earns `Confirmed` only on a baseline-CALIBRATED
  status/body-shape differential — fingerprint K≥3 known-absent control paths first, candidate must
  exceed the miss-set variance, **stable across K=3**; an undocumented **parameter** earns `Confirmed`
  only on a ≥2-of-3 full-token reflection witness PAIRED with a random-non-param-key negative control
  that must NOT reflect. HTTP-method existence earns `Confirmed` only on a 405/`Allow`-header
  differential (✎I-M6). `status!=404` alone is NEVER a discovery witness (the soft-404 trap).

- [ ] **UNDOC-04a**: **GraphQL field-existence oracle (ceiling lift).** A guessed query field is
  `Confirmed`-present iff it yields NO `Cannot query field X`-class error while a **bogus control field
  DOES** (type-error differential — suggestion-INDEPENDENT; `parse_field_suggestions`, already shipped
  at `graphql.rs:290`, is a Firm candidate-SOURCE but only a Tentative witness). Lifts GraphQL
  query-field discovery from v15's `Unconfirmed` to `Confirmed`. `#[cfg(discover)]`-gated. ✎I-B1/U1: the
  error-string set is LOCKED only after an in-phase source pass across graphql-js / Apollo /
  async-graphql / graphql-ruby; an engine that suppresses BOTH suggestions and distinguishable errors
  stays honestly `Degraded` with a firing negative control.

- [ ] **UNDOC-04b**: **GraphQL argument binding + reflection (contingent).** Build the missing
  argument-rendering in `graphql_synthesize` (✎I-B1: it currently discards binding values and has no
  arg machinery) to embed a discriminator as an argument VALUE (`users(search:"<tok>"){id}`), enabling
  arg-reflection `Confirmed` — a DISTINCT capability/witness from UNDOC-04a, **contingent on argument
  discovery** (introspection args or guessed). Lands `Degraded` if argument discovery is thin; never
  conflated with field-existence.

- [ ] **UNDOC-05**: **Cooperative feedback + provenance-tagged output.** Confirmed undocumented
  ops/params/fields fold back into the crawl frontier + the v2 detect-engine surface (extending v15
  dispatch), tagged with a NEW `DiscoveryProvenance::Guessed` **value** (✎I-m2 — a provenance value,
  NOT a new `CapabilityStatus`/`DiscoveryEvidence` lattice variant) so guessed surface is distinguishable
  from spec surface and cannot silently collide with a spec op under `fold_ops_into_surface`'s
  `(method,path)` dedup (`discover.rs:1249`). **✎RT-M3 carrier:** the `Guessed` tag rides the EXISTING
  free-form `RestOperation.provenance: Vec<String>` evidence bag (`discover.rs:1263`) as a reserved
  evidence-string (byte-safe on the always-compiled surface type; output + dedup key on it), NOT a new
  typed always-compiled field (which would leak into the default rlib, invisible to both gates); the
  `#[cfg(discover)] DiscoveryProvenance::Guessed` value is the discover-gated companion. Unconfirmed
  candidates NEVER enter findings; discovered ops are SARIF **surface facts**, never SARIF results.

### Cross-cutting — safety, output, build

- [ ] **SEC-20**: **Safety & bounded probing.** Send-monopoly held (no `reqwest` in `src/evo/**` or
  `src/protocol/**`; `sec_regression` fires under `test-bypass`); all undocumented probes ride the
  reserved scan-scoped `DiscoveryBudget` through the EXISTING chokepoint (no new door); mutating
  discovered ops → `PolicyBlocked` without `--allow-destructive` (GraphQL mutation/subscription
  `PolicyBlocked` by construction); scope/SSRF dual-checked (door gate 1 `harness.rs:464` + frontier
  `enqueue_candidate` `crawl.rs:1489`). ✎I-M3: probe volume is bounded by a **candidate cap before
  gene-minting** + the shipped **global scan-scoped reserve** + a `--undoc-probe-budget` knob — NOT a
  per-root sub-reserve (a separate `Arc` would be additive egress, not a bound). Undocumented guessing
  is opt-in (UNDOC-01).

- [ ] **OUT-21**: **Honest two-axis coverage + explicit per-family ceilings.** Discovered undocumented
  surface + its `Confirmed`/`Unconfirmed`(→`NotObserved`, never `NotPresent`)/`Degraded`/`PolicyBlocked`
  status renders across JSON/NDJSON/SARIF 2.1.0. ZERO new `CapabilityStatus`/`DiscoveryEvidence` lattice
  variant (the `DiscoveryProvenance::Guessed` value of UNDOC-05 is a provenance tag, not a lattice
  change). ✎I-m3: the output/coverage table states the **per-family ceiling explicitly** — REST op/param
  `Confirmed` via calibration; GraphQL query-field `Confirmed` via UNDOC-04a; GraphQL arg via UNDOC-04b
  (possibly `Degraded`); undocumented-method via 405/`Allow`; GraphQL mutation/subscription
  `PolicyBlocked` by construction. **✎RT-m4:** the REST ceiling line carries the residual caveat —
  calibration-**GUARDED**, not FP-immune (an adversarial selectively-reflecting WAF can force a
  low-probability false `Confirmed`; inherent to any black-box oracle).

- [ ] **BUILD-35**: **Dependency-graph-unchanged default + zero new crate + NON-VACUOUS gates.** ✎I-refuted:
  the invariant is the DEFAULT cargo-tree **dependency-graph sha `a7753795…` unchanged**
  (`banned_dep_gate.rs:397`) **+** `nm` cfg-coverage proving **zero discover-only symbols in the default
  rlib** — NOT literal compiled-binary byte-identity (no such gate exists). ZERO new `[dependencies]`
  (all pure-algorithm over `reqwest`/`serde_json`/`regex`/`rand_chacha`). ✎I-M4: the embedded wordlist
  corpus ships as a **NAMED `#[cfg(discover)]` static/fn added to `DISCOVER_MARKERS`** (a bare
  `const &[&str]` has no nm symbol and no dep-graph delta ⇒ invisible to both gates ⇒ vacuous). banned-dep
  gate + firing control PASS.

- [ ] **BUILD-36**: **Determinism, E2E witness & release.** Net-free determinism suite over the new
  stochastic paths (all randomness seeded from the engine ChaCha via `TaintGen`, never `thread_rng`;
  fixed-order corpus). An end-to-end `tests/discover_undocumented.rs` (clone of the P86/P78 pattern):
  a loopback fixture serving spec {A,B} + an undocumented op C + an undocumented GraphQL field, driven
  through the PRODUCTION adapters over the real `*_metered` doors, where **discovery-ON reaches C + the
  field `Confirmed` and discovery-OFF does not** (ablation delta attributable); TWO firing negative
  controls (soft-404-everything, known-absent field → both `Unconfirmed`); a reserved-budget-untouched
  -detect assertion. ✎I-m1: reassert the shipped v15 GraphQL discover regression (UNDOC-04's
  `graphql_synthesize` change touches it). musl static-PIE release (default + `discover`) ldd-clean
  (reproducible-hash leg CI-only, carried caveat); README + docs/ARCHITECTURE refresh.

## Future Requirements (deferred beyond v19.0)

- Undocumented-op discovery over the OTHER four protocol families (WS / SOAP / gRPC-Web / AsyncAPI) —
  v19 is OpenAPI/REST + GraphQL only (co-driver scope).
- **Mutating** exercise of a confirmed undocumented op (v19 confirms read-only; mutating → `PolicyBlocked`).
- Grey-box coverage-guided discovery fitness (v19 is black-box novelty/differential only).
- Deep GraphQL argument-VALUE fuzzing beyond existence/reflection (UNDOC-04b is binding+reflection only).

## Out of Scope (explicit exclusions with reasoning)

- **A second search engine / rebuilding the GA** — co-driver FORK 0: reuse the shipped
  `src/evo/*` engine; v19 adds a candidate-source + fitness term + oracle only.
- **New default-graph crate / `strsim`/levenshtein** — server computes lexical distance for
  suggestions; we regex-extract. Zero new `[dependencies]`.
- **`status!=404` as an undocumented-discovery witness** — soft-404-vulnerable; discovery is gated
  behind the calibrated differential.
- **A new `CapabilityStatus`/`DiscoveryEvidence` lattice variant** — honesty lattice frozen; only a
  `DiscoveryProvenance::Guessed` value is added.
- **Grey-box target instrumentation; non-Linux release engineering** — unchanged standing exclusions.

## Traceability

| REQ-ID | Phase |
|---|---|
| UNDOC-01, BUILD-35 (spine), SEC-20 (spine) | 107 Foundation: opt-in gene-source + honesty spine + gates |
| UNDOC-03 | 108 REST Confirmed-witness oracle (calibrated differential) |
| UNDOC-04a, UNDOC-04b | 109 GraphQL field-existence oracle (ceiling lift) + argument binding |
| UNDOC-02, UNDOC-05 | 110 Novel-surface fitness + cooperative feedback + provenance output |
| OUT-21, SEC-20 (final), BUILD-35 (final), BUILD-36 | 111 Honest output, determinism, E2E witness, release & close |

All 10 requirements mapped to exactly one owning phase; SEC-20 + BUILD-35 span P107 (spine) → P111
(finalize) per the established spine-then-finalize pattern. Oracles (P108/P109) precede the fitness term
(P110) per ✎I-M2.
