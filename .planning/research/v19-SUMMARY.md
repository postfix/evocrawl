# v19.0 Intake Research — SUMMARY (synthesized 2026-07-23)

**Milestone:** v19.0 — evolutionary undocumented-operation discovery. GA-driven SEARCH for
**undocumented** operations / parameters / schema-fields on the recovered **OpenAPI/REST + GraphQL**
surface, REUSING the shipped evolutionary engine. Four parallel researchers (reuse-map / technique /
oracle / pitfalls); all findings mutually corroborate. Confidence HIGH except where flagged.

## Verdict: FEASIBLE, reuse is clean, zero new crate, GraphQL ceiling lifts.

The reuse mandate holds with **zero structural GA change** and **no new gated door**. v19 is a
new candidate/gene-source + a fitness term + a differential-witness oracle, plus one *fix* to an
existing GraphQL bug.

## The reuse map (HIGH — file:line-grounded, `v19-reuse-map.md`)

| Area | File | Extension |
|---|---|---|
| 1. New gene-source | `src/evo/discover.rs` | add `seed_undoc_op_genes()` beside `seed_op_genes()`; call both in `crawl.rs::run_esm():639`. Undoc candidates → `Action::Invoke` genes riding the EXISTING `realize_invoke_metered`→`execute_for_discovery`→metered-Harness path. |
| 2. Fitness term | `src/evo/fitness.rs` + `execute.rs` | `#[cfg(discover)] w_novel_ops` on `Weights`; `novel_undoc_ops`/`confirmed_undoc_ops` on `SequenceOutcome` (serde-default, skip-if-zero); append the term at the **END** of `WeightedFitness::score()` via the `let f = f + …` rebind chain. |
| 3. Calibration count | `src/evo/default_executor.rs` `realize_invokes():619` | count `novel_undoc_ops` (op id ∉ pre-discovered set) + `confirmed_undoc_ops` (novel + witness). Budget/reveal/fold carry unchanged. |
| 4. OpenAPI widening | `src/protocol/openapi.rs` | coordinator-side seed generates speculative `RecoveredOperation` (path-mutation / method-widening / hidden-param). `synthesize`/`execute_for_discovery` UNCHANGED — REST GET already threads `_disc` as a query-param **value**; `replay_as_metered` echoes it. |
| 5. GraphQL FIX + fields | `src/protocol/graphql.rs` | **FIX** `graphql_synthesize()` to embed `_disc` as an argument **VALUE** (`users(search:"<tok>"){id}`), not a selection-set field name (H1). Field discovery: reuse the already-shipped `parse_field_suggestions()` (`:290`) error-ladder + a wordlist, iterated as GA generations. |
| 6. Gated door | `src/detect/harness.rs` | **NO NEW DOOR.** `replay_as_metered` (REST GET) + `inject_json_read_metered` (GraphQL query POST, read-classified) are the correct metered doors; the 5-gate chain carries unchanged. |

## GraphQL ceiling lift (HIGH — `v19-technique.md`, corroborated by reuse-map H1)

The v15 GraphQL `Unconfirmed` ceiling is **one design decision, not a missing capability**:
`parse_field_suggestions` already ships (`graphql.rs:290`); v15 stopped because it (a) embedded the
discriminator as a field *name* (never echoed) and (b) never *iterated* or ran an *existence
differential*. v19 lifts it via TWO moves:
1. **Fix the binding** (embed `_disc` as arg VALUE) → arg-reflection Confirmed becomes possible.
2. **Field-existence differential oracle** (Clairvoyance "absence-of-error" signal): a guessed field
   is Confirmed-present iff it yields **no** `Cannot query field X` while a **bogus control field
   DOES** — suggestion-INDEPENDENT, so it still works when "did you mean" is disabled. "Did you mean X"
   leakage is a Firm candidate-SOURCE but only a Tentative witness. Pure `regex`+`serde_json`.

## Oracle / honest ceilings (HIGH — `v19-oracle.md`)

- **REST op → Confirmed:** baseline-**calibrated** status/body-shape DIFFERENTIAL (ffuf `-ac`
  discipline): fingerprint K≥3 known-absent control paths FIRST; candidate must exceed the miss-set's
  own variance, stable across K=3. **Reflection or `status!=404` ALONE is only Tentative.**
- **REST param → Confirmed:** existing ≥2-of-3 full-token reflection witness
  (`discover.rs:1012`) PAIRED with a random-non-param-key negative control that must NOT reflect.
- **GraphQL field → Confirmed:** type-error differential (above). Data-shape return earns reachability.
- **Zero new lattice variants:** Confirmed→`Supported`/`fired_hit`; pre-probe/no-witness→`Unconfirmed`→
  `NotObserved` (ghost-op retained, **never** `NotPresent`); mutating discovered op→`PolicyBlocked`.
- **Gotcha:** `openapi.rs:347` `confirm_reachable = status!=404` is fine for de-staling a SPEC op but is
  the soft-404-vulnerable heuristic — **v19 must gate undocumented-discovery behind the calibrated
  differential**, never reuse `status!=404` as a discovery witness.

## Central hazard + pitfalls (HIGH — `v19-pitfalls.md`)

1. **Soft-404 / greedy catch-all → false-Confirmed ghost-op** (THE risk). A target that returns 200
   (and reflects input) for every path Confirms every guess. Guard: auto-calibration + a FIRING
   soft-404 negative control fixture (200s-everything → all `Unconfirmed`).
2. **GraphQL oracle cannot reuse the `_disc` echo** (H1) → the new error-string differential oracle.
   Cross-impl error-string stability (graphql-js vs async-graphql vs Apollo) is a **genuine external
   unknown** — needs a librarian/source pass before the oracle string-set is LOCKED.
3. **Candidate explosion / per-root budget starvation (DoS).** wordlist × methods × params; each
   `Invoke` = K=3 metered sends. Guard: cap candidates **before** gene-minting (per-gen + total),
   per-root sub-reserve, a `--undoc-probe-budget` knob; reuse the shipped reserved `DiscoveryBudget`
   (Arc<AtomicUsize> across the JoinSet); detect budget untouched.

## Locked-invariant compliance (HIGH)

- **Zero new crate:** all techniques pure-algorithm over the DEFAULT graph (`reqwest`, `serde_json`,
  `regex`, `rand_chacha` — `Cargo.toml:85-117`). No `strsim` (server computes distance; we regex-extract).
- **Byte-unchanged default:** wordlist ships as `const &[&str]` / `include_str!` **feature-gated under
  `discover`** (first embedded corpus in `src/evo/` — must be added to `DISCOVER_MARKERS`); the fitness
  term uses the `let-f` rebind-at-END mechanism (H2: **never** convert to `let mut f`).
- **Determinism:** all randomness seeded from the engine ChaCha via `TaintGen`, never `thread_rng`;
  fixed-order corpus slice.
- **Scope/SSRF:** dual scope-check (door gate 1 `harness.rs:464` + frontier `enqueue_candidate`
  `crawl.rs:1489`); no new gate needed.
- **Output honesty:** discovered ops are SURFACE facts, never SARIF *results* (`sarif.rs:248-272`);
  unconfirmed candidates never become findings; confirmed-undoc tagged distinctly (H5 dedup collision).

## Net-free proof strategy (HIGH)

One `tests/discover_undocumented.rs` cloning P86/P78: loopback `FixtureServer` serving spec {A,B} +
undocumented op C + undocumented GraphQL field, driven through the PRODUCTION adapters over the real
`*_metered` doors (not stubs); **discovery ON vs OFF ablation** (only ON reaches C `Confirmed`, delta
attributable); **two firing negative controls** (soft-404-everything, known-absent field → both
`Unconfirmed`); fixed-seed byte-identical re-run + reserved-budget-untouched-detect assertion.

## Gates every v19 change must pass

`tests/sec_regression.rs` (send-monopoly, no reqwest in evo/protocol) · `tests/discover_cfg_coverage.rs`
(+ `DISCOVER_MARKERS`, every new symbol `#[cfg(discover)]`) · `tests/banned_dep_gate.rs`
`build25_discover_graph_carries_no_banned_dependency_class` (zero `[dependencies]` delta) · per-family
firing controls (pattern `tests/discover_witness.rs`).

## Open unknowns (flag for planning / the requirements-interrogator)

- **U1:** GraphQL error-message differential stability across server implementations — LOCK the oracle
  string-set only after a source pass (graphql-js / Apollo / async-graphql / graphql-ruby).
- **U2:** `w_novel_ops` weight tuning (guessed-vs-recovered ops) — a FIT-03-class ablation, not a
  free parameter.
- **U3:** wordlist size/source — vendor a SMALL seeded corpus (SQLi-corpus convention `sqli.rs:107`);
  size vs. budget vs. default-binary bloat is a design choice.
