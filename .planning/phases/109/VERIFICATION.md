---
author: reviewer
responsible: architect
phase: 109
verdict: passed
requirements: [UNDOC-04a, UNDOC-04b]
verification_kind: independent
---

# Phase 109 — Verification (GraphQL field-existence oracle + argument binding)

**Independent verdict: PASSED.** An independent reviewer (OMP `task`, agent `Phase109Runner.P109Verify`,
`overall_correctness: correct`, confidence 0.97, ZERO findings) re-checked all four ROADMAP criteria
against CODE REALITY and re-ran every gate. The runner then re-ran the gates directly (cargo authoritative)
and pasted the outputs below. `agents_installed:false` ⇒ this on-disk record + the green gate outputs are
the verification of record; no machine-typed `gate_result` event.

## Per-criterion verdict (ROADMAP Phase 109 criteria 1-4)

### Criterion 1 — UNDOC-04a: field-existence Confirmed via suggestion-INDEPENDENT type-error differential — **PASS**
- `field_not_found_error` (`src/evo/discover.rs`) matches EXACTLY the P107-locked D107-U1 set
  `FIELD_NOT_FOUND_RE = (?i)(cannot query field|unknown field|doesn'?t exist on type)` — verbatim, across
  graphql-js / Apollo / async-graphql / graphql-ruby wording. It does NOT call `parse_field_suggestions`
  (`graphql.rs:290`) ⇒ suggestion-INDEPENDENT; `parse_field_suggestions` remains a Firm candidate SOURCE
  only.
- `graphql_field_verdict(guessed, control)` returns `Confirmed` IFF the guessed field's response has NO
  field-not-found error AND the high-entropy bogus control DOES; `Unconfirmed` when the guessed field
  errors (absent) or no observation; `Degraded` when the control ALSO has no error (the engine masks BOTH
  suggestions and the distinguishable error — the D107-U1 honesty ceiling; NOT absent, NOT a false
  Confirmed).
- Integration: `tests/discover_undoc_graphql.rs::positive_field_confirms_credits_and_folds_guessed_surface`
  — a real undocumented field reaches `Confirmed` for the FIRST time: `calibrated_ops > 0`, the op folds as
  `Guessed` + `GUESSED_EVIDENCE_TAG` + `undoc-graphql-field`, reserved partition spent, detect budget
  UNTOUCHED. Firing negatives: `negative_known_absent_field_unconfirmed` (Unconfirmed ⇒ zero) +
  `negative_suppressed_both_degraded_not_absent` (Degraded ⇒ zero, and the pure verdict asserts Degraded
  NOT Unconfirmed — i.e. "not absent").

### Criterion 2 — UNDOC-04b: argument-rendering built in `graphql_synthesize`, arg-reflection Confirmed else Degraded, never conflated — **PASS**
- `graphql_synthesize` (`src/protocol/graphql.rs`) now SPLITS `final_bindings`: a key carrying
  `GRAPHQL_ARG_PREFIX` renders as a field ARGUMENT with its VALUE (`field(name: "value")`, JSON-escaped
  literal — the value is NO LONGER discarded); every other key renders as a selection subfield BYTE-
  IDENTICAL to v15 (the empty-`arg_clause` path reproduces the v15 `field`/`field { … }` forms exactly).
- Arg-reflection (`undoc_graphql_arg_reflects`) runs ONLY after 04a Confirmed, mints a run-scoped token,
  synthesizes `query { field(arg: "<token>") }` via `adapter.synthesize` (exercising the new machinery),
  and adds the `undoc-graphql-arg` tag IFF `reachability_verdict(token, echoes) == Confirmed` (≥2-of-3
  full-token reflection); else NO tag (04b Degraded — the honest thin-argument outcome).
- Not conflated: `positive_arg_reflection_adds_arg_tag` (reflecting fixture ⇒ BOTH tags) vs
  `field_confirms_but_arg_degraded_no_arg_tag` (non-reflecting fixture ⇒ `undoc-graphql-field` present,
  `undoc-graphql-arg` ABSENT). The op's `Confirmed` status is 04a's; the arg tag is a separate signal.

### Criterion 3 — Discriminating controls IN-PHASE (paired positive + firing negatives + discrimination) — **PASS**
- Paired positive lands in-phase (criterion-1/2 tests). Firing negatives land in-phase (known-absent →
  Unconfirmed; suppress-both → Degraded, NOT absent). `suggestion_independent_and_discriminates` proves
  (a) the confirm rides the error TEXT with NO `Did you mean` clause, and (b) an always-Unconfirmed oracle
  (`graphql_field_verdict(None, Some(err))`) FAILS the positive while the real differential Confirms it —
  the discrimination is non-vacuous. `mutation_gene_is_declined_by_construction` proves mutation/
  subscription is `PolicyBlocked` by construction (oracle returns `None` for a non-`query` op-id).

### Criterion 4 — v15 GraphQL discover regression re-asserted + default dep-graph-neutral — **PASS**
- `discover_witness` GREEN (4/4) — the shipped v15 GraphQL/OpenAPI discover path unregressed (the
  `graphql_synthesize` change is additive: non-prefixed bindings byte-identical).
- DEFAULT `cargo tree -e no-dev` sha256 == `a7753795…` (unchanged); `discover_cfg_coverage` GREEN (the new
  P109 NAMED symbols are ABSENT from the default rlib / PRESENT under `discover`). All new code is
  `#[cfg(feature="discover")]`; ZERO new `[dependencies]`; no new cargo feature.

## Gate results (runner-pasted, cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_undoc_graphql     → 9 passed; 0 failed ✓ (04a positive + 04b arg + 04b-degraded + firing negatives + discrimination + mutation-declined + gene-source)
cargo test --features discover --test discover_witness           → 4 passed; 0 failed ✓ (v15 GraphQL discover UNREGRESSED — ✎I-m1)
cargo test --features discover --test discover_undoc_quarantine  → 5 passed; 0 failed ✓ (P107 unregressed)
cargo test --features discover --test discover_undoc_oracle      → 7 passed; 0 failed ✓ (P108 unregressed)
cargo test --features discover --test discover_cfg_coverage      → 2 passed; 0 failed ✓ (new P109 symbols absent from default rlib / present under discover)
cargo test --features discover --test sec_regression             → 17 passed; 0 failed ✓ (send-monopoly evo/protocol; run WITHOUT test-bypass; no new source file ⇒ no new firing control)
cargo test --features discover --test banned_dep_gate            → 16 passed; 0 failed ✓
cargo clippy --features discover → 1 warning, src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 664 passed; 0 failures ✓ (P108 baseline 655 + 9 new P109)
```

## Adversarial checks (task-done ≠ goal-achieved)

- **No conflation of 04a/04b:** confirmed at code + test level — distinct verdicts, distinct evidence tags.
- **No stub/placeholder/TODO:** the oracle sends real read-classified query POSTs through the production
  GraphQlAdapter door; verdicts are real pure functions unit-tested net-free.
- **Degraded is honest, not a gap:** the suppress-both engine and thin-argument cases land Degraded by
  design (D107-U1 honesty ceiling / UNDOC-04b contingency), NOT reported absent or falsely Confirmed.
- **Quarantine still holds:** an UNCONFIRMED/DEGRADED guessed GraphQL field credits ZERO (the P107/P108
  discipline extended to GraphQL, not deleted).
- **Read-safe / bounded:** every probe is a `query` overloaded onto POST (read-classified, gate-2 safe) on
  the reserved `DiscoveryBudget`; the shared detect budget is asserted UNTOUCHED.
