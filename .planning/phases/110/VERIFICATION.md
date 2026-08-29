---
author: reviewer
responsible: architect
phase: 110
verdict: passed
requirements: [UNDOC-02, UNDOC-05]
verification_kind: independent
---

# Phase 110 — Verification (Novel-surface fitness + cooperative feedback + provenance output)

**Independent verdict: PASSED.** An independent reviewer (OMP `task`, agent `Phase110Runner.P110Verify-2`,
`overall_correctness: correct`, confidence 0.97, ZERO findings) re-checked all four ROADMAP Phase 110
criteria against CODE REALITY and re-ran every gate; three adversarial hunts (default-fitness drift,
unconfirmed-reward leak, fold-back collision) all returned NEGATIVE. The runner also ran the gates directly
(cargo authoritative) and pasted the outputs below. `agents_installed:false` ⇒ this on-disk record + the
green gate outputs are the verification of record; no machine-typed `gate_result` event.

## Per-criterion verdict (ROADMAP Phase 110 criteria 1–4)

### Criterion 1 — `w_novel_ops` appended via let-f rebind; confirmed-only reward — **PASS**
- `src/evo/fitness.rs` `score()` uses a `let f = <5-proxy sum>; … let f = f + term; f` rebind chain with
  NO `let mut f`. The shipped `#[cfg(discover)] let f = f + calibrated_ops*w_discover` rebind is followed by
  the NEW `#[cfg(discover)] let f = f + (o.confirmed_undoc_ops as f64) * w.w_novel_ops;` appended at the END,
  immediately before the bare `f` (✎I-M2/H2 held).
- `Weights.w_novel_ops` is `#[cfg(feature="discover")]` (Default 12.0) — absent from the default 5-field
  struct. `SequenceOutcome.novel_undoc_ops` + `confirmed_undoc_ops` (`src/evo/execute.rs`) are
  `#[cfg(feature="discover")]` + `#[serde(default, skip_serializing_if = "usize_is_default")]`.
- The reward reads `confirmed_undoc_ops` ONLY — NOT `novel_undoc_ops`.
- Crediting (`src/evo/default_executor.rs` `realize_invokes`): `tally.novel_undoc_ops += 1` fires for every
  realized guessed probe; `tally.confirmed_undoc_ops += 1` sits ONLY inside `if let Some(op) = confirmed`
  (alongside `calibrated_ops += 1` — the intentional D110-DOUBLE-CREDIT). All 4 outcome-construction sites
  copy both new fields.
- **Confirmed-only reward proven:** `discover_novel_fitness::unconfirmed_probe_reveals_but_earns_zero_reward`
  — a WAF-constant-200 (soft-404) probe yields `confirmed_undoc_ops == 0`, `novel_undoc_ops >= 1`,
  `recovered_operations()` empty, and `score(out) == score(default)` ⇒ ZERO `w_novel_ops` reward (the ✎RT-B1
  quarantine holds in the reward path). Plus 3 unit tests in `discover_fitness.rs`
  (`w_novel_ops_rewards_confirmed_undocumented_surface`, `unconfirmed_novel_reveal_earns_zero_reward`,
  `w_novel_ops_zero_isolates_and_is_additive`).

### Criterion 2 — In-phase ablation, attributable delta > 0 (✎RT-M2) — **PASS**
- `discover_novel_fitness::ablation_novel_ops_contribution_is_attributable` confirms ONE undocumented REST
  op (200-vs-404 calibrated differential) + ONE GraphQL field (D107-U1 type-error differential) through the
  PRODUCTION `OpenApiAdapter` + `GraphQlAdapter` over the reserved metered door ⇒ `confirmed_undoc_ops == 2`.
- **Measured ablation delta (recorded):** scoring that outcome with `w_novel_ops` ON vs OFF (all other
  weights held constant — RT-14 isolation) yields an ATTRIBUTABLE **`weight_delta = 24.0` = 2 × w_novel_ops
  (12.0), > 0**. The full discovery-ON-vs-OFF run advantage is `48.0` (= 2×w_discover + 2×w_novel_ops, the
  double-credit); the w_novel_ops MARGINAL contribution to that advantage is exactly `24.0` (removing the
  weight removes exactly its 2×w_novel_ops steering). Printed:
  `P110 ABLATION (✎RT-M2): confirmed_undoc_ops=2 w_novel_ops=12.0 => ATTRIBUTABLE weight_delta=24
  (=2*w_novel_ops, isolated); full run advantage(ON-OFF)=48 (=2*w_discover + 2*w_novel_ops); w_novel_ops
  marginal contribution=24 (> 0)`.

### Criterion 3 — UNDOC-05 fold-back, Guessed-tagged, `(method,path)` non-collision — **PASS**
- `discover_novel_fitness::confirmed_op_folds_guessed_tagged_and_seeds_frontier`: the confirmed guessed op
  folds into `report.rest_operations` via `fold_ops_into_surface` with `GUESSED_EVIDENCE_TAG` in
  `provenance` (the ✎RT-M3 carrier) AND seeds the crawl frontier (a concrete reachable-GET URL). The full
  live pipeline (`recovered_operations()` → `run_esm` `discovered_ops` → `apply_esm_batch` →
  `fold_ops_into_surface` + `enqueue_candidate`, `crawl.rs:715,824-848`) is intact from v15/P108/P109.
- `discover_novel_fitness::guessed_op_does_not_collide_with_spec_op`: a guessed op sharing `(GET,/api/secret)`
  with a pre-seeded SPEC op leaves exactly ONE entry whose provenance is still `["openapi-spec"]` — a
  guessed op never overwrites, duplicates, or pollutes spec surface. `fold_ops_into_surface`'s first-wins
  `(method,path)` dedup (`discover.rs:1958-1975`) is UNCHANGED (behaviour-preserving; doc clarifies the
  now-load-bearing UNDOC-05 role).
- Unconfirmed candidates never fold (criterion 1 test: `recovered_operations()` empty on an unconfirmed
  probe ⇒ nothing reaches `fold_ops_into_surface`).

### Criterion 4 — Determinism end-to-end + reserved budget bounds probes / detect budget untouched — **PASS**
- `discover_novel_fitness::deterministic_and_reserved_budget_bounds_probes`: two runs of the SAME confirmable
  fixture yield identical `(confirmed_undoc_ops, novel_undoc_ops, calibrated_ops)` + byte-identical folded
  surface (seeded-ChaCha determinism preserved). The reserved `DiscoveryBudget` is spent
  (`remaining() < 500`) while the shared detect budget delta is `0` on BOTH runs (reserved `EnumBudget`
  partition only, `harness.rs:490-496`).

## Gate results (independently re-run; cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_cfg_coverage    → 2 passed; 0 failed ✓ (no new symbol leaks; markers absent from default rlib)
cargo test --features discover --test sec_regression           → 17 passed; 0 failed ✓ (send-monopoly; no new source file ⇒ no new firing control)
cargo test --features discover --test banned_dep_gate          → 16 passed; 0 failed ✓
cargo test --features discover --test discover_witness         → 4 passed; 0 failed ✓ (v15 unregressed)
cargo test --features discover --test discover_undoc_oracle    → 7 passed; 0 failed ✓ (P108 unregressed)
cargo test --features discover --test discover_undoc_quarantine→ 5 passed; 0 failed ✓ (P107 unregressed)
cargo test --features discover --test discover_undoc_graphql   → 9 passed; 0 failed ✓ (P109 unregressed)
cargo test --features discover --test discover_fitness         → 10 passed; 0 failed ✓ (7 shipped + 3 new w_novel_ops)
cargo test --features discover --test discover_novel_fitness   → 5 passed; 0 failed ✓ (NEW: ablation + confirmed-only + fold-back×2 + determinism/budget)
cargo test              --test evo_value_gate                  → 7 passed; 0 failed ✓ (FITNESS STABILITY, default)
cargo test --features discover --test evo_value_gate           → 7 passed; 0 failed ✓ (fitness stability, discover)
cargo test              --lib evo::fitness                     → 5 passed; 0 failed ✓ (default fitness unit tests unchanged)
cargo clippy --features discover → 1 warning, src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 672 passed; 0 failures ✓ (664 P109 baseline + 8 new)
```

## Fitness-stability proof (✎I-M2/H2)

Under the DEFAULT build every new carrier (`Weights.w_novel_ops`, `SequenceOutcome.novel_undoc_ops` +
`confirmed_undoc_ops`, the `score()` term) is `#[cfg(feature="discover")]` ⇒ cfg-eliminated, leaving
`let f = <5-proxy expr>; f` — a trivial byte-identical binding. Proven behaviourally by the DEFAULT
`evo_value_gate` (7/7) + `evo::fitness` lib tests (5/5), GREEN and UNCHANGED. The `discover_cfg_coverage`
gate confirms no discover-only symbol leaks into the default rlib.

## Notes
- P110 introduces NO new NAMED discover-gated symbol (the fitness term is inline; the new fields emit no
  `nm` symbol; the fold-back reuses the existing `fold_ops_into_surface`) ⇒ no new `DISCOVER_MARKERS`
  registered; the cfg-coverage gate stays non-vacuous + GREEN on the existing markers.
- D110-DOUBLE-CREDIT (accepted): a Confirmed guessed op credits BOTH `calibrated_ops` (w_discover, from
  P108/P109) AND `confirmed_undoc_ops` (w_novel_ops) — intentional additive steering toward undocumented
  surface. The isolatable w_novel_ops contribution is the ablation `weight_delta = 24.0`.
- CARRY-FORWARD to P111: D108-METHOD (method witness = 405-vs-404 STATUS, not `Allow`) for the per-family
  ceiling statement.
- `.smtc/memories/architect-*` remain untracked (not swept).
