---
author: architect
responsible: qa
phase: 112
verdict: passed
requirements: [DOMFIT-01, DOMFIT-02]
---

# Phase 112 — Verification (independent, goal-backward)

**Verdict: `passed`.** All 6 success criteria met with CAPTURED command evidence, checked against code
REALITY (not the SUMMARY). Every gate output below is verbatim from `cargo`/`nm` on this working tree.

## Baseline (regression reference, captured before edits)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
cargo test (default, aggregated) → PASSED=401 FAILED=0 IGNORED=0
```

## Criterion-by-criterion (goal-backward)

### SC1 — Firm-only per-eval delta into `SequenceOutcome.taint_flow_count` — VERIFIED
- Code reality: `execute.rs:88-95` declares `#[cfg(feature="dom-xss")] #[serde(default,
  skip_serializing_if="usize_is_default")] pub taint_flow_count: usize`. `usize_is_default` re-gated to
  `#[cfg(any(feature="discover", feature="dom-xss"))]` (`execute.rs:99`). `sidecar_executor.rs`:
  `firm_flow_count()` (`:254-265`) filters `confidence == Confidence::Firm`; `absorb` snapshots
  `firm_pre_len` BEFORE the flow loop (`:297-300`) and writes `taint_flow_count = firm_flow_count() -
  firm_pre_len` after the loop (`:316-318`, into the outcome at `:352-353`). A Tentative flow-alone
  never increments the Firm count ⇒ zero delta. Dedup identity unchanged: `TaintFinding` `Eq` still
  `(url, source, sink, confidence)`-derived and pushed via `!contains(&finding)` (`:295-296` original)
  — provenance NOT added to the key (✎RT-m4).
- Witness (unit behavior): the E2E asserts a real Firm finding maps to `taint_flow_count >= 1`; the
  Tentative-contributes-zero property is enforced structurally (only `Firm` findings are counted).

### SC2 — `Weights.w_dom` + END-of-chain score term; default byte-identical — VERIFIED
- `fitness.rs:50-60` `#[cfg(feature="dom-xss")] pub w_dom: f64` AFTER the discover fields; Default
  `w_dom: 15.0` (`:85-89`); score appends `#[cfg(feature="dom-xss")] let f = f + (o.taint_flow_count as
  f64) * w.w_dom;` at the END of the let-`f` chain (`:150-155`). No `let mut f`; no new RNG draw
  (grep of the diff shows no `rng`/`gen`/`sample` addition).
- Default byte-identity witness: `default_weights_downweight_...` + `no_signal_scores_zero` +
  `linear_sum_matches_weights` all pass under default (in the 403 suite); the `dom-xss` field/term is
  `#[cfg]`-absent under default (proven by the nm gate below, SC6).

### SC3 — net-free synthetic-outcome ablation (DEFAULT-discipline gate) — VERIFIED
```
cargo test --features dom-xss --test dom_xss_fitness
running 5 tests
test ablation_is_deterministic_per_seed ... ok
test ablation_on_minus_off_equals_k_w_dom_multi_seed ... ok
test w_dom_is_additive_to_v5_proxies ... ok
test w_dom_rewards_firm_flow_delta_exactly ... ok
test w_dom_zero_is_blind_control ... ok
test result: ok. 5 passed; 0 failed; 0 ignored
```
- Net-free, deterministic (pure fitness math, NO GA engine, NO RNG), multi-seed (fixed 8-seed panel),
  ON−OFF delta == `k·w_dom` EXACTLY, `w_dom=0` blind control, pre-registered protocol doc-block BEFORE
  the assertions. Clones the `discover_fitness.rs` shape (`#![cfg(feature="dom-xss")]`, as
  `discover_fitness.rs` is `#![cfg(feature="discover")]`).

### SC4 — separate `#[cfg(sidecar)]+#[ignore]` real-Chrome Firm E2E — VERIFIED (compiles + registered; not run: no real Chrome in gate)
```
cargo test --features sidecar,dom-xss --test dom_xss_sidecar_e2e --no-run → Finished ✓
cargo test --features sidecar,dom-xss --test dom_xss_sidecar_e2e -- --list --ignored
  firm_taint_flow_count_nonzero_via_sidecar: test
  1 test, 0 benchmarks
```
- Gated `#![cfg(all(feature="sidecar", feature="dom-xss"))]` + `#[ignore]` ⇒ NOT in the default gate
  (confirmed: default suite shows it 0 times). Single isolated eval; set-membership assertion
  (`taint_flow_count >= 1` + `location→innerHTML` finding is `Firm`). Fixture `taint_firm.html`
  (`location.hash→innerHTML` WITH an executing `<img onerror>` on the same assignment → per-run Firm).
  Tier: `manual_review` for the live-Chrome behavior (requires a built sidecar + real browser); the
  Firm-mapping LOGIC it exercises is the same `absorb` path unit-covered by SC1/SC3.

### SC5 — honest steering wording — VERIFIED
- `fitness.rs:50-60` doc-comment: "reinforces execution-confirmed client-side-injectable lineages";
  "run-level attribution is a DOCUMENTED CEILING" (per-RUN, `sidecar_executor.rs:279-298`); "NOT yet
  wired to any gadget family (deferred to P116 … per-candidate — ✎RT-B1)". Matches DOMFIT-01 verbatim
  intent.

### SC6 — DEFAULT dep-graph + nm cfg-coverage + test count + clippy — VERIFIED
```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git diff --stat Cargo.lock       → (empty) ✓
cargo test (default)             → PASSED=403 FAILED=0 IGNORED=0 ✓ (baseline 401 + 2 new dom_xss_cfg_coverage; the 5 ablation tests are dom-xss-gated ⇒ additive only under --features dom-xss)
cargo test --features dom-xss    → PASSED=408 FAILED=0 IGNORED=0 ✓
cargo test --features dom-xss --test dom_xss_cfg_coverage
  test default_rlib_has_no_dom_xss_only_symbols ... ok
  test negative_control_dom_xss_rlib_contains_dom_xss_symbols ... ok
  test result: ok. 2 passed; 0 failed
nm target/dom_xss_cfg_default/debug/libevocrawl.rlib | grep -c firm_flow_count → 0            ✓ (absent from default)
nm target/dom_xss_cfg_feature/debug/libevocrawl.rlib | grep    firm_flow_count →
  _ZN8evocrawl3evo16sidecar_executor15SidecarExecutor15firm_flow_count17h15174545e581b3cdE   ✓ (present under dom-xss)
cargo clippy                     → 1 warning src/detect/sarif.rs:171 (manual_contains; UNTOUCHED, pre-existing per P111 SUMMARY) → 0 NEW ✓
cargo clippy --features dom-xss  → 1 warning src/detect/sarif.rs:171 (same pre-existing)                                        → 0 NEW ✓
```

## Adversarial checks (goal-backward hunts)

- **Default drift?** sha == pinned + Cargo.lock diff empty + nm gate: `firm_flow_count` absent from the
  default rlib. The `w_dom` term and `taint_flow_count` field are `#[cfg]`-erased under default. NEGATIVE.
- **Vacuous nm gate?** Negative control confirms `firm_flow_count` PRESENT under `--features dom-xss`
  (mangled symbol captured). The gate would fire on an un-gated leak. NEGATIVE.
- **False Firm / Tentative leakage into the reward?** `firm_flow_count` filters strictly on
  `Confidence::Firm`; the delta is a Firm-count difference, so a Tentative flow-alone yields zero.
  NEGATIVE (matches ✎I-M1).
- **New RNG draw / non-determinism?** No `rng`/`sample`/`gen` added; the ablation asserts per-seed
  determinism (byte-identical readings). NEGATIVE.
- **Dedup key creep?** `TaintFinding` `Eq` unchanged; no provenance field added this phase. NEGATIVE
  (✎RT-m4).

## Residual / carry-forward

- **DOMFIT-01 gadget-family wiring** is intentionally INCOMPLETE (base term only) — completes in P116
  under the per-candidate-oracle discipline (✎RT-B1). This is the roadmap's stated split, not a gap.
- The real-Chrome E2E is `manual_review`-tier here (no browser in the automated gate) but compiles,
  registers as ignored, and exercises the same `absorb` Firm-mapping path unit-verified by SC1/SC3.
