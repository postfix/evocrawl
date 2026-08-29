---
author: architect
responsible: architect
phase: 112
status: complete
phase_type: implementation
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: [ROADMAP.md, REQUIREMENTS.md, CONTEXT.md]
---

# Phase 112 — Executable Plan

All line anchors below were VERIFIED against disk (read snapshots) before authoring. Symbols grounded:
`SequenceOutcome` (`execute.rs:30`), `Weights` + `WeightedFitness::score` (`fitness.rs:24/108`),
`SidecarExecutor::absorb` (`sidecar_executor.rs:256`), `TaintFinding`/`Confidence` (`sidecar_executor.rs:55`,
`detect::findings::Confidence`).

## Edit 1 — `Cargo.toml`: add the `dom-xss` feature (SC6)

Insert after the `sidecar = []` feature block (currently ends `Cargo.toml:177`, before `proto` at `:178`):

```
# v20.0 Deep DOM-XSS carriers (DOMFIT-02, P112) — OFF by default so the default single-static-musl
# graph + binary are byte-unchanged (nm cfg-coverage gate + default `-e no-dev` sha == a7753795… prove
# it locally). Dep-free umbrella: gates the `w_dom` fitness term + its Firm-only per-eval taint-flow
# delta counter (and, in later phases, the SPA/shadow reach + broadened DOM sinks/sources). The `w_dom`
# real-Chrome E2E needs `--features dom-xss,sidecar`. Adds NO crate to ANY graph.
dom-xss     = []
```

## Edit 2 — `src/evo/execute.rs`: `SequenceOutcome.taint_flow_count` + re-gate helper (SC1)

- Append the field before the closing brace of `SequenceOutcome` (after `confirmed_undoc_ops` at `:87`,
  before `}` at `:88`):
  ```
      /// v20.0 DOMFIT-02: per-eval delta of NEW `Firm`-tier client-side taint flows this evaluation
      /// surfaced (flow + real JS execution on the SAME run — `sidecar_executor::absorb` snapshots the
      /// Firm-filtered count BEFORE the flow loop and writes the post-loop delta). A `Tentative`
      /// flow-alone contributes ZERO (✎I-M1). The ONLY quantity the `w_dom` fitness term rewards.
      /// Reuses the shipped wire `taint_flows` — NO wire change. Absent under `default`; skip-if-zero.
      #[cfg(feature = "dom-xss")]
      #[serde(default, skip_serializing_if = "usize_is_default")]
      pub taint_flow_count: usize,
  ```
- Re-gate `usize_is_default` (`:91`) from `#[cfg(feature = "discover")]` to
  `#[cfg(any(feature = "discover", feature = "dom-xss"))]` (SC1 ✎I-m1: `dom-xss`-without-`discover`
  must compile the serde helper).
- Append `#[cfg(feature = "dom-xss")] taint_flow_count: 0,` to the EchoExecutor full literal (before `}`
  at `:260`).

## Edit 3 — `src/evo/fitness.rs`: `Weights.w_dom` + Default + score term (SC2)

- Append field after `w_novel_ops` (`:49`), before `}` (`:50`), cfg-gated `dom-xss`, with the honest
  steering doc-comment (SC5: reinforces execution-confirmed client-side-injectable lineages; run-level
  Firm attribution is a documented ceiling; NOT wired to any gadget family — deferred to P116).
- Append the Default line after `w_novel_ops: 12.0,` (`:73`), before `}` (`:74`):
  `#[cfg(feature = "dom-xss")] w_dom: 15.0,`.
- Append the score rebind at the END of the let-`f` chain (after the last `#[cfg(feature="discover")]
  let f = …;` at `:133`, before `f` at `:134`):
  ```
      #[cfg(feature = "dom-xss")]
      let f = f + (o.taint_flow_count as f64) * w.w_dom;
  ```
- Patch the THREE always-compiled `Weights { … }` literals in `mod tests` (`:177-187`, `:217-227`,
  `:254-264`): add `#[cfg(feature = "dom-xss")] w_dom: 0.0,` so `cargo test --features dom-xss` compiles.
- Patch the always-compiled `outcome()` helper full `SequenceOutcome` literal (`:151-172`): add
  `#[cfg(feature = "dom-xss")] taint_flow_count: 0,`.

## Edit 4 — `src/evo/sidecar_executor.rs`: Firm-delta in `absorb` (SC1)

- Add a NAMED helper in `impl SidecarExecutor` (nm-enrollable dom-xss symbol):
  ```
      #[cfg(feature = "dom-xss")]
      fn firm_flow_count(&self) -> usize {
          self.taint_findings.iter().filter(|f| f.confidence == Confidence::Firm).count()
      }
  ```
- In `absorb`, snapshot BEFORE the flow loop (before `:284`):
  `#[cfg(feature = "dom-xss")] let firm_pre_len = self.firm_flow_count();`
- After the flow loop (after `:298`), compute the delta:
  `#[cfg(feature = "dom-xss")] let taint_flow_count = self.firm_flow_count() - firm_pre_len;`
- Add `#[cfg(feature = "dom-xss")] taint_flow_count,` (field-init shorthand) to the `SequenceOutcome`
  literal returned by `absorb` (after `confirmed_undoc_ops: 0,` at `:331`, before `}` at `:332`).

## Edit 5 — `tests/dom_xss_fitness.rs` (NEW): net-free synthetic ablation, DEFAULT gate (SC3)

`#![cfg(feature = "dom-xss")]`. Pre-register the protocol/threshold in a doc block BEFORE the assertions.
Tests:
- `w_dom_rewards_firm_flow_delta` — `dom_only(w)` scorer over `SequenceOutcome{taint_flow_count:k}` for a
  panel of k; assert `score == k·w` and `score − score(default) == k·w` EXACTLY.
- `w_dom_zero_is_blind_control` — with `w_dom = 0`, `taint_flow_count` contributes nothing.
- `ablation_on_minus_off_equals_k_w_dom_multi_seed` — a FIXED seed panel; each seed deterministically
  derives a synthetic outcome (k + v5 proxies via pure arithmetic, NO RNG); assert ON−OFF ==
  `k·w_dom` EXACTLY on EVERY seed (multi-reading), and determinism (same seed ⇒ identical readings).
- `dom_only` helper cfg-attributes the discover fields so it compiles under `dom-xss` alone AND
  `dom-xss,discover`.

## Edit 6 — `tests/dom_xss_sidecar_e2e.rs` (NEW): real-Chrome Firm E2E, ignored (SC4)

`#![cfg(all(feature = "sidecar", feature = "dom-xss"))]`, `#[tokio::test] #[ignore]`. Mirror
`sidecar_exec_xss.rs`'s `sidecar_bin()`/`fixture_url()` harness. Drive a SINGLE isolated empty-sequence
eval against the NEW `taint_firm.html`; assert `outcome.taint_flow_count >= 1` (set-membership) and the
recorded `location→innerHTML` finding is `Confidence::Firm`.

## Edit 7 — `tests/fixtures/taint_firm.html` (NEW): Firm fixture (SC4)

`location.hash → innerHTML` on load PLUS an `<img onerror=window.__xss(...)>` on the same assignment
(records the flow with the marker AND executes → per-run Firm).

## Edit 8 — `tests/dom_xss_cfg_coverage.rs` (NEW): nm cfg-coverage gate (SC6)

Mirror `tests/discover_cfg_coverage.rs`. `DOM_XSS_MARKERS = ["firm_flow_count"]`.
- `default_rlib_has_no_dom_xss_only_symbols` — default rlib contains NO marker.
- `negative_control_dom_xss_rlib_contains_dom_xss_symbols` — `--features dom-xss` rlib contains them.

## Verification commands (SC6 + all)

```
cargo tree -e no-dev | sha256sum                 # == a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
git diff --stat Cargo.lock                        # EMPTY
cargo test 2>&1 | grep 'test result:'             # 401 + new default ablation file (additive), 0 failed
cargo build --features dom-xss 2>&1 | tail -5     # Finished
cargo test  --features dom-xss --test dom_xss_fitness -- --nocapture
cargo test  --features dom-xss --test dom_xss_cfg_coverage
cargo clippy 2>&1 | tail -5                        # 0 new
cargo clippy --features dom-xss 2>&1 | tail -5     # 0 new
```
