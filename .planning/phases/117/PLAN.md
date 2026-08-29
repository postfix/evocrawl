---
author: architect
responsible: engineer
phase: 117
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/phases/117/CONTEXT.md
---

# Phase 117 — Plan (Higher-fidelity taint: char/substring provenance + sanitizer-bypass)

Each success criterion → concrete edits (verified file:line at plan time) + verification.

## SC1 — char/substring provenance + `WireTaintMarker.anchor` + `WireTaintFlow.partial` (DOMTAINT-01)

1. `proto/src/lib.rs`:
   - NEW `WireTaintAnchor{offset:u32,length:u32,prefix:String}` + `WireTaintAnchor::for_marker(marker)`
     (FNV-1a one-way digest, uppercase-hex, `T`-sentinel; offset/length = high-entropy tail). `const
     MARKER_ENTROPY_TAIL=32`.
   - `WireTaintMarker`: add `anchor: Option<WireTaintAnchor>` (serde default, skip-if-none); switch to a
     **manual `PartialEq`/`Eq` over `(source,marker)`** (anchor EXCLUDED).
   - `WireTaintFlow`: add `partial: bool` (serde default, skip-if-false via `is_false`); already
     `Eq`-over-`(source,sink)` (partial excluded, no change). Add module `fn is_false(&bool)->bool`.
2. `sidecar/src/main.rs` `INIT_SCRIPT` `taintCheck`: add `TAINT_SUBWINDOW_MIN=16`, `TAINT_ENTROPY_TAIL=32`,
   `hasMarkerSubwindow(hay,marker)` (scan only the hex tail for a ≥16 contiguous window). On a non-full
   marker match with a tail sub-window ≥ threshold ⇒ push `{source,sink,partial:true}`; below-threshold ⇒
   NO flow (NotObserved). A later FULL match upgrades a partial-only record.
3. `src/evo/sidecar_executor.rs`:
   - Core mint (`proto::WireTaintMarker{...}`) populates `anchor: Some(WireTaintAnchor::for_marker(&marker))`.
   - `TaintFinding`: add `partial: bool` (excluded from the `(url,source,sink,confidence)` dedup key).
   - `absorb` confidence: a partial flow ⇒ `Tentative` (before the execution gate); carry `finding.partial`.
4. FIRING control (real-Chrome, `#[cfg(feature="sidecar")]`+`#[ignore]`): benign string near a sink stays
   NotObserved; below-threshold fragment stays NotObserved.

## SC2 — sanitizer-bypass witnesses + `WireTaintFlow.sanitizer_bypassed` (DOMTAINT-02)

1. `proto/src/lib.rs`: `WireTaintFlow.sanitizer_bypassed: bool` (serde default, skip-if-false; excluded
   from `Eq`).
2. `sidecar/src/main.rs` `taintCheck`: `isExecSink(sink)` (HTML/JS-executing sinks); a FULL-marker flow at
   an executing sink sets `sanitizer_bypassed:true` on the flow.
3. `src/evo/sidecar_executor.rs` `absorb`: `finding.sanitizer_bypassed = flow.sanitizer_bypassed &&
   resp.xss_execution` (Firm gate — witness ONLY on actual execution); a full flow with execution is
   already `Firm` via `flow_confidence`. Never Firm on a partial flow (SC1 order).
4. FIRING control (real-Chrome): a correct HTML-encode fixture neutralizes the payload ⇒ no execution ⇒
   flow stays Tentative, NO witness.

## SC3 — SEC-21 redaction test (load-bearing)

`proto/src/lib.rs` DEFAULT test `anchor_never_serializes_marker_bytes`: construct a high-entropy marker +
`WireTaintAnchor::for_marker`, serialize the anchor, assert NO full marker, NO high-entropy tail, and NO
contiguous ≥8-byte marker substring anywhere in the serialized anchor; assert a partial flow carries no
marker bytes either.

## SC4 — invariants (byte-identical default)

DEFAULT: proto tests prove partial/sanitizer_bypassed/anchor are (a) EXCLUDED from the dedup key, (b)
skip-omitted when false/none (byte-identical wire). `WireTaintAnchor::for_marker` lives in the dep-free
proto crate (zero new crate). Re-assert `cargo tree -e no-dev` sha == `a7753795…`, empty `Cargo.lock`
diff, no new dependency, default + dom-xss suites green, clippy 0 new.

## DEFAULT net-free tests (pure Rust)

- proto: `partial_and_sanitizer_bypassed_excluded_from_eq_dedup_key`,
  `partial_and_sanitizer_flags_round_trip_and_are_omitted_when_false`, `anchor_never_serializes_marker_bytes`.
- core (`sidecar_executor.rs`): `taint_partial_requires_high_entropy_subwindow_above_threshold` (Rust
  mirror of `hasMarkerSubwindow`), `absorb_partial_flow_is_tentative_never_firm`,
  `absorb_sanitizer_bypass_is_firm_only_on_execution`.

## Real-Chrome tests (`tests/dom_xss_taint.rs`, `#[cfg(feature="sidecar")]`+`#[ignore]`)

4 fixtures (`dom_taint_{partial,benign,bypass,encoded}.html`) over loopback http (404 the injected
`<img src=x>` so `onerror` fires): `char_provenance_partial_is_tentative`,
`char_provenance_benign_control_stays_notobserved`, `sanitizer_bypass_is_firm_only_on_execution`,
`sanitizer_correct_neutralization_control_stays_tentative`. Run if Chrome present (clear
`/tmp/chromiumoxide-runner` between runs) else `--no-run` compile-check.

## Verification commands

`cargo tree -e no-dev | sha256sum`; `git diff Cargo.lock`; `git diff Cargo.toml proto/Cargo.toml
sidecar/Cargo.toml`; `cargo test`; `cargo test --features dom-xss`; `cargo test -p evocrawl-sidecar-proto`;
`cargo test --features dom-xss,sidecar --test dom_xss_taint -- --list`/`--ignored`; `cargo clippy` +
`cargo clippy --features dom-xss`.
