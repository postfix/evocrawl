---
phase: 95
title: Honest output (OUT-19) + final safety/build gates + determinism + release + docs — summary
requirements: [OUT-19, SEC-18, BUILD-31, BUILD-32]
status: complete
---

# Phase 95 — SUMMARY

## What shipped

### SC1 — OUT-19 cross-format serialization + round-trip
- **`tests/h2desync_serialize.rs`** (NEW, net-free, `#![cfg(feature="h2probe")]`, 4 tests) — the
  now-complete `h2desync` §9.3 coverage table (rows that landed across 92–94) + the four v16 h2
  finding classes serialize + ROUND-TRIP across JSON / NDJSON / SARIF 2.1.0. Built through the SHIPPED
  API (never hand-fabricated statuses): the table uses `hidden_h2_status` / `downgrade_status(&Downgrade
  Verdict::…)` + `reserved_detectors().flat_map(family_coverage)`; findings carry protocol metadata only.
  - `h2_findings_and_coverage_render_and_round_trip` — JSON serialize→deserialize→`family_coverage` +
    findings byte-preserved; all APPLICABLE §9.3 statuses render (NDJSON + SARIF) with **`DiscoveryOnly`
    PRESENT** (the distinguishing h2 status) + **`Supported` ABSENT** (h2 ceiling tops at
    DiscoveryOnly/Degraded); one NDJSON record per row; no `not_present`/`"clean"`/CWE-`840`; finding
    CWE set exactly `{400, 444}`; SARIF 2.1.0 `$schema`/`version` + auto-derived CWE helpUris.
  - `run_level_results_are_separate_from_the_static_coverage_table` — SARIF `results` == findings count;
    the coverage table is a DISTINCT `runs[0].properties["evocrawl/family_coverage"]` bag; **tunnelling**
    (Unavailable, no executed probe) is a static row but NOT a result; hidden-h2 appears BOTH as a
    result AND as a static `NotObserved` row — the two honesty axes kept separate.
  - `reserved_families_render_unavailable_never_omitted` + `credential_pii_hygiene_no_secret_in_any_h2_
    output` — every reserved family Unavailable (never omitted); mappers + `passive_dos_fingerprint_
    ceiling()==NotObserved`; a planted secret/cookie/PII sentinel never reaches any format.
- **No output-layer source change was needed.** `h2probe ⊃ inject`, so the h2desync detectors'
  `family_coverage()` rows already thread into `ScanReport.family_coverage` (via `run_scan`) and render
  in all three formats through the shipped generic machinery (`FamilyCoverage` manual serde;
  `write_ndjson` `kind:"family_coverage"`; `to_sarif` property bag). Default output byte-identical
  (`#[cfg]` + `skip_serializing_if`; the whole surface is absent when `h2probe` is off).

### SC2 — SEC-18 (final automated) + BUILD-31 (final)
- Aggregate re-run (evidence in VERIFICATION.md): `sec_regression` 10/0 (`review03` covers
  `h2desync/**` path-aware); **FIRE proof** under `--features h2probe,test-bypass` — `review03` flags
  `src/detect/h2desync/mod.rs:60` (`_h2desync_bypass_direct_send`), and `rapid_reset_burst_body_no_
  direct_egress` + `h2desync_no_smuggle` FAIL (controls detected, scans non-vacuous).
- BUILD-31: default `cargo tree -e no-dev` sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` UNCHANGED; `sh scripts/banned-dep-gate.sh` PASS (h2probe clause: permits `h2`,
  membership delta over default EXACTLY `{fnv, h2, tokio-util}`, aws-lc/`*-sys` empty, inverse firing
  control fires); `banned_dep_gate` 11/0; nm cfg-coverage 2/2 (`h2probe_cfg_coverage` 4/0); clippy
  `--features h2probe --lib` == the inject baseline (2 warnings: sarif.rs `contains`, inject/budget.rs
  `unused_mut`), **0 new**.

### SC3 — BUILD-32 (determinism + aggregate controls + release + docs)
- Net-free deterministic suite + aggregate per-family firing controls green: `--lib h2desync` 36/0
  (incl. 5 `contract.rs` verdict-flip tests), `h2desync_rapid_reset` 3/0, `h2desync_malformed` 4/0,
  `h2desync_detect` 3/0, `h2probe_feasibility` 3/0, `h2probe_transport` 3/0 (server-side `h2` fixture
  codec is a dev-dependency only; timing via the fixed contract, never wall-clock).
- **Release (verified LOCALLY — the musl toolchain IS present on this host, `musl-gcc` +
  `x86_64-linux-musl-gcc` + `cargo-zigbuild`):** `cargo build --release --target
  x86_64-unknown-linux-musl` **default** AND **`--features h2probe`** both built (exit 0); `ldd` →
  `statically linked`; `file` → `ELF … static-pie linked, stripped`. The h2probe release graph carries
  `h2` and NO `aws-lc`/`*-sys`. (The reproducible-byte-HASH cross-check leg remains the CI leg; the
  static-PIE + ldd-clean legs are verified here, not carried.)
- **Docs refreshed:** README — new "HTTP/2 transport enablement & honest h2 detection (v16, `h2probe`)"
  section + feature-flag row + prose; the stale race-ceiling "`h2` is banned" line corrected (the
  `race` graph bans `h2`; v16 adds the opt-in `h2probe`). `docs/ARCHITECTURE.md` — new "v16.0" section
  (transport, honest ceilings, OUT-19 serialization, SEC-18/BUILD-31 gates) + `h2probe` feature-flag
  table row. Both carry the honest ceilings (hidden-h2 DiscoveryOnly, downgrade DiscoveryOnly/Degraded,
  tunnelling Unavailable per the P91 verdict, rapid-reset Degraded / vuln-confirm Unavailable, malformed
  suite Unavailable) + the h2probe-graph dep note (h2 added ONLY in that graph; default byte-unchanged;
  aws-lc absent).

## Gate evidence (headline)
- Default dep sha `a7753795…` UNCHANGED (HARD gate); nm cfg-coverage 2/2; NO new crate in either
  graph; clippy 0 new; default output byte-identical (no always-compiled source touched — only a new
  gated test + docs).
- `cargo build` default green; `cargo build --features h2probe` green; `cargo test --features h2probe`
  green (every suite 0-failed). OUT-19 `h2desync_serialize` 4/0. Fire proof: `sec_regression` +
  `h2desync_no_smuggle` FAIL under `h2probe,test-bypass` (controls detected).
- musl static-PIE (default + h2probe): `ldd → statically linked`, `file → static-pie linked, stripped`.

## Naming nuance (honest)
SEC-18(a) illustratively names a `_h2_bypass_direct_send` control; the shipped realization is the
harness burst-path body-scoped assertion (`rapid_reset_burst_body_no_direct_egress`, FIRES under
test-bypass) + the `_h2desync_bypass_direct_send` grandchild (FIRES via `review03`). The send-monopoly
MECHANISM (recursive scan fires on a planted bypass inside the harness burst path AND inside
`h2desync/**`) holds — only the illustrative fn name differs; not a coverage gap.

## Out of scope (driver-run)
- The independent milestone-close security review + the MILESTONE-AUDIT (the driver's independent
  judgments) are NOT part of this BUILD phase.
