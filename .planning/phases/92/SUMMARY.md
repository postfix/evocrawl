---
phase: 92
title: Hidden-h2 discovery + h2→h1 downgrade fingerprint (DiscoveryOnly) — summary
requirements: [H2-03, H2DESYNC-01, OUT-19, SEC-18]
status: complete
---

# Phase 92 — SUMMARY

## What shipped
- **`src/detect/h2desync/**`** — the h2 safe-detection family, ENTIRELY `#[cfg(feature="h2probe")]`-gated
  (parent `pub mod h2desync` in `src/detect/mod.rs`, mirroring `race`):
  - `mod.rs` — module spine + re-exports + the `_h2desync_bypass_direct_send` grandchild send-monopoly
    control (`#[cfg(feature="test-bypass")]`, a raw `reqwest::Client::new()` inside `detect::`).
  - `reserved.rs` — `H2desyncReservedDetector` (honest-`Unavailable`) + `reserved_detectors()` for the
    **8** families whose real oracle has not landed (`tunnelling`, `rapid-reset`, `h2.CL`, `h2.TE`,
    `h2-header-injection`, `h2-pseudo-injection`, `continuation-flood`, `rapid-reset-vuln-confirm`), each
    with a source-cited note (raw-frame-control wall / P91 infeasible verdict / P94). `H2DESYNC_FAMILY_CWES`
    (CWE-444/400/113, NEVER 840). Every family `--scan`-selectable + §9.3-rendered from the first file.
  - `coverage.rs` — `hidden_h2_status` / `downgrade_status` direct-status mappers (`DiscoveryOnly` is not a
    `honest_status` output) reusing the shipped `FamilyCoverage` row + shared `honest_status` verbatim.
  - `hidden.rs` (**H2-03**) — `HiddenH2Detector`: a benign prior-knowledge h2 GET through the ONE gated
    door surfaces an origin speaking h2 without advertising it ⇒ `DiscoveryOnly` (MINOR-3 single status);
    pure `hidden_h2_verdict`. h1-only origin ⇒ prior-knowledge handshake fails ⇒ no finding.
  - `downgrade.rs` (**H2DESYNC-01**) — `DowngradeDetector`: a well-formed h2-vs-h1 differential via the
    P91 version-pinned client PAIR (two SEPARATE pinned clients — MAJOR-2), keyed on `HarnessResult.version`
    + status/header deltas, benign-normalization baselined (`normalized_header_delta`) ⇒ pure
    `downgrade_verdict` → `Diverges`(DiscoveryOnly)/`Inconclusive`+`LegsUnobtained`(Degraded)/`NotObserved`.
    Honest scope: "speaks h2 and appears to downgrade/diverges", NEVER "smuggleable"; both-legs-unobtained ⇒
    `Degraded`, never a false clean.
- **`src/fetch.rs`** — `build_h2_prior_knowledge_client()` (h2probe-gated): the prior-knowledge h2 half the
  hidden-h2 probe uses, routed through the SAME gated door (an extension, no new egress, no new crate).
- **`src/main.rs`** — gated registration of `HiddenH2Detector` + `DowngradeDetector` + the reserved
  detectors, beside the race registrations.
- **SEC-18** (`tests/sec_regression.rs`) — the recursive `src/detect/**` send-monopoly scan extended:
  `h2desync/**` added to the path-aware `required` list + a per-module `_h2desync_bypass_direct_send`
  control assertion. FIRES under `h2probe,test-bypass`.
- **Byte-unchanged guard** (`tests/h2probe_cfg_coverage.rs`) — 2 new nm markers
  (`build_h2_prior_knowledge_client`, `downgrade_verdict`); the source-diff guard now also covers the
  P92-edited always-compiled files `src/detect/mod.rs` + `src/main.rs`.
- **`tests/h2desync_detect.rs`** — net-free loopback firing controls (h2c/h1 fixtures) for the real
  detectors + the downgrade version-readback→verdict pipeline.

## Gate evidence
- **Default dep sha**: `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — UNCHANGED (HARD gate).
- **h2probe graph**: `cargo tree --features h2probe -e no-dev | grep -E 'aws-lc|-sys'` == EMPTY; delta over
  default still EXACTLY `{fnv, h2, tokio-util}` — NO new crate in either graph.
- **nm cfg-coverage 2/2** (`h2probe_cfg_coverage` 4/0): default rlib has NONE of the h2probe markers; the
  `--features h2probe` rlib has ALL; source-diff over fetch/harness/idor + mod.rs + main.rs green.
- **SEC-18**: default `cargo test` review03 PASS; under `--features h2probe,test-bypass` it FIRES on
  `src/detect/h2desync/mod.rs:51: let _client = reqwest::Client::new();` (the control is flagged).
- **Builds**: `cargo build` (default) green; `cargo build --features h2probe` green.
- **Tests**: `--lib h2desync` 21/0; `h2desync_detect` 3/0; full `cargo test --features h2probe` — every
  suite 0-failed post-commit (the sole pre-commit failure was `race_cfg_coverage`'s HEAD source-diff guard
  — the commit-ordering artifact P91 documented; self-heals once HEAD carries the h2probe-gated lines).
- **Clippy** (`--features h2probe`): 2 lib warnings, both in files P92 did not touch (inject/budget.rs
  unused_mut, sarif.rs contains) — the inject baseline, **0 new**.

## Status rendering (honest §9.3)
- `hidden-h2` — surfaced ⇒ `discovery_only`; not surfaced ⇒ `not_observed` (never `not_present`).
- `downgrade` — `Diverges` ⇒ `discovery_only`; `Inconclusive`/`LegsUnobtained` ⇒ `degraded`;
  no divergence ⇒ `not_observed`.
- reserved 8 families ⇒ `unavailable` with source-cited notes.

## Deferred (later phases)
- Tunnelling oracle → P93 (Branch B `Unavailable` per the P91 infeasible verdict).
- Rapid-reset resilience `Degraded` oracle → P94.
- Malformed h2.CL/h2.TE/CRLF/pseudo/CONTINUATION real oracles → P94 (`Unavailable` here).
- Cross-format JSON/NDJSON/SARIF serialization + round-trip of the h2 findings → P95 (OUT-19).
