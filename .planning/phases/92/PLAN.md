---
phase: 92
title: Hidden-h2 discovery + h2→h1 downgrade fingerprint — PLAN
requirements: [H2-03, H2DESYNC-01, OUT-19, SEC-18]
---

# Phase 92 — PLAN (grounded against real code)

## Anchors (verified this phase)
- `src/detect/mod.rs:96-97` — `#[cfg(feature="race")] pub mod race;` (parent-mod gating precedent).
- `src/detect/race/mod.rs:32-68` — module layout + `_race_bypass_direct_send` control (`reqwest::Client::new()`
  under `#[cfg(feature="test-bypass")]`) precedent.
- `src/detect/race/reserved.rs` — `RaceDetector` reserved honest-`Unavailable` no-op + `reserved_detectors()`
  + `RACE_FAMILY_CWES` precedent.
- `src/detect/race/coverage.rs` — `pub use honest_status; pub use FamilyCoverage;` + observable-proxy fn.
- `src/detect/race/limit_overrun.rs:83-388` — real Detector impl shape (`Obs` Mutex, candidates/run/
  family_coverage, `Confidence`/`Severity`/`ReproducibleRequest`).
- `src/capability.rs:28-45,169-186` — `CapabilityStatus` 7-variant (`DiscoveryOnly` at :32) + `honest_status`
  (returns Unavailable/PolicyBlocked/Degraded/Supported/NotObserved — NEVER DiscoveryOnly).
- `src/detect/harness.rs:157-173` — `Identity::anonymous_with_client` (gated); `:234-253` `HarnessResult`
  `#[cfg(h2probe)] version: String`; `:502-503` `version = format!("{:?}", response.version())`.
- `src/fetch.rs:110-140` — `build_h2_client` / `build_h1_pinned_client` (gated) on shared `rustls_config()`.
- `src/main.rs:1010-1036` — race registration block; insert h2desync block at `:1036` (before `:1037` scan
  filter).
- `tests/sec_regression.rs:207-422` — `scan_detect_file` (bans `reqwest`/`.send(`/`.execute(` outside a
  `#[cfg(feature="test-bypass")]` control) + `review03_…` (`required` path list + per-module control
  assertions). MUST extend for `h2desync/**`.
- `tests/h2probe_cfg_coverage.rs:23-27` — `H2PROBE_MARKERS`; `:38-39` `ALWAYS_COMPILED_EDITED`
  (fetch.rs/harness.rs/idor.rs). Adding a gated fn to fetch.rs is stripped by `strip_h2probe_cfg` → source-diff
  guard passes.
- `tests/h2probe_transport.rs:36-107` — net-free `spawn_h2c()` / `spawn_h1()` + `harness_for` + prior-knowledge
  client pattern to reuse for the loopback firing controls.

## Step 1 — fetch.rs: prior-knowledge builder (H2-03 substrate, gated)
Add `#[cfg(feature="h2probe")] pub fn build_h2_prior_knowledge_client() -> Result<reqwest::Client>` beside
`build_h2_client` (`fetch.rs:~123`): `reqwest::Client::builder().use_preconfigured_tls(rustls_config()?)
.http2_prior_knowledge().redirect(none).build()`. `use_preconfigured_tls` supplies the ring provider (no
process-default install side effect). Fully inside the `#[cfg(feature="h2probe")]` region so the
no-source-diff guard strips it. Add marker `"build_h2_prior_knowledge_client"` to `H2PROBE_MARKERS`.

## Step 2 — src/detect/mod.rs: parent module
Insert after `:97` (the race mod), gated identically:
```
#[cfg(feature = "h2probe")]
pub mod h2desync;
```

## Step 3 — src/detect/h2desync/coverage.rs
`pub use crate::capability::{honest_status, CapabilityStatus};` + `pub use
crate::detect::inject::coverage::FamilyCoverage;`. Two direct-status mappers (DiscoveryOnly is NOT a
`honest_status` output):
- `pub fn hidden_h2_status(surfaced: bool) -> CapabilityStatus` — surfaced ⇒ `DiscoveryOnly`, else
  `NotObserved` (never a false clean).
- `pub fn downgrade_status(v: &DowngradeVerdict) -> CapabilityStatus` — `Diverges ⇒ DiscoveryOnly`;
  `Inconclusive | LegsUnobtained ⇒ Degraded`; `NotObserved ⇒ NotObserved`.
Unit tests: each mapping + `assert_ne!(v["status"],"not_present")` on a serialized row + reserved-family
`honest_status(true,…)==Unavailable`.

## Step 4 — src/detect/h2desync/reserved.rs
`H2DESYNC_FAMILY_CWES: &[(&str,u32)]` for all 10 families (NEVER CWE-840):
`hidden-h2`→0 (informational, no CWE in the Finding — carried as `None`; the map lists 693 only for the
reserved-note text? use 0 sentinel → note omits CWE), `downgrade`→444, `tunnelling`→444, `rapid-reset`→400,
`h2.CL`→444, `h2.TE`→444, `h2-header-injection`→113, `h2-pseudo-injection`→444, `continuation-flood`→400,
`rapid-reset-vuln-confirm`→400. `RESERVED_H2DESYNC_FAMILIES` = the 8 NOT shipped as real oracles this phase
(all except `hidden-h2`, `downgrade`). `H2desyncReservedDetector { name, cwe }` impl `Detector`:
`candidates`→empty, `run`→empty, `family_coverage`→`honest_status(true,false,false,false)` = `Unavailable`
with a source-cited note (raw-frame-control wall for the malformed families / P91 infeasible verdict for
tunnelling / P94 for rapid-reset). `pub fn reserved_detectors() -> Vec<Box<dyn Detector>>` builds one per
`RESERVED_H2DESYNC_FAMILIES`. Distinctive symbol names for the nm gate. Tests: 8 reserved, every reserved
row `Unavailable` never `not_present`, CWE-never-840, families are `--scan`-selectable (name()==family).

## Step 5 — src/detect/h2desync/hidden.rs (H2-03)
`FAMILY_HIDDEN_H2 = "hidden-h2"`. Pure verdict:
`pub fn hidden_h2_verdict(probe_ok: bool, negotiated_version: &str, advertised_h2: bool) -> bool` =
`probe_ok && negotiated_version == "HTTP/2.0" && !advertised_h2`. `HiddenH2Detector { obs: Mutex<Obs> }`:
- `candidates` — one GET per distinct origin (scheme+authority) from `surface.pages` (dedup);
  `Locus::QueryParam("_h2probe")`. `obs.has_surface |= !empty`.
- `run` — build `fetch::build_h2_prior_knowledge_client()` (NOTE: no `reqwest` token in this file — the
  builder lives in fetch.rs; the type is inferred), wrap in `Identity::anonymous_with_client`, send the
  benign GET through `harness.inject_as` (read-classified GET ⇒ passes gate 2 without `--allow-destructive`).
  On `Ok(res)` feed `hidden_h2_verdict(true, &res.version, advertised=false)`; on `Err` ⇒ no finding
  (h1-only origin / prior-knowledge failure = the firing negative control). Surfaced ⇒ one `DiscoveryOnly`
  Finding (`Severity::Informational`, `Confidence::Tentative`, `cwe: None`). `obs.surfaced` recorded.
- `family_coverage` — `hidden_h2_status(obs.surfaced)`; note per status.
Tests: verdict truth-table (HTTP/2.0+ok+!adv ⇒ true; HTTP/1.1 ⇒ false; !ok ⇒ false; advertised ⇒ false).

## Step 6 — src/detect/h2desync/downgrade.rs (H2DESYNC-01)
`FAMILY_DOWNGRADE = "downgrade"`, `CWE_SMUGGLING = 444`.
```
pub enum DowngradeVerdict { Diverges, Inconclusive, LegsUnobtained, NotObserved }
pub struct DowngradeSignals { h2_ok, h1_ok: bool, h2_version, h1_version: String,
                              raw_divergence, normalized_divergence: bool }
pub fn downgrade_verdict(&DowngradeSignals) -> DowngradeVerdict
```
Logic: `h2_leg = h2_ok && h2_version=="HTTP/2.0"`; `h1_leg = h1_ok && h1_version=="HTTP/1.1"`. `!(h2_leg &&
h1_leg) ⇒ LegsUnobtained` (Degraded — pair mechanism failed, never false clean). Else `normalized_divergence
⇒ Diverges`; else `raw_divergence ⇒ Inconclusive` (benign-normalization / cross-backend noise); else
`NotObserved`. `DowngradeDetector { obs }`:
- `candidates` — one per distinct origin (mirrors hidden-h2) with a stable benign path (`/`), method GET.
- `run` — build the PAIR `fetch::build_h2_client()` + `fetch::build_h1_pinned_client()` (two SEPARATE pinned
  clients — MAJOR-2), send the SAME well-formed GET through the gated door on each, read back
  `HarnessResult.version` for both legs, compute the signals (status delta, header-key delta after benign
  normalization = lowercase + drop hop-by-hop `connection`/`transfer-encoding`/`keep-alive`, timing is
  recorded but not a sole trigger), call `downgrade_verdict`. `Diverges ⇒ DiscoveryOnly` Finding
  (`Severity::Low`, `Confidence::Tentative`, `cwe:444`, honest evidence: "speaks h2 and appears to
  downgrade/diverges h2-vs-h1", NEVER "smuggleable"). `Inconclusive`/`LegsUnobtained ⇒ Degraded` (no Finding,
  coverage note). `obs` records verdict class.
- `family_coverage` — `downgrade_status(&verdict)`.
- Benign-normalization helper `normalized_header_delta(h2_headers, h1_headers) -> bool` (pure, tested).
Tests: verdict matrix (both legs + normalized divergence ⇒ Diverges; raw-only ⇒ Inconclusive; no divergence
⇒ NotObserved; h2 leg not h2 ⇒ LegsUnobtained; h1 leg not h1 ⇒ LegsUnobtained) + normalization helper
(hop-by-hop/case differences are NOT divergence; a genuine status/body-shaping header IS).

## Step 7 — src/detect/h2desync/mod.rs
Module doc (mirror race/mod.rs), `pub mod {coverage, downgrade, hidden, reserved};`, `pub use` the family
constants + verdict fns + `reserved_detectors` + detectors, and the `#[cfg(feature="test-bypass")]
pub async fn _h2desync_bypass_direct_send(url:&str)` control (`let _client = reqwest::Client::new(); Ok(())`)
— the SEC-18 grandchild send-monopoly proof, EXACTLY `#[cfg(feature = "test-bypass")]` attribute line.

## Step 8 — src/main.rs registration (gated)
Insert at `:1036` (after the race block, before the scan filter), gated `#[cfg(feature="h2probe")]`:
register `HiddenH2Detector::new()`, `DowngradeDetector::new()`, then `for d in
crate::detect::h2desync::reserved_detectors() { registry.register(d); }`.

## Step 9 — tests/sec_regression.rs (SEC-18)
Extend `review03_send_monopoly_no_direct_reqwest_in_detect`:
(a) add `h2desync/mod.rs, h2desync/coverage.rs, h2desync/reserved.rs, h2desync/hidden.rs,
h2desync/downgrade.rs` to the `required` path list; (b) add an `h2desync_control_present` assertion
(mirror the `race_control_present` block) requiring `_h2desync_bypass_direct_send` in the scanned h2desync
tree. The existing `scan_detect_file` already fires the control under `test-bypass`.

## Step 10 — tests/h2desync_detect.rs (net-free firing controls, `#![cfg(feature="h2probe")]`)
Reuse P91 `spawn_h2c()` / `spawn_h1()` + `harness_for`. (a) hidden-h2 loopback: prior-knowledge probe
through the gated door vs the h2c fixture reads back `HTTP/2.0` ⇒ `hidden_h2_verdict(true,ver,false)` true
(FIRES); vs the h1 fixture the prior-knowledge send errs / reads `HTTP/1.1` ⇒ verdict false (negative control
does NOT fire). (b) downgrade loopback: h2 leg (h2c) ⇒ `HTTP/2.0`, h1 leg (h1 fixture) ⇒ `HTTP/1.1`; build
`DowngradeSignals` from the real readbacks with a synthetic status/header divergence ⇒ `Diverges`; identical
legs ⇒ `NotObserved`. Plus a `DowngradeDetector`/`HiddenH2Detector` `family_coverage` render check.

## Step 11 — gates
`cargo build`; `cargo build --features h2probe`; `cargo test --features h2probe` (report X/0);
`cargo tree -e no-dev | sha256sum == a7753795…`; nm cfg-coverage 2/2 (`h2probe_cfg_coverage`);
`cargo test --features h2probe,test-bypass --test sec_regression review03` FIRES (control flagged);
`cargo tree --features h2probe -e no-dev | grep -E 'aws-lc|-sys'` empty; clippy 0-new.

## Step 12 — SUMMARY.md + VERIFICATION.md, commit
`git add -A` (EXCEPT `.smtc/memories/*`); message
`feat(h2desync): phase 92 — hidden-h2 discovery + downgrade fingerprint (DiscoveryOnly)`.
