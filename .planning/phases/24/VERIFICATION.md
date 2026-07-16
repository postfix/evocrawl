---
phase: 24
security_relevant: true
---

# Phase 24 — VERIFICATION (criterion → proof)

## ROADMAP success criteria

### SC1 — INIT_SCRIPT marker-taint: sources tagged, sinks hooked, FULL-marker flow — PASS
- Sources seeded: `location` via `taint_nav_url` (URL fragment), `referrer`/`window.name`/
  `localStorage`/`sessionStorage`/`postMessage` via `taint_seed_script` (`sidecar/src/main.rs`).
- Sinks hooked in `INIT_SCRIPT`: eval/Function, innerHTML/outerHTML/insertAdjacentHTML/
  document.write, setAttribute, script.src, string setTimeout/setInterval, location.
- FULL high-entropy match (RT:MINOR-4): `taintCheck` uses `indexOf(fullMarker)`; markers minted
  long+high-entropy.
- **Proof:** real-Chrome `dom_taint_location_hash_to_innerhtml_via_sidecar` records
  `location → innerHTML`; unit `taint_flow_requires_full_marker_match_not_substring` (short substring
  does NOT flow); `taint_markers_are_seed_deterministic_distinct_and_high_entropy` (entropy/length).

### SC2 — distinct `xss: taint` finding; Firm/Tentative; fidelity ceiling documented — PASS
- `TaintFinding` (`KIND="xss: taint"`) distinct from execution/structural; `absorb` tiers
  Firm=flow+execution / Tentative=flow-alone.
- Ceiling (marker/substring, not byte-precise; same-origin/top-frame) documented in `absorb` doc,
  `report::TaintFlowRecord` doc, and CONTEXT.md (OUT-06 honesty guard respected).
- **Proof:** `absorb_maps_taint_flows_to_tiered_xss_taint_findings` (Tentative alone, Firm with
  execution); `tests/sidecar_ipc.rs` (canned flow + execution → Firm over IPC); real-Chrome
  acceptance shows Tentative for a non-executing marker in innerHTML.

### SC3 — sidecar-only, no banned deps; proto browser-free; isolation unchanged — PASS
- `taint_seed`/`taint_markers` on `SidecarRequest`; `WireTaintFlow`+`taint_flows` on
  `SidecarResponse`; all `#[serde(default)]`.
- **Proof:** `cargo tree -p evocrawl-sidecar-proto` → serde only; `cargo tree -p evocrawl -e no-dev`
  banned-class grep → `NONE (clean)`; `scripts/isolation-gate.sh` → PASS (+ ldd static);
  `tests/sec_regression.rs` (7 passed) and `scripts/isolation-gate.sh` UNMODIFIED (`git diff --stat`
  empty); proto tests `taint_flows_round_trip_and_are_omitted_when_empty` (back-compat + empty-omit).

### SC4 — deterministic + black-box; single post-settle poll; real-Chrome `#[ignore]` acceptance — PASS
- Markers expand deterministically from the run seed via `TaintGen` (ValueGen discipline) through the
  request-side channel; `read_flows` = single post-`settle()` poll (no event-push); page-JS runs in
  OUR Chrome; scope same-origin/top-frame documented.
- **Proof:** `request_carries_seed_derived_taint_markers` (deterministic, fixed source order);
  network-free suite covers minting + `absorb` only; real-Chrome flow is the sole `#[ignore]`
  acceptance (`location.hash → innerHTML`) — compiles under `--features sidecar`, passes with Chrome.

### SC5 — standing invariants hold for the default build — PASS
- Default `cargo test` 258→**263** (only additive taint tests); default output byte-identical
  (all new report fields `skip`-omitted when empty); send-monopoly holds (`sidecar_executor` does IPC
  only — `evo_send_monopoly_no_direct_reqwest_in_evo` PASS); ldd static; no banned dep class;
  `cargo build --features persist` + persist tests (6) still pass.

## REQUIREMENTS → proving test

| REQ | Proof |
|---|---|
| TAINT-01 (sources tagged, sinks hooked, full-marker flow) | real-Chrome `dom_taint_location_hash_to_innerhtml_via_sidecar`; `taint_flow_requires_full_marker_match_not_substring`; `taint_markers_are_seed_deterministic_distinct_and_high_entropy` |
| TAINT-02 (distinct `xss: taint`, Firm/Tentative, ceiling) | `absorb_maps_taint_flows_to_tiered_xss_taint_findings`; `tests/sidecar_ipc.rs` (Firm over IPC); `report::populated_evo_round_trips` |
| TAINT-03 (sidecar-only, proto browser-free, isolation) | `cargo tree` proto/default; `scripts/isolation-gate.sh` PASS; `sec_regression` (7) + gate UNMODIFIED; proto `taint_flows_round_trip_and_are_omitted_when_empty` |
| TAINT-04 (deterministic, black-box, single poll, real-Chrome ignore) | `request_carries_seed_derived_taint_markers`; `read_flows` single poll; `dom_taint_location_hash_to_innerhtml_via_sidecar` (`#[ignore]`, only legit ignore) |

## Overall: PASS — all 5 SC + TAINT-01..04 proven; standing invariants hold.
