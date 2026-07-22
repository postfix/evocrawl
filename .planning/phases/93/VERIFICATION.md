---
phase: 93
title: h2→h1 tunnelling — Branch B (honest Unavailable) — VERIFICATION
verdict: passed
---

# Phase 93 — VERIFICATION (goal-backward, code reality)

Branch: **B** — P91 `gate_result: verdict: infeasible` re-read and CONFIRMED
(`.planning/phases/91/SUMMARY.md:52-85`). No design fork; no oracle built.

## SC1 — no oracle code path + source-scoped no-smuggling-prefix assertion
- **No oracle:** the `tunnelling` family remains a reserved honest-`Unavailable` name
  (`src/detect/h2desync/reserved.rs`: `RESERVED_H2DESYNC_FAMILIES` contains `tunnelling`;
  `H2desyncReservedDetector::family_coverage` returns `honest_status(true,false,false,false)` ==
  `CapabilityStatus::Unavailable`, debug-asserted). No `tunnelling.rs`; no oracle path. ✅
- **Precise, source-cited note:** the enhanced `reserved_note("tunnelling", …)` names the walled
  planting vector (h2 rejects `transfer-encoding`; `http` crate rejects CRLF; pseudo-headers/
  content-length derived from Request; self-canary observable only as inert h2 DATA-frame body bytes)
  + cites `tests/h2probe_feasibility.rs` (the P91 wall proof). ✅
- **Source-scoped assertion:** `tests/h2desync_no_smuggle.rs::no_smuggling_prefix_in_detect` recurses
  `src/detect/**` and asserts (1) NO raw `h2` frame control (`SendStream`/`send_data(`/
  `send_trailers(`/`h2::client`/`h2::server`) anywhere, and (2) NO raw CRLF wire prefix `\r\n` inside
  `src/detect/h2desync/**`. Real violations empty ⇒ **PASS** under `--features h2probe` (1/0). ✅
- **Genuinely fireable (not vacuous):** the `#[cfg(feature="test-bypass")]`
  `_h2desync_smuggle_prefix_control` in `src/detect/h2desync/mod.rs` plants BOTH banned shapes; under
  `--features h2probe,test-bypass` the scan counts it and **FAILS** ("smuggling primitive found …
  Branch B (P91 infeasible) builds NO oracle") — proving the scan catches a planted primitive. ✅

## SC2 — tunnelling row Unavailable, P91 gate_result cited
- Row status: `Unavailable` (§9.3 lattice) — `every_reserved_family_renders_unavailable_never_not_present`
  asserts `status == "unavailable"` and `!= "not_present"` for all 8 reserved families incl.
  `tunnelling`. ✅
- P91 basis cited in code: `tunnelling_note_cites_p91_infeasible_gate_result` asserts the note
  contains `P91`, `infeasible`, `Branch B`, `tests/h2probe_feasibility.rs`, `NO oracle path built`,
  `CWE-444`. ✅ Cited in SUMMARY.md (the full `gate_result` yaml + consequence). ✅

## SC3 — SEC-18 DANGEROUS-family safe-by-construction (architecturally absent)
- **No third-party-poisoning path** because no smuggling code exists — enforced at build time by the
  SC1 source scan (a rogue smuggling primitive anywhere in `detect::` fails the test). ✅
- **No-new-egress held:** `sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect`
  still covers `src/detect/h2desync/**` path-aware (1/0); the ONE gated door (`harness.rs`) is
  unchanged; no new UNGATED egress introduced. The burst/door no-new-egress body scans
  (`race_burst_body_…`) are untouched. ✅
- **Byte-unchanged default held:** `cargo tree -e no-dev | sha256sum` ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (no manifest edit).
  `h2probe_cfg_coverage` 4/0 — nm cfg-coverage 2/2 (default rlib lacks the h2probe markers, h2probe
  rlib has all) + dep-sha pin + no-always-compiled-source-diff. No always-compiled file edited (only
  h2probe-gated `h2desync/{reserved,mod}.rs` + a new test). No new crate (`banned_dep_gate` 11/0). ✅

## Gate evidence (commands run)
- Default dep sha: `a7753795…` — UNCHANGED. ✅
- `cargo build` (default) green; `cargo build --features h2probe` green. ✅
- `cargo test --features h2probe`: `h2desync_no_smuggle` 1/0; `h2probe_cfg_coverage` 4/0;
  `h2desync_detect` 3/0; `h2probe_feasibility` 3/0; `h2probe_transport` 3/0; `banned_dep_gate` 11/0;
  `--lib h2desync` 22/0; `sec_regression::review03` 1/0. ✅
- Fireability: `cargo test --features h2probe,test-bypass --test h2desync_no_smuggle` FAILS (control
  fires) — the scan is not vacuous. ✅
- clippy `--features h2probe --lib`: 2 warnings (sarif.rs `contains`, inject/budget.rs `unused_mut`)
  == inject baseline, **0 new**. ✅

## Verdict: **passed**
Branch B correctly selected from the P91 infeasible verdict; tunnelling renders `Unavailable` citing
the gate_result + wall proof; a fireable source scan proves no smuggling primitive exists anywhere in
`detect::`; SEC-18 safe-by-construction is architecturally absent; byte-unchanged default + no-new-egress
+ no-new-crate all held.
