---
phase: 93
title: h2→h1 tunnelling — Branch B (honest Unavailable) — PLAN
requirements: [H2DESYNC-02, OUT-19, SEC-18]
---

# Phase 93 — PLAN (Branch B, grounded against real code)

Branch decision: **B** (P91 `gate_result: verdict: infeasible`, re-confirmed). No oracle. This plan
is rendering + a static safety assertion + honest documentation, right-sized to the verdict.

## Step 1 — SC2: make the tunnelling `Unavailable` note authoritative + P91-cited
**File:** `src/detect/h2desync/reserved.rs` (h2probe-gated; NOT an always-compiled file).
- `reserved_note("tunnelling", …)` already cited P91; enhance the reason string to cite the typed
  `gate_result` explicitly AND the wall-proof test, naming the walled planting vector precisely:
  h2 rejects the connection-specific `transfer-encoding` header, the `http` crate rejects CRLF in
  header values, pseudo-headers/content-length are derived from the Request, self-canary observable
  only as inert h2 DATA-frame body bytes; wall proof `tests/h2probe_feasibility.rs`; "Branch B";
  "NO oracle path built"; CWE-444.
- Add unit test `tunnelling_note_cites_p91_infeasible_gate_result` asserting the note contains
  `P91`, `infeasible`, `Branch B`, `tests/h2probe_feasibility.rs`, `NO oracle path built`, `CWE-444`.
- The row status is unchanged: `H2desyncReservedDetector::family_coverage` returns
  `honest_status(true,false,false,false)` == `CapabilityStatus::Unavailable` (debug-asserted). The
  existing `every_reserved_family_renders_unavailable_never_not_present` test already covers the
  `unavailable`/never-`not_present` rendering for `tunnelling`.

## Step 2 — SC1/SC3: the source-scoped no-smuggling-prefix assertion (the Branch-B proof)
**New file:** `tests/h2desync_no_smuggle.rs` (ungated source scan; runs on every `cargo test`).
- Recursively scan `src/detect/**` (`collect_rs_files`) for banned smuggling primitives:
  1. Raw `h2` frame control — `SendStream` / `send_data(` / `send_trailers(` / `h2::client` /
     `h2::server` — banned ANYWHERE under `src/detect/**` (the "no raw h2 SendStream framing" clause).
     Every send rides the ONE gated reqwest→hyper→h2 door in `harness.rs`; a raw codec would be a
     banned 2nd egress.
  2. Raw CRLF wire escape `\r\n` — the queueable-request-prefix builder — banned inside
     `src/detect/h2desync/**` ONLY. (`src/detect/header_injection.rs` legitimately injects `\r\n`
     PAYLOADS as query-param values through the gated door — CWE-113 response-splitting, a different
     family, NOT a queued h2→h1 tunnel prefix — so clause (2) is scoped to the h2desync family.)
- Comment-line skipping + `#[cfg(feature="test-bypass")]` control recognition mirror
  `sec_regression.rs::scan_detect_file` verbatim (real vs control buckets; control counts ONLY under
  `test-bypass`, so the scan is genuinely fireable, never vacuous).
- Assert `src/detect/h2desync` exists (never a vacuous pass).
- Real (non-control) violations MUST be empty on every build → Branch B built no oracle.

**Fireability control — new file edit:** `src/detect/h2desync/mod.rs` (h2probe-gated).
- Add `#[cfg(feature="test-bypass")] pub fn _h2desync_smuggle_prefix_control()` carrying BOTH banned
  shapes: a raw `SendStream::send_data / send_trailers` framing token AND a queueable
  `GET … HTTP/1.1\r\n…` request-line prefix. Never called. The scanner recognises the exact
  `#[cfg(feature = "test-bypass")]` attribute as a control on default/`h2probe` builds and counts it
  as a violation only under `test-bypass` → proves the scan fires. Mirrors
  `_h2desync_bypass_direct_send`.

## Step 3 — verification (byte-unchanged + no-new-egress + fireability)
- `cargo tree -e no-dev | sha256sum` == `a7753795…` (HARD gate, unchanged — no manifest edit).
- `cargo build` (default) green; `cargo build --features h2probe` green.
- `cargo test --features h2probe`: `h2desync_no_smuggle` PASS; under `h2probe,test-bypass` it FAILS
  (control fires). `h2probe_cfg_coverage` 4/0 (nm 2/2 + sha pin + source-diff). `--lib h2desync`
  incl. the new note test. `sec_regression::review03_…` still covers `h2desync/**` (no-new-egress,
  SC3 burst/door assertion held). `banned_dep_gate` (no new crates). `h2probe_feasibility` 3/0 (the
  cited wall proof still fires).
- clippy `--features h2probe` == inject baseline (0 new).

## Files touched
| File | Change | Gated |
|---|---|---|
| `src/detect/h2desync/reserved.rs` | tunnelling note cites P91 gate_result + wall proof; +unit test | h2probe |
| `src/detect/h2desync/mod.rs` | `_h2desync_smuggle_prefix_control` test-bypass control | h2probe |
| `tests/h2desync_no_smuggle.rs` | NEW source-scoped no-smuggling-prefix scan (fireable) | ungated test |

No always-compiled source file is edited → nm markers + source-diff guard + dep sha are untouched by
construction. No new crate. No new egress. No manifest change.
