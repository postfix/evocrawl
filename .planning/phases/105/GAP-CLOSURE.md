---
author: security-engineer
responsible: security-engineer
milestone: v18.0
phase: 105
kind: gap-closure
parent_artifacts:
  - .planning/SECURITY-REVIEW-v18.md
status: complete
---

# v18.0 Gap Closure — native-h2 reflection transport (MED-01, LOW-01)

Closes the two actionable findings from `.planning/SECURITY-REVIEW-v18.md` (verdict `gaps_found`)
on the OFF-by-default `proto-h2-reflect` native-h2 second egress socket. Every milestone invariant
held (default byte-unchanged, one gated send authority, feature-gated everything, honest statuses).

## MED-01 — uncapped h2 reflection response buffer + no timeout (DoS on hostile target)

**Site:** `src/transport/h2grpc.rs`. **Fix (both halves):**

- **(a) Bounded drain.** Added `const MAX_REFLECT_RESPONSE_BYTES: usize = 10 * 1024 * 1024` (10 MiB)
  with a comment citing the private `src/detect/harness.rs::MAX_INJECTION_BODY_BYTES` it mirrors (that
  constant is not importable, so an equivalent cap is defined at the second egress socket). The drain
  loop now, per chunk, computes `remaining = MAX_REFLECT_RESPONSE_BYTES.saturating_sub(buf.len())`
  and, if the chunk would exceed it, returns a bounded `anyhow` error (honest `Degraded` at the door)
  **without** calling `release_capacity` — so the peer is back-pressured, never invited past the cap.
  Only `release_capacity(chunk.len())` (≤ remaining) is issued for accepted chunks. No panic on the
  hostile path.
- **(b) Round-trip timeout.** Added `const REFLECT_ROUND_TRIP_TIMEOUT: Duration =
  Duration::from_secs(30)` (mirrors the reqwest doors' `.timeout(30s)`, which the walled socket
  inherits nothing of). `reflect_once` is now a thin wrapper that runs the whole round-trip
  (`reflect_once_inner`: connect + TLS + h2 handshake + request + drain + trailers) under
  `tokio::time::timeout`; on elapse it returns an honest `"... timed out after 30s ..."` error
  (matched, never `.unwrap()`ed).

**New firing tests** (`tests/h2grpc_transport.rs`, net-free 127.0.0.1 loopback fixtures):
- `FixtureMode::Oversized` streams 11 MiB (past the 10 MiB cap) →
  `oversized_response_aborts_with_bounded_error_not_oom` asserts the call returns an error naming the
  cap (not OOM/success).
- `FixtureMode::Hang` answers headers then never sends DATA/trailers →
  `slow_loris_response_times_out_instead_of_hanging` (`#[tokio::test(start_paused = true)]`, tokio
  `test-util`) asserts the call returns a "timed out" error instead of hanging.

## LOW-01 — caller-scope `h2grpc` ban evadable via alias/re-export through an exempt file

**Site:** `tests/sec_regression.rs`. The existing test B
(`h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport`) is a literal-substring ban on
the bare token `h2grpc`, exempting `{harness.rs, src/transport/**}`. A
`pub use h2grpc::reflect as recon;` planted in an exempt file (e.g. `transport/mod.rs`) re-exports the
raw socket outward under a non-door name, reachable by a non-exempt file **without writing the token**.

**Fix (option a, mirrors the existing gate style):** added test C,
`h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files`. It scans the exempt files
(`harness.rs` + `transport/**`) and bans any non-comment line that re-exports/aliases an `h2grpc`
item outward — a line naming `h2grpc` **and** containing `pub use` **or** ` as `. The legit
`pub mod h2grpc;` declaration and the door's fully-qualified `crate::transport::h2grpc::reflect(..)`
**call** are neither `pub use` nor ` as `, so they are untouched. The scan classifies a line preceded
by `#[cfg(feature = "test-bypass")]` as a control (counted only under `test-bypass`).

**Firing negative control:** planted `#[cfg(feature = "test-bypass")] pub use h2grpc::reflect as
_h2grpc_reflect_alias_control;` in `src/transport/mod.rs`. The strengthened scan FIRES on exactly this
line under `--features test-bypass` and is inert on the normal build.

## Files touched

- `src/transport/h2grpc.rs` — cap constant + timeout constant; capped drain loop; `reflect_once`
  timeout wrapper + `reflect_once_inner`.
- `tests/h2grpc_transport.rs` — `FixtureMode::{Oversized, Hang}` + server arms; two MED-01 tests.
- `src/transport/mod.rs` — planted LOW-01 `_h2grpc_reflect_alias_control` test-bypass re-export.
- `tests/sec_regression.rs` — test C (`h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files`).
- `Cargo.toml` — added `test-util` to the **dev-dependencies** `tokio` feature set (for
  `start_paused`); dev-only, so `-e no-dev` graph + `Cargo.lock` are unaffected.

## Verification (real cargo output)

| Gate | Command | Result |
|---|---|---|
| default byte-unchanged sha | `cargo tree -e no-dev \| sha256sum` | `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` == expected ✅ |
| Cargo.lock default diff empty | `git diff --stat Cargo.lock` | empty ✅ |
| feature build green | `cargo build --no-default-features --features proto-h2-reflect` | Finished ✅ |
| default build green | `cargo build` | Finished ✅ |
| h2grpc transport tests | `cargo test --no-default-features --features proto-h2-reflect --test h2grpc_transport` | 12 passed; 0 failed (incl. the 2 new MED-01 tests) ✅ |
| sec_regression (normal) | `cargo test --test sec_regression` | 13 passed; 0 failed (incl. new test C) ✅ |
| h2desync_no_smuggle (normal) | `cargo test --test h2desync_no_smuggle` | 2 passed; 0 failed ✅ |
| LOW-01 control fires | `cargo test --test sec_regression --features test-bypass` | `h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files` FIRES on `src/transport/mod.rs:44` ✅ |
| banned_dep_gate (9-crate union) | `cargo test --test banned_dep_gate` | 15 passed; 0 failed ✅ |
| v18_cfg_coverage | `cargo test --test v18_cfg_coverage` | 6 passed; 0 failed ✅ |
| clippy 0 new (proto-h2-reflect) | `cargo clippy --no-default-features --features proto-h2-reflect --tests` | 0 warnings on touched files (h2grpc.rs / transport/mod.rs / new test); the 2 pre-existing sec_regression warnings are at lines 127 & 1208, outside the added ranges ✅ |

## Residual limitations (honest)

- **MED-01 timeout is a fixed 30s default, not threaded from harness config.** No per-scan
  `timeout_secs` is currently threaded to this door; the reqwest doors themselves use a hardcoded
  `.timeout(30s)`, so the transport mirrors that constant rather than a config value. If a
  configurable request timeout is later threaded through `ScanConfig`, this constant should be
  replaced by that value. The security-relevant property (the round-trip is bounded, cannot hang) is
  fully met.
- **MED-01 cap fires slightly before exactly 10 MiB.** The per-chunk check aborts when the *next*
  chunk would cross the cap, so the accepted total is `≤ MAX_REFLECT_RESPONSE_BYTES` (never over) —
  by design, and the anti-exhaustion guarantee holds.
- **LOW-01 uses the static-scan style (option a), same class as the accepted v17 Info-01.** It bans
  `pub use`/` as ` re-exports of `h2grpc` in the exempt files (single-line `use` statements, the
  realistic form) rather than a full callgraph positive control (option b). This closes the concrete
  alias/re-export smuggle the review described; a determined author could still, in principle, build a
  multi-line re-export or a macro-generated one, which a substring scan cannot see — accepted as the
  same defense-in-depth tier as the surrounding gates.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v18-gapclose
  kind: gap_closure
  gates_subject: milestone-v18.0
  evaluator: security-engineer
  verdict: passed
  status: recorded
  findings_closed:
    - id: MED-01
      fix: bounded 10 MiB drain (no release past remaining cap) + 30s round-trip timeout; net-free
            oversized + slow-loris firing tests
      site: src/transport/h2grpc.rs
    - id: LOW-01
      fix: strengthened caller-scope control bans pub-use/as re-exports of h2grpc in exempt files;
            planted test-bypass alias re-export firing control
      site: tests/sec_regression.rs
  invariants_held:
    default_sha: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_default_empty: true
    one_gated_send_authority: true
    feature_gated: true
    honest_statuses: true
```
