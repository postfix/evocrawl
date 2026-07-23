---
phase: 100
title: Output + final gates + release + docs
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [OUT-19, BUILD-31, BUILD-32]
milestone: v17.0
author: architect
responsible: architect
status: discussed
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/99/VERIFICATION.md]
---

# Phase 100 — Output + final gates + release + docs

## Why this phase exists
The finalization phase: serialize recovered schemas + grpc-web findings honestly across all formats, prove
determinism, pass every gate on the full v17 surface, ship the musl static-PIE release, and update the
contributor docs (README + `docs/BUILD.md` feature matrix). The deeper `docs/` architecture refresh + the
`.planning/codebase/` map are the archaeologist's milestone-CLOSE step, not P100.

## Scope (what P100 owns)
- **OUT-19 (output honesty):** recovered schemas (services / methods / field NAMES + types) + grp-web
  findings serialize across JSON / NDJSON / SARIF (`src/report.rs`, `src/detect/sarif.rs`); the §9.3
  capability table renders the STATIC ceiling (`report_capability` rows) and the RUNTIME per-endpoint
  statuses on SEPARATE axes (the P99 status matrix, finalized). Decoded field VALUES never serialize (names
  + types + `grpc-status` + boolean verdict only — SEC-02). A round-trip/serialization test per format.
- **BUILD-31 (final gate sweep):** default `-e no-dev` sha == `a7753795…` + empty `Cargo.lock` diff; `nm`
  cfg-coverage (reflect-only marker symbols ABSENT from default rlib + PRESENT under
  `--features proto-grpcweb-reflect` + negative control); cargo-tree banned-dep-class clean (no
  `prost-build`/`protoc`/`tonic`/`aws-lc`/`*-sys`) + **positive membership** (prost PRESENT in the reflect
  graph AND in `discover,proto-grpcweb-reflect`, ABSENT from `discover`); `PROTOBUF_BANNED` on
  proto-grpcweb/discover still passes; `cargo clippy` 0 new across BOTH graphs.
- **BUILD-32 (release + determinism + clippy):** musl static-PIE release build for `default` +
  `--features proto-grpcweb-reflect`, ldd-clean (attempt locally; flag CI-only if the musl target is
  unavailable, per the v14/v15/v16 precedent); a **determinism leg** (net-free): sorted method / field /
  `EffectLink` output — repeated decode+serialize is byte-identical.

## Non-goals (deferred)
- Deep `docs/` architecture refresh + `.planning/codebase/` map refresh — the archaeologist's milestone-CLOSE
  step (after P100).
- The security review + MILESTONE-AUDIT — milestone close.
- Any new feature / oracle / correlate behavior — P100 is finalization only, NO scope creep.

## Verifiable bar (success criteria — the hard gate)
**SC1 (OUT-19):**
- Recovered schema (services/methods/field NAMES+types) + grp-web findings + the §9.3 static+runtime
  capability table serialize across JSON, NDJSON, SARIF; a test per format asserts the shape + that decoded
  VALUES never appear (SEC-02 re-assert, non-vacuous).
- Static ceiling + runtime per-endpoint statuses render on SEPARATE axes (no conflation).

**SC2 (BUILD-31 final sweep):**
- default `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; `git diff Cargo.lock` empty.
- `nm` cfg-coverage full (reflect symbols absent from default rlib + present under feature + negative control).
- `bash scripts/banned-dep-gate.sh`: reflect clause + positive membership + firing control + PROTOBUF_BANNED all pass.
- `cargo clippy` 0 NEW warnings across default + reflect graphs (pre-existing baseline documented).

**SC3 (BUILD-32):**
- Determinism leg: a net-free test proves repeated decode+serialize (methods/fields/`EffectLink`s sorted) is
  byte-identical.
- musl static-PIE release: `cargo build --release --target x86_64-unknown-linux-musl` for `default` +
  `--features proto-grpcweb-reflect` succeeds + ldd reports statically linked (or the CI-only caveat is
  recorded with the reason, per prior-milestone precedent).

**SC4 (docs):**
- README feature list + `docs/BUILD.md` feature matrix updated with `proto-grpcweb-reflect` (off-by-default;
  grpc-go-class reflection recovery + destructive-gated BOLA/IDOR oracle; reflection-off / non-grpc-go stay
  Degraded; FORK 1 = Option A note); honest capability statuses.

## Invariants preserved (Hoare Q)
- Default binary byte-unchanged (the hard gate, re-proven on the full v17 surface). ONE gated door;
  `no_smuggle` + `sec_regression` intact. Decoded VALUES never serialize. No new deps/egress/scope.

## Acceptance
- 4 planning artifacts under `.planning/phases/100/`.
- `cargo build` green {default, proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect};
  `cargo test --features discover,proto-grpcweb-reflect` green (X passed / 0 failed); default `cargo test` green.
- Default sha `a7753795…` unchanged; Cargo.lock diff empty; banned-dep (+ membership + firing) + nm
  cfg-coverage + sec_regression + no_smuggle green; clippy 0 new.
- Determinism test passes; musl release built (or CI-only caveat recorded); output serialization tests pass;
  README + docs/BUILD.md updated.
- Committed: `feat(proto-grpcweb-reflect): phase 100 — output + final gates + musl release + docs` (staging EXCLUDES `.smtc/memories/*`).
