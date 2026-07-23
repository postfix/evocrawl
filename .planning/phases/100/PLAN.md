---
phase: 100
title: Output + final gates + release + docs — executable plan
requirements: [OUT-19, BUILD-31, BUILD-32]
author: architect
responsible: architect
status: planned
---

# Phase 100 — executable PLAN (grounded against HEAD `f322d56`)

## Grounded seams
- Output: `src/report.rs` (`to_json_pretty` @455, `write_ndjson` @480, `grpcweb_endpoints` @319, the
  `grpcweb_endpoint` tag @544-546) + `src/detect/sarif.rs` (runtime status PropertyBag
  `evocrawl/grpcweb_runtime_status` vs static `evocrawl/adapter_capabilities`, P99). Recovered schema rides
  `RecoveredOperation.inferred_schema` + `GrpcWebEndpoint.schema_coverage` — already serialized; P100
  finalizes + tests it per format.
- Gates: `scripts/banned-dep-gate.sh` (reflect clause + PROTOBUF_BANNED); the nm cfg-coverage test
  (`tests/grpcweb_reflect_cfg_coverage.rs`). No musl CI script exists — musl release is a manual
  `cargo build --release --target x86_64-unknown-linux-musl` (prior-milestone precedent).
- Docs: `README.md` (feature list ~line 53-71) + `docs/BUILD.md` (feature matrix, referenced from README:97).

## Build sequence

### Step 1 — output serialization finalize + tests (OUT-19)
- Confirm/complete that recovered schema (services/methods/field NAMES+types via `inferred_schema`) +
  grp-web findings + the §9.3 static+runtime capability table serialize across JSON (`to_json_pretty`),
  NDJSON (`write_ndjson`), SARIF (`sarif.rs`). If any recovered-schema field is not yet serialized in a
  format, add it (names+types only). Add a serialization test PER format asserting the shape + that decoded
  VALUES never appear (SEC-02 re-assert, non-vacuous: a planted value is decodable but absent from all three
  outputs). Confirm static ceiling + runtime per-endpoint statuses render on SEPARATE axes.

### Step 2 — determinism leg (BUILD-32)
- A net-free test: run decode+serialize twice over the same fixture (methods/fields/`EffectLink`s sorted
  deterministically — confirm the P99 BTreeSet/sort holds end-to-end) and assert byte-identical output
  across JSON/NDJSON/SARIF. If any nondeterministic ordering surfaces (HashMap iteration, etc.), sort it.

### Step 3 — final gate sweep (BUILD-31)
- `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff Cargo.lock` empty.
- nm cfg-coverage full (reflect symbols absent from default rlib + present under feature + negative control).
- `bash scripts/banned-dep-gate.sh`: confirm reflect clause + positive membership (prost in reflect graph
  AND `discover,proto-grpcweb-reflect`, ABSENT from `discover`) + firing control + `PROTOBUF_BANNED` on
  proto-grpcweb/discover all pass. If positive-membership isn't already an explicit assertion, add it.
- `cargo clippy` across {default, proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect} — 0 NEW
  warnings (document the pre-existing `sarif.rs:171` baseline).

### Step 4 — musl static-PIE release (BUILD-32)
- `rustup target add x86_64-unknown-linux-musl` (if absent), then `cargo build --release --target
  x86_64-unknown-linux-musl` for BOTH `default` and `--features proto-grpcweb-reflect`. Run `ldd` on each
  binary; expect "statically linked" / "not a dynamic executable" (musl static-PIE reads as statically
  linked — see the memory note). If the musl target/toolchain is unavailable in this environment, record the
  CI-only caveat with the exact reason (prior-milestone precedent), NOT a fabricated pass.

### Step 5 — docs (SC4)
- Update `README.md` feature list + `docs/BUILD.md` feature matrix: add `proto-grpcweb-reflect`
  (off-by-default; adds prost/prost-reflect ONLY to that graph; grpc-go-class server-reflection schema
  recovery + destructive-gated schema-aware BOLA/IDOR oracle; reflection-off / non-grpc-go / spec-compliant
  grpc-web stay `Degraded`; FORK 1 = Option A — no native-h2 client). Honest capability statuses; NO
  overclaim (grpc-go-class only).

### Step 6 — verify + commit
- Full gate re-run (Steps 1-4); author SUMMARY.md (all-gates-green evidence + the musl/ldd result or
  CI-only caveat + the determinism proof) + VERIFICATION inputs.
- `git add -A` EXCEPT `.smtc/memories/*`; commit `feat(proto-grpcweb-reflect): phase 100 — output + final
  gates + musl release + docs`.

## Honesty constraints
- Byte-unchanged default is the HARD gate — re-prove on the full v17 surface. Decoded VALUES never
  serialize. No overclaim in docs (grpc-go-class only; others Degraded). A musl-target-unavailable result is
  a recorded CI-only caveat, never a fabricated ldd pass. NO scope creep — finalization only.
