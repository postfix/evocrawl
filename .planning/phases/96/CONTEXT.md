---
phase: 96
title: Feasibility spike + substrate (gates the milestone; forces FORK 1 at close)
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
requirements: [BUILD-31, GRPCWEB-05, GRPCWEB-06, GRPCWEB-07]
milestone: v17.0
author: architect
responsible: architect
status: discussed
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md]
---

# Phase 96 — Feasibility spike + substrate (gates the milestone; forces FORK 1 at close)

## Why this phase exists
The single highest-risk phase of v17.0 — the v16-P91 precedent applied. It runs INLINE before P97–P100
because it resolves the three load-bearing empirical unknowns that gate the whole milestone, BEFORE any
production/detection code:

1. **Dep-graph neutrality (BUILD-31):** Can `proto-grpcweb-reflect` be declared with the prost family
   WITHOUT changing the byte-identical default binary — default `cargo tree -e no-dev` sha AND the default
   `Cargo.lock` diff BOTH empty? (banned-class-clean ≠ graph-neutral — the red-team's explicit fold).
2. **Codec + decode (GRPCWEB-06/07):** Does a hand-rolled `ServerReflectionResponse` wire decode +
   prost-reflect `DescriptorPool` build + `DynamicMessage` field read succeed end-to-end on a captured/
   synthesized fixture — pure-Rust, no protoc/prost-build/tonic?
3. **Transport (GRPCWEB-05) — the FORK 1 decider:** Does a grpc-web-text `ServerReflectionRequest`
   round-trip through the new read-classified door against **≥3 server surfaces** and yield a real
   `FileDescriptorSet`? The red-team says this is **LIKELY INFEASIBLE** (`ServerReflectionInfo` is
   bidi-streaming; gRPC-Web cannot invoke bidi/client-streaming methods) — working ONLY against grpc-go's
   permissive wrapper. **This leg's `gate_result` matrix forces the co-driver FORK 1 ruling AT P96-CLOSE.**

## Scope (what P96 owns)
- **BUILD-31 (substrate + proof legs):** declare `proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost",
  "dep:prost-reflect"]` OFF by default; add prost/prost-reflect as **optional** deps. Prove the DEFAULT
  `cargo tree -e no-dev` sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  AND the DEFAULT `Cargo.lock` diff is EMPTY (pin any unified shared-crate bump via `--precise`). Add the
  NEW banned-dep gate clause for the reflect graph (PERMITS prost/prost-reflect/prost-types/prost-derive/
  itertools; BANS prost-build/protoc/tonic/aws-lc*/native-tls/`*-sys`) + positive membership + a firing
  control — mirroring the `H2PROBE_EXTRA_BANNED` precedent, NOT reusing `PROTOBUF_BANNED` (which the
  existing proto-grpcweb/discover clause keeps enforcing). `nm` cfg-coverage (reflect-only marker symbols
  ABSENT from default rlib, PRESENT under the feature; negative control). MSRV of prost/prost-reflect
  checked against `rust-version = "1.90"`; documented if higher (reflect feature raises MSRV; default stays
  1.90) + stale `STACK.md` prost pins reconciled.
- **GRPCWEB-06 (codec proof, SEED):** a hand-rolled, bounds-checked, panic-free protobuf wire decode of a
  `ServerReflectionResponse`/`FileDescriptorResponse` envelope (+ encode of `ServerReflectionRequest`),
  proven on a fixture. **This codec is the SEED carried into P97 (GRPCWEB-06), not throwaway** — it lives
  in the production tree under `#[cfg(feature="proto-grpcweb-reflect")]` from the spike.
- **GRPCWEB-07 (decode proof):** feed extracted `FileDescriptorProto` bytes to prost-reflect's
  `DescriptorPool` (no codegen) → resolve service/method/`MessageDescriptor` → decode a grpc-web-text
  response body to `DynamicMessage` → read a field. Panic-free; fail-safe (miss → `Degraded`).
- **GRPCWEB-05 (transport proof — FORK 1 decider):** a grpc-web-text `ServerReflectionRequest` round-trips
  through a NEW read-classified door `inject_proto_read` (mirrors `inject_json_read`: `Locus::ProtoBody`,
  `inject_as_gated(…, enforce_method_gate=false, metered=None)` — gate 2 skipped, gates 1/3/4/5 kept)
  against **≥3 server surfaces** {grpc-go native grpc-web reflection, Envoy grpc-web filter,
  grpcwebproxy/traefik}, explicitly testing single-frame-client-stream acceptance, yielding a real
  `FileDescriptorSet` per surface — recorded as a **per-server-type `gate_result` matrix** (not one bool).

## Non-goals (explicitly deferred)
- The production `reflect_service` recon path, `normalize` schema enrichment, `import`/`schema_coverage`
  lift — all P97 (P96 only PROVES the legs on fixtures).
- Any `synthesize`/`execute` override, the BOLA/IDOR oracle, the GRPCWEB-04 rewrite — all P98.
- `correlate`, discovery-loop integration — P99. Output serialization, release, docs — P100.
- **NO native-h2 raw client** — if the transport leg fails, that is the FORK 1 question for the co-driver,
  NOT a thing P96 builds. `no_smuggle` stays intact this phase.

## Verifiable bar (success criteria — the hard gate)

**SC1 (BUILD-31 dep-graph neutrality — the byte-unchanged gate):**
- `Cargo.toml` gains `proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost", "dep:prost-reflect"]` OFF by
  default; `prost`/`prost-reflect` declared `optional = true`. `default = ["jstier2"]` unchanged.
- DEFAULT `cargo tree -e no-dev` sha256 **== `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`** (HARD fail on mismatch).
- DEFAULT `Cargo.lock` diff EMPTY after declaring the optional deps (git diff `Cargo.lock` shows ONLY
  additions inside the reflect graph's transitive closure, NOT any bump to a shared default-graph crate;
  any unification bump pinned via `--precise`/`=exact`).
- `cargo tree --features proto-grpcweb-reflect -e no-dev` shows {prost, prost-reflect, prost-types,
  prost-derive, itertools} + NO `prost-build`/`protoc`/`tonic`/`aws-lc*`/`native-tls`/`*-sys`.
- `nm` cfg-coverage: a reflect-only marker symbol ABSENT from the default rlib, PRESENT under
  `--features proto-grpcweb-reflect` (+ negative control) — mirroring `tests/h2probe_cfg_coverage.rs`.
- The existing `PROTOBUF_BANNED` clause on `proto-grpcweb`/`discover` STILL passes (prost stays out of
  those graphs). The NEW reflect clause (dedicated regex, NOT `PROTOBUF_BANNED`) permits prost, bans the
  class, + a firing control that FIRES on a fabricated `prost-build`/`tonic`/`aws-lc-sys` line.
- MSRV: prost 0.14.x / prost-reflect 0.16.x checked against `1.90`; documented if higher; `STACK.md` pins
  reconciled to the resolved versions.

**SC2 (GRPCWEB-06 codec + GRPCWEB-07 decode — end-to-end on a fixture):**
- A hand-rolled `ServerReflectionResponse`/`FileDescriptorResponse` wire decoder (skip-unknown,
  bounds-checked, panic-free) extracts the repeated `FileDescriptorProto` bytes from a captured/synthesized
  reflection-response fixture.
- prost-reflect `DescriptorPool::decode` (or `add_file_descriptor_proto`) ingests those bytes with NO
  codegen; a service/method/`MessageDescriptor` resolves; a grpc-web-text response body decodes to
  `DynamicMessage` and a field reads back — proven by a net-free test.
- All spike codec/decode code lives under `#[cfg(feature = "proto-grpcweb-reflect")]`; a decode miss
  returns a fail-safe `None`/`Degraded`, never panics, never fabricates.

**SC3 (GRPCWEB-05 transport — the FORK 1 decider):**
- `inject_proto_read` exists on `Harness`, gated `#[cfg(feature = "proto-grpcweb-reflect")]` (or a suitable
  existing gate), mirroring `inject_json_read`: `Locus::ProtoBody`, `inject_as_gated(identity, &candidate,
  payload, false, None)` — gate 2 skipped, gates 1/3/4/5 + the sole `send()` kept. NO new client, NO 2nd
  egress, NO `te:trailers`, NO native-h2 frame control.
- A grpc-web-text `ServerReflectionRequest` (base64 `-text`, `0x00` frame flag) round-trips through that
  door against **≥3 net-controlled server surfaces** {grpc-go native grpc-web reflection, Envoy grpc-web
  filter, grpcwebproxy/traefik}, explicitly exercising single-frame-client-stream + half-close, and the
  reflection response is read back (`grpc-status` trailer + retained-header fallback). Where a live server
  class is impractical net-free, a faithful net-controlled fixture (recorded/replayed frames of that
  server class's actual wire behavior) stands in, with the caveat recorded.
- The per-server-type outcome is recorded as a **`gate_result` matrix** (one row per surface:
  `viable | infeasible | untested-caveat`), net-free/net-controlled flagged per row.

**SC4 (FORK 1 ruling — at P96-CLOSE, before P97):**
- If the transport `gate_result` is NOT "viable" for ≥1 real server class, the phase-runner returns
  `verdict: design_fork` with the matrix + the [FORK 1] options (accept the grpc-web-text `Degraded`
  ceiling for reflection-off/non-grpc-go targets vs ratify a native-h2 client that revises `no_smuggle`),
  and the driver PAUSES for the co-driver BEFORE P97 begins.
- If viable for ≥1 server class, the phase passes and P97 proceeds against that server class (others stay
  `Degraded` by construction). Either way a typed `gate_result` records the verdict.

## Invariants this phase must preserve (Hoare Q)
- **Byte-unchanged default binary** (the hard gate): default `-e no-dev` sha + `Cargo.lock` diff + nm
  cfg-coverage all prove prost never enters the default/`proto-grpcweb`/`discover` graphs.
- **ONE gated send door:** the only new egress is the read-classified `inject_proto_read` variant of the
  EXISTING gated chain; `no_smuggle` + `sec_regression.rs` send-monopoly scans stay intact (no native-h2
  client this phase).
- **Honest degradation is first-class:** a decode/transport miss can ONLY yield `Degraded`/`None`, never a
  fabricated witness. A `not viable` transport verdict is a legitimate, honest phase outcome — the fork,
  not a failure.

## Acceptance
- 4 planning artifacts on disk under `.planning/phases/96/` (CONTEXT, PLAN, SUMMARY, VERIFICATION).
- `cargo build` (default) green; `cargo build --features proto-grpcweb-reflect` green;
  `cargo test --features proto-grpcweb-reflect` green (X passed / 0 failed); default `cargo test`
  (cfg-coverage + banned-dep gates) green.
- Default dep sha UNCHANGED (`a7753795…`) + Cargo.lock diff empty. Banned-dep reflect clause + firing
  control pass; `PROTOBUF_BANNED` on proto-grpcweb/discover still passes. nm cfg-coverage present.
- Codec+decode end-to-end fixture test passes; transport per-surface `gate_result` matrix recorded in
  SUMMARY.md (` ```yaml ` fence, `evaluator:` set).
- FORK 1 verdict recorded; if not viable, phase-runner returns `design_fork` for the co-driver.
- Committed: `feat(proto-grpcweb-reflect): phase 96 — feasibility spike + substrate + FORK-1 verdict`
  (staging EXCLUDES `.smtc/memories/*`).
