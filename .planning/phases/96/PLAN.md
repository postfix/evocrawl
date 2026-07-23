---
phase: 96
title: Feasibility spike + substrate — executable plan
requirements: [BUILD-31, GRPCWEB-05, GRPCWEB-06, GRPCWEB-07]
author: architect
responsible: architect
status: planned
---

# Phase 96 — executable PLAN (grounded against HEAD `65ea098`)

## Grounding corrections / confirmations vs the roadmap anchors
- **Default `-e no-dev` sha is LIVE-CONFIRMED** `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (ran `cargo tree -e no-dev | sha256sum` at HEAD). This is the HARD gate constant for SC1.
- **The read-door mirror is exact.** `Harness::inject_json_read` (`src/detect/harness.rs:575`) builds a
  `Locus::JsonBody` candidate and calls `self.inject_as_gated(identity, &candidate, payload, false, None)`
  — `enforce_method_gate=false` (gate 2 skipped), `metered=None`. `inject_proto` (@636) is the
  destructive sibling (`self.inject_as(...)` = `inject_as_gated(..., true, None)`). So `inject_proto_read`
  = a byte-for-byte structural mirror of `inject_json_read` but with `Locus::ProtoBody { base, content_type,
  headers: allowlist_proto_headers(headers) }` (the shape `inject_proto` already builds) and
  `enforce_method_gate=false`. **NO new door mechanism, NO new client, NO new send-class** — same gated
  chain, same `send()`.
- **The gRPC-Web frame codec ALREADY EXISTS** — `GrpcWebAdapter::encode_text_frame` (`src/protocol/grpcweb.rs:75`),
  `parse_frames` (@87), `grpc_status_from_trailer` (@111). The reflection transport REUSES these for the
  `-text` wire (base64, `0x00` data-frame flag, `0x80` trailer flag). The spike adds only the
  ServerReflection protobuf payload codec, NOT a new frame codec.
- **`PROTOBUF_BANNED` (`scripts/banned-dep-gate.sh:165`) bans prost in the `proto-grpcweb`/`discover`
  graphs — this clause MUST KEEP PASSING** (prost stays out of those). The reflect graph needs a NEW,
  DEDICATED clause (mirror `H2PROBE_EXTRA_BANNED` @296): PERMIT `prost|prost-reflect|prost-types|
  prost-derive|itertools`, BAN `prost-build|prost_build|protoc|tonic|tonic-build|aws-lc-rs|aws-lc-sys|
  native-tls|libxml|serde_yaml`. Do NOT weaken `PROTOBUF_BANNED`; do NOT add prost to `PROTO_FEATURES`
  (@34) — the reflect graph is validated by its own clause.
- **prost/prost-reflect versions are a PROOF LEG, not an assumption.** Intake claims prost 0.14.x +
  prost-reflect 0.16.x pure-Rust. P96 DECLARES them and PROVES the graph is banned-class-clean +
  default-neutral live. If the resolved version pulls a `*-sys`/`prost-build`/`protoc` crate or bumps a
  shared default-graph crate, that is a P96 FINDING (pin via `--precise`, or if unpinnable it becomes a
  substrate blocker routed UP).
- **nm cfg-coverage precedent:** `tests/h2probe_cfg_coverage.rs` (default rlib has no feature-only
  symbols; `--features` build has all + default sha guard + no-source-diff guard). Mirror it as
  `tests/grpcweb_reflect_cfg_coverage.rs`.
- **DO NOT touch `tests/discover_grpcweb.rs` (GRPCWEB-04)** — its observe-only source-scan is P98's
  rewrite, not P96's. P96 adds no `synthesize`/`execute` override, so GRPCWEB-04 keeps passing untouched.

## Build sequence

### Step 1 — Cargo.toml substrate (BUILD-31)
- Add optional deps in `[dependencies]`: `prost = { version = "0.14", optional = true }`,
  `prost-reflect = { version = "0.16", optional = true }` (resolve exact patch live; if a `default-features`
  set pulls a banned/`-sys` crate, disable it and enable only what's needed for runtime decode).
- Add the feature after `proto-grpcweb` (Cargo.toml:170):
  `proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost", "dep:prost-reflect"]` with the byte-unchanged +
  raises-MSRV rationale comment. NOT added to `default`, `proto-grpcweb`, or `discover` (line 239).
- **Immediately verify SC1 dep neutrality (BLOCKER — do this before any code):**
  `git diff Cargo.lock` after `cargo tree --features proto-grpcweb-reflect -e no-dev` (which resolves the
  lock) must show additions ONLY in the reflect closure, NO shared-crate bump; `cargo tree -e no-dev |
  sha256sum` (no features) must still == `a7753795…`. If a shared crate bumps, pin it back with
  `--precise` / an `=exact` dep and re-diff. Record the before/after in SUMMARY.

### Step 2 — read-classified door `inject_proto_read` (GRPCWEB-05, gated)
- In `src/detect/harness.rs`, add `#[cfg(feature = "proto-grpcweb-reflect")] pub async fn
  inject_proto_read(&self, identity, url, content_type, headers, body) -> Result<HarnessResult,
  HarnessError>` immediately after `inject_proto` (@654). Body = exact mirror of `inject_json_read`:
  build the `Locus::ProtoBody { base: body, content_type, headers: allowlist_proto_headers(headers) }`
  candidate `inject_proto` already builds, then `self.inject_as_gated(identity, &candidate, body, false,
  None).await`. Doc-comment: read-classified (reflection list/describe is a read the protocol overloads
  onto POST; gate 2 skipped, gates 1/3/4/5 + the sole send kept — mirrors `inject_json_read`). Add the
  `#[cfg(feature = "test-bypass")]` in-body direct-client control line (mirror `inject_proto_metered`
  @660) so the `sec_regression.rs` door-body scan can FIRE.

### Step 3 — ServerReflection protobuf codec (GRPCWEB-06, SEED, gated)
- New module `src/protocol/grpcweb_reflect.rs` (or a `#[cfg]`-gated submodule of grpcweb.rs), all
  `#[cfg(feature = "proto-grpcweb-reflect")]`:
  - `encode_server_reflection_request(...)` — hand-roll the minimal protobuf wire for a
    `ServerReflectionRequest` (`list_services: "*"` and `file_containing_symbol: <pkg.Service>`), wrap in
    the existing `GrpcWebAdapter::encode_text_frame`.
  - `decode_server_reflection_response(bytes) -> Option<Vec<Vec<u8>>>` — bounds-checked, panic-free,
    skip-unknown varint/LEN field walk that extracts the repeated `FileDescriptorProto` bytes from a
    `FileDescriptorResponse` (or reads `ListServiceResponse`/`ErrorResponse`). Fail-safe: any malformed
    field → `None` (never panic, never partial-fabricate).
- This codec is the SEED for P97's production codec — a P96 fixture-decode test pins its behavior so P97
  can assert parity.

### Step 4 — prost-reflect runtime decode (GRPCWEB-07, gated)
- Feed the extracted `FileDescriptorProto` bytes to `prost_reflect::DescriptorPool`
  (`decode` / `add_file_descriptor_proto`, NO codegen) → resolve a service/method → obtain the input/output
  `MessageDescriptor` → `DynamicMessage::decode(msg_desc, body_bytes)` on a grpc-web-text response body →
  read a field. All panic-free; a decode miss returns `None`/`Degraded`.

### Step 5 — transport round-trip fixtures ≥3 server surfaces (GRPCWEB-05, the FORK 1 decider)
- `tests/grpcweb_reflect_transport.rs` (gated `#![cfg(feature = "proto-grpcweb-reflect")]`): for EACH of
  {grpc-go native grpc-web reflection, Envoy grpc-web filter, grpcwebproxy/traefik}, drive a
  `ServerReflectionRequest` through `Harness::inject_proto_read` and read back the response.
  - **Net-controlled, not live-net.** Prefer a loopback fixture server that faithfully replays each server
    class's ACTUAL grpc-web-text reflection wire behavior — CRITICALLY including whether it accepts a
    **single-frame client stream + half-close** for the bidi `ServerReflectionInfo` method (the red-team's
    infeasibility crux). Where a faithful fixture for a server class cannot be built net-free, record that
    row as `untested-caveat` with the precise reason — DO NOT fabricate a `viable`.
  - Assert: viable ⇒ a real `FileDescriptorSet`/`FileDescriptorResponse` is read back and decodes (Steps
    3–4); infeasible ⇒ the wire is rejected/empty exactly as the server class dictates (the WALL PROOF,
    the honest negative).
- **Report the truth the fixtures show.** Expected per red-team: viable ONLY against grpc-go's permissive
  wrapper; infeasible against spec-compliant grpc-web (Envoy/grpcwebproxy) because bidi-streaming can't be
  invoked over grpc-web.

### Step 6 — recon firing control (GRPCWEB-05) + gates
- A net-free firing control: reflection-ON fixture → real FDS positive; reflection-OFF / v1-UNIMPLEMENTED-
  without-v1alpha / gate-denied → `None` (recon never fabricates a descriptor).
- `tests/grpcweb_reflect_cfg_coverage.rs` (UNGATED, runs on default `cargo test`): nm cfg-coverage
  (default rlib has no `proto-grpcweb-reflect` marker symbols; feature build has all) + default `-e no-dev`
  sha == `a7753795…` + no-always-compiled-source-diff guard over harness.rs/grpcweb.rs. Mirror
  `tests/h2probe_cfg_coverage.rs`.
- `scripts/banned-dep-gate.sh`: add the reflect clause (Step-1 grounding) + positive membership (prost
  PRESENT in reflect graph AND in `discover,proto-grpcweb-reflect`, ABSENT from `discover`) + a synthetic
  firing control (FIRES on a fabricated `prost-build`/`tonic`/`aws-lc-sys` line). Add a `banned_dep_gate.rs`
  test case (`build31_grpcweb_reflect_graph…`) mirroring the h2probe one. `PROTOBUF_BANNED` clause on
  proto-grpcweb/discover left untouched — confirm it still passes.

### Step 7 — MSRV + STACK.md + gates + verify + commit
- Check resolved prost/prost-reflect MSRV vs `rust-version = "1.90"`; if higher, document (reflect feature
  raises MSRV; default binary MSRV stays 1.90) and reconcile stale `STACK.md` prost pins to the resolved
  versions.
- Run gates: `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff Cargo.lock` (reflect-closure-only);
  `cargo build`; `cargo build --features proto-grpcweb-reflect`; `cargo test --features proto-grpcweb-reflect`;
  default `cargo test` (cfg-coverage + banned-dep gates); `scripts/banned-dep-gate.sh`; `cargo clippy`
  (0 new across default + reflect graphs).
- Author SUMMARY.md — gate evidence + the **transport `gate_result` matrix** (per-server-type rows) + the
  **FORK 1 `gate_result`** (` ```yaml ` fence, `evaluator:` set, `fork: FORK-1`, `verdict:`,
  `consequence:` per row). Author VERIFICATION-inputs section.
- `git add -A` EXCEPT `.smtc/memories/*`; commit
  `feat(proto-grpcweb-reflect): phase 96 — feasibility spike + substrate + FORK-1 verdict`.

## Feasibility hypothesis (to be CONFIRMED empirically, not assumed)
Per the red-team (HIGH protocol facts): `ServerReflectionInfo` is bidi-streaming with no unary variant;
gRPC-Web structurally cannot invoke bidi/client-streaming methods. So grpc-web-text reflection is EXPECTED
`viable` ONLY against grpc-go's permissive grpc-web wrapper (single-frame client stream + half-close) and
`infeasible` against spec-compliant grpc-web (Envoy grpc-web filter, grpcwebproxy). If the matrix has NO
`viable` row for a real server class, P96 returns `design_fork` → co-driver FORK 1 ruling (accept the
`Degraded` ceiling vs ratify a native-h2 client revising `no_smuggle`) BEFORE P97. **Report the truth the
fixtures show — a `not viable` verdict is the honest, expected outcome, not a phase failure.**
