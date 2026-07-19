---
author: architect
responsible: architect
phase: 60
status: complete
verdict: passed
parent_artifacts: [.planning/phases/60/CONTEXT.md]
---

# Phase 60 SUMMARY — Foundation, module scaffold & shared send-door plumbing

## What shipped

- **Features (ADAPTER-03).** `Cargo.toml`: `proto-soap = ["proto", "dep:quick-xml"]`,
  `proto-grpcweb = ["proto", "dep:base64"]`, `proto-asyncapi = ["proto", "proto-ws", "dep:serde_norway"]`.
  New optional deps: `quick-xml 0.41` (XXE-safe, `default-features=false`), `serde_norway 0.9` (YAML,
  not serde_yaml/yml). base64 already in the lock ⇒ gRPC-Web adds no new crate.
- **Scaffold + registry (ADAPTER-03).** `src/protocol/{soap,grpcweb,asyncapi}.rs` — honest stub
  adapters (`SoapAdapter`/`GrpcWebAdapter`/`AsyncApiAdapter`, each `#[cfg(feature="proto-*")]`,
  `capability_id` + honest `Unavailable` `report_capability` noting the family lands in P61/62/63) +
  a `#[cfg(test-bypass)] _bypass_direct_send` control each. Registered in
  `adapter_capability_table()` order soap→grpcweb→asyncapi (after websocket).
- **Generic gated door (ADAPTER-04, [RT:door]).** `Locus::ProtoBody { base, content_type, headers }`
  (`src/detect/candidate.rs`, gated `any(proto-soap, proto-grpcweb)`) + `build_request` arm +
  `Harness::inject_proto` door routing through `inject_as` (gate order inherited) +
  `PROTO_ALLOWED_HEADERS` = {`soapaction`, `x-grpc-web`} allowlist enforced at the door
  (`src/detect/harness.rs`). Six exhaustive `Locus` matches across detect + tests got cfg-gated
  `ProtoBody` arms.
- **Send-monopoly (SEC-12 spine).** `tests/sec_regression.rs` required-file set extended to
  soap/grpcweb/asyncapi; the three per-adapter `_bypass_direct_send` controls fire under `test-bypass`.
- **BUILD-19.** New `tests/v10_cfg_coverage.rs` nm cfg-coverage gate (default rlib has zero v10
  symbols; all 5 markers present under the three features). `scripts/banned-dep-gate.sh` +
  `tests/banned_dep_gate.rs` extended (per-family + combined graphs banned-class-clean;
  serde_yaml/serde_yml/libxml name-grep; grpcweb adds no crate, soap adds quick-xml, asyncapi adds
  serde_norway).

## Evidence (gates green)

- Default `cargo test`: **360 passed / 0 failed** (357 v9 baseline + 3 new default-running gates —
  byte-unchanged default; nm cfg-coverage proves no v10 symbol leaks into the default rlib).
- `--features proto-soap,proto-grpcweb,proto-asyncapi`: **379 passed / 0 failed**; each feature builds
  individually + combined.
- Send-monopoly: clean without `test-bypass`; FIRES under `test-bypass` on all six adapter controls
  incl. soap.rs/grpcweb.rs/asyncapi.rs.
- `scripts/banned-dep-gate.sh`: PASS (all six proto-* graphs + combined banned-class-clean; synthetic
  control fires on aws-lc-sys/*-sys).
- `cargo tree -e no-dev` default graph unchanged (adds no crate); quick-xml/serde_norway
  banned-class-clean (serde_norway pulls only pure-Rust `unsafe-libyaml-norway`, no C/`*-sys`).
- clippy == pre-existing `src/detect/sarif.rs:171` baseline (zero new).

## Notes / carry-forward

- musl static-link / ldd / reproducible-binary legs remain CI-only (no local musl toolchain — carried
  v4–v9 caveat); the nm cfg-coverage gate + `cargo tree` before==after are the load-bearing local proof.
- gRPC-Web protobuf-decode crate is the P62 design fork ([FORK:grpcweb-crate]); P60 committed only the
  frame-codec dep (base64). SOAP/AsyncAPI doc-fetch `enrich_surface` (harness `observe`) lands in P61/P63.
