---
author: architect
phase: 103
leg: 3
requirements: [MUTATE-01, MUTATE-02, MUTATE-03, MUTATE-04, MUTATE-05]
canonical_refs:
  - .planning/ROADMAP.md (Phase 103)
  - .planning/REQUIREMENTS.md (Leg 3 — MUTATE-01..05)
  - local://v18-shared.md (v18 invariants)
---

# Phase 103 — Leg 3: protobuf-body mutation/fuzzing family

## Phase boundary

Turn the honest `mutate = PolicyBlocked` §9.3 row into a REAL destructive-gated detection family
with firing oracles + discriminating controls. Feeds off v17 reflection OR P102 import descriptors.
Zero new crate over the reflect+discover baseline; default single-static-musl binary byte-unchanged.

## Decisions (grounded in real symbols)

- **Feature graph reality.** `proto-grpcweb-mutate = ["proto-grpcweb-reflect","discover"]` does NOT
  enable `inject`, and `src/detect/sqli.rs`/`ssti.rs` are `#[cfg(feature = "inject")]`-gated. Adding
  `inject` would pull the umbrella + break the "zero new crate over reflect+discover" pin
  (`banned_dep_gate`). Therefore the injection oracle **reuses the sqli.rs/ssti.rs METHODOLOGY +
  curated corpus** (DBMS error-fingerprint differential; arithmetic-product materialization) ported
  into `grpcweb_mutate.rs` — the SAME precedent `grpcweb_oracle.rs` set ("reuses ONLY the v5
  cross-tenant METHODOLOGY … NOT the machinery"). `regex`/`rand`/`rand_chacha` are non-optional
  DEFAULT-graph crates (Cargo.toml:76,77,87) ⇒ available in the mutate graph at zero crate cost.
- **Two realization paths (MUTATE-01, ✎MAJOR-4).** TYPED: `DynamicMessage::decode →
  try_set_field(strategy) → encode_to_vec → encode_text_frame → Harness::inject_proto_metered` for
  strategies 1–6 (`try_set_field`, never `.unwrap`; `SetFieldError` handled). RAW-WIRE:
  `GrpcWebAdapter::proto_body_set_field` + post-encode byte truncation for type-confusion & truncated.
- **Send door.** Every send rides `Harness::inject_proto_metered` — the reserved-`EnumBudget`
  sibling of the EXISTING destructive `inject_proto` door (SAME `Locus::ProtoBody`, SAME 5-gate
  chain with gate-2 destructive ENFORCED). `PolicyBlocked` without `--allow-destructive`; the
  reserved partition never starves the shared detect budget. `no_smuggle` untouched.
- **Status axis (MUTATE-05, ✎RT-BLOCKER-A).** Reuse `grpcweb_oracle::OracleStatus`
  (Supported/NotObserved/Degraded/PolicyBlocked) on the RUNTIME per-family axis. STATIC §9.3 `mutate`
  row stays `PolicyBlocked` (recommended honest ceiling; golden `discover_grpcweb.rs:301` unchanged).
- **SEC-02.** Evidence carries field NAMES + `grpc-status` + verdict + OUR OWN payload/product ONLY.
  Decoded response VALUES are read transiently for the match and dropped — never emitted. Dedicated
  redaction hygiene assertion.
- **NoSQLi (CWE-943, MINOR-1) → CUT.** A protobuf String field has no JSON operator plane; a clean
  operator-differential / bracket-key control cannot be built without inventing a class. Cut rather
  than ship a half-oracle (typed decision recorded).

## code_context (reuse points)

- `src/detect/grpcweb_mutate.rs` — P101 reserved skeleton (marker + `_h2grpc_caller_scope_control`).
- `src/protocol/grpcweb.rs`: `input_descriptor`/`output_descriptor`/`synthesize_frame`
  (`pub(crate)`), `proto_body_set_field` (`pub(crate)`, raw-wire), `encode_text_frame`/`parse_frames`/
  `normalize_response`/`grpc_status_from_trailer` (pub), `with_reflect_pools`/
  `enrich_with_imported_descriptors`.
- `src/protocol/grpcweb_reflect.rs`: `decode_message`.
- `src/detect/grpcweb_oracle.rs`: `OracleStatus` enum (reused).
- `src/detect/harness.rs`: `inject_proto_metered` (:713), `EnumBudget` (:343), `inject_as_gated`
  5-gate chain (:456).
- prost-reflect 0.16.5: `try_set_field(&FieldDescriptor, Value) -> Result<(), SetFieldError>`;
  `Value::EnumNumber(i32)` valid for `Kind::Enum` for ANY i32 (no range check — enum-out-of-range OK).
- Net-free fixture pattern: `tests/grpcweb_import.rs::store_file_descriptor_set` (in-test FDS).
