---
phase: 89
title: "gRPC-Web observe-only Degraded parity — GRPCWEB-03, GRPCWEB-04, OUT-18 (gRPC-Web row), BUILD-30 (gRPC-Web control)"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 89 — CONTEXT

## Goal (verbatim, ROADMAP 172-184)
Bring **gRPC-Web** to its **honest ceiling** on the now-real active-discovery loop (P84 realize →
P85 dispatch → P86 trio witness → P87 SOAP parity → P88 AsyncAPI leg split): TRAIT
`normalize`/`correlate` from **observed** frames, with synthesis/active-probe honestly `Degraded`
(no message descriptor; the protobuf crate class is BANNED — FORK:grpcweb-ceiling), plus its own
§9.3 coverage row + a firing negative control. **Observe-only: NO `synthesize` override ⇒ the
op-loop gets `None` ⇒ NO gRPC-Web message is ever built or sent on the discovery path.** This is a
LOW-risk honesty phase — no new door, no active leg, no new crate.

## Success criteria (ROADMAP 176-184)
1. **GRPCWEB-03:** TRAIT `GrpcWebAdapter::normalize` folds an observed grpc-web frame
   (`normalize_response@131`: service/method/path + `grpc-status`) into op facts (`grpc-status:0` ⇒
   `Observed`; non-zero ⇒ NOT) + TRAIT `correlate` where observable — pure, bounds-checked,
   panic-free on MALFORMED framing, NO protobuf crate. Tested on the TRAIT methods (F3).
2. **GRPCWEB-04:** NO trait `synthesize` override ⇒ the op-loop gets `None` ⇒ no gRPC-Web message is
   built or sent; the §9.3 row reports `Degraded` (descriptor-absent reason); a **source-scoped
   assertion** that no discovery-path code constructs a gRPC-Web message body.
3. **OUT-18 row + BUILD-30 control:** the gRPC-Web `discovery_coverage_table` row renders `Degraded`;
   a FIRING negative control (positive fires on a discoverable/observable gRPC-Web frame fixture, the
   control does not); byte-unchanged default held (`discover` extended to add `proto-grpcweb`).

## The observe-only Degraded ceiling (FORK:grpcweb-ceiling — RESOLVED in REQUIREMENTS, NOT a fork)
gRPC-Web has NO message descriptor and the protobuf crate class (`protobuf`/`prost`/`prost-build`/
`protoc`) is BANNED (v10 lock). A valid protobuf message body therefore CANNOT be synthesized ⇒
gRPC-Web synthesis + active-probe reachability are honestly `Degraded`. Discovery = service/method/
path observation + `normalize` of **incidentally observed** grpc-web frames + `correlate` where
observable. NO message synthesized or sent. Descriptor-optional import (a `FileDescriptorSet` is
itself protobuf wire format ⇒ hand-rolled decoding under the banned-crate constraint) was considered
and REJECTED (deferred, not earned). Distinct from SOAP/AsyncAPI-http: those CAN synthesize + reach
`PolicyBlocked` (destructive-gated); gRPC-Web CANNOT synthesize at all ⇒ `Degraded`, not
`PolicyBlocked`.

## Invariants (violation = failure)
1. Default dep graph byte-unchanged: `cargo tree -e no-dev` (no features) sha256 ==
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`. ZERO new crate DECLARATIONS.
   gRPC-Web adds NO new crate at all: `proto-grpcweb = ["proto", "dep:base64"]`, and `base64` is
   ALREADY in Cargo.lock via reqwest-multipart (present in the default graph) ⇒ composing
   `proto-grpcweb` into `discover` pulls ZERO new crate even into the discover graph.
2. Feature-gate ALL new code behind `discover`/`proto-grpcweb`; default rlib has no discover-only
   symbols (nm cfg-coverage 2/2); default `cargo test` 375/0.
3. **NO protobuf crate, EVER.** The trait `normalize`/`correlate` parse observed frames by hand
   (bounds-checked, panic-free on malformed framing via the EXISTING `parse_frames`/`normalize_response`);
   they NEVER decode protobuf message bodies. `banned_dep_gate` + `banned-dep-gate.sh` confirm no
   protobuf class in the proto-grpcweb / discover graphs.
4. Black-box / read-safe. Net-free tests. Observe-only: NO trait `synthesize` override ⇒ the op-loop
   (`realize_invoke`/`realize_invoke_metered`, `discover.rs:468/511` — `adapter.synthesize(...)?`)
   short-circuits `None` ⇒ `execute_for_discovery` NEVER called ⇒ no gRPC-Web body built/sent. A
   source-scoped assertion proves no discovery-path code constructs a gRPC-Web message body.
   Determinism: pure normalize/correlate byte-identical.
5. Honest capability statuses. The §9.3 gRPC-Web synthesize/active-probe rows report `Degraded`
   (descriptor-absent reason), NOT a fake Supported/Confirmed and NOT PolicyBlocked. clippy: 0 NEW
   vs HEAD (baseline: 1 pre-existing `src/detect/sarif.rs:171`).

## Landmines (mapped from source read)
- **F3 (trait-vs-inherent):** the op-loop calls the TRAIT (`ProtocolAdapter`) methods, not the
  inherent `GrpcWebAdapter::normalize_response(body,headers)@131` (wrong signature — it takes headers;
  the trait `normalize(&ProtocolObservation)` has only endpoint/status/body). The TRAIT
  `normalize`/`correlate` must be OVERRIDDEN (defaults return empty), reusing the inherent
  `normalize_response`/`parse_frames`/`grpcweb_path_parts` internally. `synthesize` is NOT overridden.
- **No headers on `ProtocolObservation`:** the observe-only path recovers `grpc-status` ONLY from the
  body TRAILER frame (`normalize_response(&obs.body, &[])`). This is the incidentally-observed-frame
  path (`-text` base64 body). A trailers-only-header error is NOT observable through the trait seam
  (no headers) ⇒ honestly yields no op — the Degraded ceiling.
- **Opaque bodies ⇒ correlate is honestly empty:** a gRPC-Web message body is protobuf-opaque; with
  NO descriptor, NO field/id binding is decodable. The TRAIT `correlate` override is therefore
  honestly EMPTY by construction (documented; never field-guessing — that is the FP factory the
  design bans). Bounds-checked/pure. This IS the honest override (F3 — explicit, not the default).
- **classify_probe unchanged:** gRPC-Web ops carry method `POST` ⇒ already `Mutating`. But since
  `synthesize` is not overridden, the active-probe path is never even reached (None short-circuit).
  The coverage row renders `Degraded` (synthesis-impossible), NOT `PolicyBlocked`.
- Pre-existing tests that will legitimately evolve (documented, never weakened):
  `tests/discover_output.rs` grpcweb assertion (`unavailable` → Degraded parity rows + a
  no-Supported-synthesize control); `tests/banned_dep_gate.rs::build25_…` proto-composition baseline
  gains `proto-grpcweb` (zero-crate-delta STILL holds — base64 already in the union).

## Sources read
ROADMAP 155-208; REQUIREMENTS 40-71 (locked design decisions + FORK:grpcweb-ceiling), 119-167
(locked constraints), 271-357 (GRPCWEB-03/04, OUT-18, BUILD-29/30); P87 + P88 SUMMARY; `mod.rs`
(ProtocolAdapter trait + RecoveredOperation/EffectLink/ProtocolObservation); `src/protocol/grpcweb.rs`
(normalize_response@131 / parse_frames / grpc_status_from_trailer / grpcweb_path_parts / discover /
report_capability / _bypass_direct_send@343); `src/protocol/soap.rs` (trait-override mirror);
`src/evo/discover.rs` (classify_probe / discover_active / realize_invoke(_metered) / coverage table);
`src/capability.rs` (CapabilityStatus + as_str); `Cargo.toml` (features); `scripts/banned-dep-gate.sh`;
`tests/{discover_soap,discover_output,banned_dep_gate,discover_cfg_coverage}.rs`.
