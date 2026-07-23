//! Reserved protobuf-body mutation/fuzzing engine (proto-grpcweb-mutate, P103).
//!
//! **RESERVED STUB — no behavior yet.** P103 (Leg 3) turns today's `mutate = PolicyBlocked` into a
//! real destructive-gated detection family: `DynamicMessage` decode → `try_set_field` →
//! `encode_to_vec` → `encode_text_frame` → the EXISTING destructive `inject_proto` door (never a new
//! egress), plus raw-wire strategies via `proto_body_set_field`. ChaCha-seeded, bounded, and
//! `PolicyBlocked` without `--allow-destructive`. `proto-grpcweb-mutate` composes
//! `proto-grpcweb-reflect + discover` (✎RT-MAJOR-C, zero new crate over that baseline), so this
//! engine can consume the reflection-recovered / imported `DescriptorPool`s.
//!
//! **Send-monopoly.** This module lives INSIDE `src/detect/**`, so the recursive
//! `tests/sec_regression.rs` scan covers it: no direct `reqwest` / `.send(` / `.execute(` — every
//! send rides the gated `inject_proto` door (the global `_bypass_direct_send` control proves that
//! scan fires). Gated `proto-grpcweb-mutate` (OFF by default) ⇒ absent from the default binary (nm
//! cfg-coverage gate proves it).

/// Reserved nm marker for the `proto-grpcweb-mutate` cfg-coverage gate — a `pub`, non-generic,
/// reachable symbol present in the `--features proto-grpcweb-mutate` rlib and ABSENT from default.
/// P103 replaces the reserved body with the real strategy engine.
#[inline(never)]
pub fn grpcweb_mutate_reserved() -> &'static str {
    "reserved:protobuf-body-mutation-engine"
}

// ── SEC-19 caller-scope negative control (test-bypass feature only) ───────────

/// NEGATIVE CONTROL — exists only to prove the SEC-19 caller-scope scan in
/// `tests/sec_regression.rs` FIRES on any out-of-door reach to the walled native-h2 transport. The
/// scan bans the bare `h2grpc` identifier across `src/**` EXCEPT {`src/detect/harness.rs`,
/// `src/transport/**`}; this module is a NON-exempt caller, so the planted reference below is counted
/// ONLY under `--features test-bypass` (never compiled otherwise). The transport is reachable solely
/// through `Harness::inject_h2_reflect` (finalized P105 — returns a NON-transport type); a direct
/// caller reference is the exact bypass this control models. Mirrors the send-monopoly controls.
#[cfg(feature = "test-bypass")]
pub fn _h2grpc_caller_scope_control() -> &'static str {
    // A bare `h2grpc` identifier reached from OUTSIDE {harness.rs, transport/**} — a banned caller.
    let _walled = "h2grpc";
    _walled
}
