//! Reserved native-h2 gRPC reflection client (proto-h2-reflect, P104 spike → P105 build).
//!
//! **RESERVED STUB — no behavior yet.** P104 (feasibility spike) proves, net-free, that a tonic-free
//! `h2 0.4` client can perform a single-request-then-half-close `ServerReflectionInfo` round-trip
//! over native `application/grpc` (ALPN-`h2`, ring-backed rustls) and decode a `FileDescriptorProto`
//! set with the reused v17 reflection codec; P105 lands the walled client + the gated
//! `Harness::inject_h2_reflect` door (or, on an infeasible spike, Branch-B: no transport code). This
//! file carries NONE of the client tokens yet — no `h2::client`, no `SendStream`, no request-body
//! streaming, no arbitrary operator-chosen `:path`, no second RPC on the connection.
//!
//! **`no_smuggle` companion (SEC-19, NEGATIVE).** `tests/h2desync_no_smuggle.rs` scans THIS file for
//! the abuse primitives a read-only reflection recon transport must never grow — an arbitrary
//! request path, a streamed request body, or a second RPC / trailers on the walled connection. The
//! clause is a NEGATIVE ban (not a positive must-contain), so it passes trivially at this reserved
//! stub and under Branch-B; the `_h2grpc_abuse_control` `test-bypass` control below FIRES it. (Raw
//! `h2::client` framing is legitimate HERE — the transport is walled OUTSIDE `src/detect/**` for
//! exactly that reason — so it is NOT in the banned set; the banned set is the smuggling/abuse shapes
//! beyond a single fixed-path request-then-half-close.)

/// Reserved nm marker for the `proto-h2-reflect` cfg-coverage gate — a `pub`, non-generic, reachable
/// symbol that appears in the `--features proto-h2-reflect` rlib and is ABSENT from the default rlib
/// (proving the whole transport tree is compiled out by default). P105 replaces the reserved body
/// with the real single-request-then-half-close reflection client.
#[inline(never)]
pub fn h2_reflect_transport_reserved() -> &'static str {
    "reserved:native-h2-grpc-reflection-transport"
}

// ── Negative control (test-bypass feature only) ───────────────────────────────

/// NEGATIVE CONTROL — exists only to prove the `no_smuggle` companion clause for this file in
/// `tests/h2desync_no_smuggle.rs` fires on a planted abuse primitive. Compiled only under
/// `--features test-bypass`. Plants the three banned abuse categories (arbitrary-path / request-body
/// stream / second-RPC) so the scan counts them ONLY under `test-bypass`. Mirrors
/// `h2desync::_h2desync_smuggle_prefix_control`.
#[cfg(feature = "test-bypass")]
pub fn _h2grpc_abuse_control() -> &'static str {
    let _arbitrary_path = "arbitrary_path=/operator/chosen";
    let _body = "request_body(streamed_beyond_one_reflection_frame)";
    let _second = "second_rpc(reuse_walled_connection)";
    let _trailers = "send_trailers(after_half_close)";
    "h2grpc-abuse-control"
}
