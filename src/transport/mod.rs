//! v18.0 Leg-1 native-h2 gRPC reflection transport (proto-h2-reflect, P104 spike → P105 build).
//!
//! **Walled second egress (BLOCKER-1 / SEC-19).** This module hosts the tonic-free raw `h2` gRPC
//! reflection client — a SECOND physical egress socket, disclosed (not hidden). It lives OUTSIDE
//! `src/detect/**` deliberately: the `tests/h2desync_no_smuggle.rs` ban on raw `h2` frame control
//! (`SendStream`/`send_data(`/`h2::client`…) across `src/detect/**` would otherwise forbid the raw
//! client, so the client lives here and is reached ONLY through the gated `Harness::inject_h2_reflect`
//! read door (finalized P105). The door returns a NON-transport type, and the caller-scope scan bans
//! the bare `h2grpc` identifier everywhere except {`src/detect/harness.rs`, `src/transport/**`} — so
//! the second socket is machine-enforced through the ONE gate chain, not code-review discipline.
//!
//! **Send-monopoly coverage.** `src/transport/**` is in the `tests/sec_regression.rs` send-monopoly
//! coverage set: no file here may reach the ordinary `reqwest` client (the transport's egress is the
//! raw `h2` socket, reached through the harness door — never a third reqwest client). The
//! `_transport_bypass_direct_send` `test-bypass` negative control below FIRES that scan.
//!
//! **Reserved at P101.** Everything is `proto-h2-reflect`-gated (OFF by default) ⇒ the default
//! single-static-musl binary neither compiles nor links any of it (the nm cfg-coverage gate proves
//! it). No transport behavior yet — [`h2grpc`] is a reserved compiling skeleton (P104/P105 land the
//! real single-request-then-half-close reflection round-trip).

pub mod h2grpc;

// ── Negative control (test-bypass feature only) ───────────────────────────────

/// NEGATIVE CONTROL — exists only to prove the `src/transport/**` send-monopoly scan in
/// `tests/sec_regression.rs` fires on a direct `reqwest` egress planted in the transport tree.
///
/// Compiled only under `--features test-bypass` (never in production / normal test builds). The
/// transport's sanctioned egress is the raw `h2` socket reached through the harness door; a `reqwest`
/// client here would be a banned third egress. Mirrors `harness.rs::_bypass_direct_send`.
#[cfg(feature = "test-bypass")]
pub async fn _transport_bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    let client = reqwest::Client::new();
    Ok(client.get(url).send().await?)
}

/// NEGATIVE CONTROL (LOW-01) — a planted alias re-export of the transport's `reflect` entrypoint
/// under a non-door name. Compiled only under `--features test-bypass` (never in production / normal
/// test builds). It exists solely so the strengthened caller-scope scan in `tests/sec_regression.rs`
/// (`h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files`) counts an alias/re-export smuggle
/// that the bare-`h2grpc`-token ban (test B) would miss — and thereby FIRES under `test-bypass`.
#[cfg(feature = "test-bypass")]
pub use h2grpc::reflect as _h2grpc_reflect_alias_control;
