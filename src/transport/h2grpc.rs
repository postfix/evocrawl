//! Walled native-h2 gRPC server-reflection client (proto-h2-reflect, P105 build — H2GRPC-02).
//!
//! **The SECOND physical egress socket (disclosed, not hidden).** This is the tonic-free raw `h2 0.4`
//! reflection client. It lives OUTSIDE `src/detect/**` deliberately: `tests/h2desync_no_smuggle.rs`
//! bans raw `h2` frame control (`h2::client` / `SendStream` / `send_data(`) across ALL of
//! `src/detect/**`, so the raw client CANNOT live under that tree. It is reached ONLY through the
//! gated read door [`crate::detect::harness::Harness::inject_h2_reflect`], which returns a
//! NON-transport type (a decoded [`ServerReflectionResponse`], never an `h2` `SendStream`/`Connection`
//! handle). The caller-scope scan (`tests/sec_regression.rs`) bans the bare identifier `h2grpc`
//! everywhere in `src/**` except {`src/detect/harness.rs`, `src/transport/**`}, so the second socket
//! is MACHINE-enforced through the ONE gate chain — not code-review discipline.
//!
//! **Read-only single-request-then-half-close recon (H2GRPC-03).** The client performs EXACTLY one
//! `ServerReflectionInfo` round-trip: connect the gate-approved authority → rustls(ring) ALPN-`h2`
//! TLS → `h2::client::handshake` → `send_request(end=false)` → ONE `SendStream::send_data(frame,
//! end=true)` (the half-close grpc-web structurally cannot express) → drain the response DATA → read
//! the trailers-only `grpc-status`. The `:path` is built from a FIXED reflection template (v1 → v1alpha
//! fallback), NEVER an operator-chosen path; no request body beyond the single reflection frame; no
//! second RPC on the connection. The `no_smuggle` NEGATIVE companion clause enforces exactly that
//! (bans the abuse primitives below). Recon is ANONYMOUS — the raw socket carries NO identity creds
//! (SEC-02 auth-attachment is sidestepped by scoping recon to unauthenticated reads).
//!
//! The whole module compiles ONLY under `proto-h2-reflect` (the `pub mod transport` registration in
//! `src/lib.rs` is feature-gated), so every symbol here is absent from the default single-static-musl
//! rlib (the nm cfg-coverage gate proves it). The reflection wire codec is the v17 hand-rolled seed
//! reused BYTE-FOR-BYTE (`crate::protocol::grpcweb_reflect`); only the transport wrapper differs from
//! the grpc-web-text path (a native `application/grpc` 5-byte length-prefixed frame over h2, vs the
//! v17 base64 `-text` frame).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::TcpStream;

use crate::protocol::grpcweb_reflect::{
    ReflectionQuery, ServerReflectionResponse, decode_server_reflection_response,
    encode_server_reflection_request_bytes,
};

/// nm cfg-coverage marker (BUILD-33): a `pub`, non-generic, `#[inline(never)]`, reachable symbol that
/// appears in the `--features proto-h2-reflect` rlib and is ABSENT from the default rlib — proving the
/// whole transport tree is compiled out by default. Registered in `H2_REFLECT_MARKERS`
/// (`tests/v18_cfg_coverage.rs`).
#[inline(never)]
pub fn h2_reflect_transport_marker() -> &'static str {
    "native-h2-grpc-reflection-transport"
}

/// canonical reflection service paths: v1 is tried first, v1alpha is the fallback on UNIMPLEMENTED.
const REFLECTION_VERSIONS: &[&str] = &["v1", "v1alpha"];

/// The `:path` of each reflection call, in the order they are tried (`v1`, then `v1alpha`), so the
/// door can judge every address the transport may use before it connects.
pub fn reflection_paths() -> impl Iterator<Item = String> {
    REFLECTION_VERSIONS
        .iter()
        .map(|version| format!("/grpc.reflection.{version}.ServerReflection/ServerReflectionInfo"))
}

/// gRPC UNIMPLEMENTED — the v1 → v1alpha fallback trigger.
const GRPC_STATUS_UNIMPLEMENTED: i64 = 12;

/// Maximum native-h2 reflection response bytes accumulated before the drain aborts with a bounded
/// error (MED-01, SEC-EXHAUSTION). Mirrors `src/detect/harness.rs::MAX_INJECTION_BODY_BYTES`
/// (10 MiB) — that constant is private to `harness.rs`, so the equivalent cap is redefined here at
/// the SECOND physical egress socket. Without it a hostile/compromised reflection endpoint (the
/// untrusted party a DAST tool is pointed at) can stream unbounded DATA frames and OOM the scan.
const MAX_REFLECT_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

/// Whole-round-trip timeout for ONE reflection recon (connect + TLS + h2 handshake + request +
/// response drain + trailers) (MED-01). The walled second socket inherits NONE of reqwest's
/// `.timeout(30s)` (`src/detect/harness.rs`), so it MUST bound its own round-trip or a slow-loris
/// trickle hangs the scan indefinitely. Mirrors the 30s the reqwest doors use.
const REFLECT_ROUND_TRIP_TIMEOUT: Duration = Duration::from_secs(30);

/// Frame a raw protobuf message as a native gRPC length-delimited message: `[compressed:u8=0][len:BE
/// u32][protobuf]` — a single DATA frame (NOT base64; that is the grpc-web-text delta). Panic-free.
fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + msg.len());
    f.push(0x00); // uncompressed
    f.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    f.extend_from_slice(msg);
    f
}

/// Strip the 5-byte gRPC length prefix, returning the message body. `None` if malformed / truncated.
/// Bounds-checked, panic-free.
fn grpc_unframe(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 5 || buf[0] != 0x00 {
        return None;
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    buf.get(5..5usize.checked_add(len)?).map(|s| s.to_vec())
}

/// Read a `grpc-status` (decimal `i64`) from a header map, if present + parseable.
fn grpc_status_of(headers: &http::HeaderMap) -> Option<i64> {
    headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
}

/// Perform the production native-h2 reflection recon against `authority` for `service`, building the
/// TLS config from the shared `fetch::rustls_config()` (ring provider + bundled webpki roots) with
/// ALPN `h2`. Connects ONLY to the gate-approved `authority` (the door derives it from the gate-1
/// scope-checked origin; NO redirect / alt-svc following). Returns the decoded
/// [`ServerReflectionResponse`] (a NON-transport type) or an error on connect/TLS/h2 failure
/// (→ honest `Degraded` at the caller). `authority` MUST be an origin URL (`scheme://host[:port]`).
pub async fn reflect(
    authority: &url::Url,
    service: &str,
    limiter: &crate::ratelimit::HostRateLimiter,
) -> anyhow::Result<ServerReflectionResponse> {
    let mut cfg = crate::fetch::rustls_config()?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    reflect_with_config(authority, service, cfg, limiter).await
}

/// The core recon with an EXPLICIT rustls `ClientConfig` (the seam the net-free loopback fixture uses
/// to inject an accept-any-cert verifier; production goes through [`reflect`], which builds the config
/// from webpki roots). Runs the v1 → v1alpha fallback: try `grpc.reflection.v1`, and on a
/// trailers-only `grpc-status = 12 (UNIMPLEMENTED)` retry `grpc.reflection.v1alpha`. Returns the first
/// response that is NOT UNIMPLEMENTED (with descriptors, a service list, or an honest error); if both
/// packages answer UNIMPLEMENTED, returns an empty response (honest `Degraded`, never fabricated).
pub async fn reflect_with_config(
    authority: &url::Url,
    service: &str,
    client_cfg: rustls::ClientConfig,
    limiter: &crate::ratelimit::HostRateLimiter,
) -> anyhow::Result<ServerReflectionResponse> {
    let cfg = Arc::new(client_cfg);
    let mut last = ServerReflectionResponse::default();
    for (attempt, path) in reflection_paths().enumerate() {
        // The door waited for the limiter before the first connection; every further connection (the
        // `v1alpha` fallback) is another request on the same address and waits for its own slot.
        if attempt > 0 {
            limiter.wait(&crate::scope::authority(authority).unwrap_or_default()).await;
        }
        let (status, resp) = reflect_once(authority, &path, service, cfg.clone()).await?;
        // UNIMPLEMENTED (v1 absent) ⇒ fall back to v1alpha; anything else is the honest final answer.
        if status == GRPC_STATUS_UNIMPLEMENTED
            && resp.file_descriptor_protos.is_empty()
            && resp.services.is_empty()
        {
            last = resp;
            continue;
        }
        return Ok(resp);
    }
    Ok(last)
}

/// Timeout wrapper (MED-01): bounds the WHOLE round-trip (connect + TLS + handshake + request +
/// drain + trailers) so a slow/hostile endpoint cannot hang the scan. On elapse returns an honest
/// bounded error (NOT a panic / never `.unwrap()` on the hostile path).
async fn reflect_once(
    authority: &url::Url,
    path: &str,
    service: &str,
    cfg: Arc<rustls::ClientConfig>,
) -> anyhow::Result<(i64, ServerReflectionResponse)> {
    match tokio::time::timeout(
        REFLECT_ROUND_TRIP_TIMEOUT,
        reflect_once_inner(authority, path, service, cfg),
    )
    .await
    {
        Ok(result) => result,
        Err(_elapsed) => Err(anyhow::anyhow!(
            "h2-reflect round-trip timed out after {}s (slow/hostile reflection endpoint)",
            REFLECT_ROUND_TRIP_TIMEOUT.as_secs()
        )),
    }
}

/// ONE single-request-then-half-close `ServerReflectionInfo` round-trip against `path`. Connects a
/// fresh TLS(ALPN `h2`) socket to `authority`, opens the stream WITHOUT end-of-stream, sends EXACTLY
/// one 5-byte-prefixed `ServerReflectionRequest` DATA frame with `end_of_stream = true` (the
/// half-close), drains the response DATA (capped, see [`MAX_REFLECT_RESPONSE_BYTES`]), reads the
/// trailers-only `grpc-status`, and decodes the reply with the reused v17 codec. Returns
/// `(grpc_status, decoded_response)`. Read-only, single fixed-path request, no second RPC.
async fn reflect_once_inner(
    authority: &url::Url,
    path: &str,
    service: &str,
    cfg: Arc<rustls::ClientConfig>,
) -> anyhow::Result<(i64, ServerReflectionResponse)> {
    let host = authority
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("h2-reflect authority has no host: {authority}"))?
        .to_string();
    let port = authority.port_or_known_default().unwrap_or(443);

    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())?;
    let tls = connector.connect(server_name, tcp).await?;

    let (send_req, connection) = h2::client::handshake(tls).await?;
    // Drive the connection on its own task; drop closes it (no second RPC is issued).
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut send_req = send_req.ready().await?;

    // FIXED reflection path (v1/v1alpha template) — never an operator-chosen path.
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{host}:{port}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .body(())?;
    // Open WITHOUT end_of_stream; the single DATA frame below carries the half-close.
    let (response_fut, mut send_stream) = send_req.send_request(request, false)?;

    let payload =
        encode_server_reflection_request_bytes(&ReflectionQuery::FileContainingSymbol(service));
    // The ONE reflection frame + half-close (end_of_stream = true). No further stream writes.
    send_stream.send_data(Bytes::from(grpc_frame(&payload)), true)?;

    let response = response_fut.await?;
    let (head, mut recv) = response.into_parts();
    let header_status = grpc_status_of(&head.headers);

    let mut buf = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        // MED-01: only replenish the flow-control window up to the bytes we are still willing to
        // accept — never invite more than the remaining cap. When a chunk would push us past the
        // cap, abort with an honest bounded error (NOT a panic) WITHOUT releasing capacity, so the
        // peer is back-pressured instead of encouraged to stream more.
        let remaining = MAX_REFLECT_RESPONSE_BYTES.saturating_sub(buf.len());
        if chunk.len() > remaining {
            return Err(anyhow::anyhow!(
                "h2-reflect response exceeded {MAX_REFLECT_RESPONSE_BYTES}-byte cap \
                 (hostile/oversized reflection endpoint)"
            ));
        }
        let _ = recv.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);
    }
    let trailers = recv.trailers().await?;
    let status = trailers
        .as_ref()
        .and_then(grpc_status_of)
        .or(header_status)
        .unwrap_or(0);

    let resp = grpc_unframe(&buf)
        .and_then(|msg| decode_server_reflection_response(&msg))
        .unwrap_or_default();
    Ok((status, resp))
}

// ── Negative control (test-bypass feature only) ───────────────────────────────

/// NEGATIVE CONTROL — exists only to prove the `no_smuggle` companion clause for this file in
/// `tests/h2desync_no_smuggle.rs` fires on a planted abuse primitive. Compiled only under
/// `--features test-bypass`. Plants the four banned abuse categories (arbitrary-path / request-body
/// stream / second-RPC / client-sent trailers) so the scan counts them ONLY under `test-bypass`.
#[cfg(feature = "test-bypass")]
pub fn _h2grpc_abuse_control() -> &'static str {
    let _arbitrary_path = "arbitrary_path=/operator/chosen";
    let _body = "request_body(streamed_beyond_one_reflection_frame)";
    let _second = "second_rpc(reuse_walled_connection)";
    let _trailers = "send_trailers(after_half_close)";
    "h2grpc-abuse-control"
}
