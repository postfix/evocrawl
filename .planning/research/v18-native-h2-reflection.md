# v18.0 Leg 1 — Native-HTTP/2 gRPC Server-Reflection Feasibility

Scope: can a pure-Rust static-musl binary carry native-HTTP/2 gRPC **server-reflection**
(`grpc.reflection.v1.ServerReflection/ServerReflectionInfo`) to reach spec-compliant grpc-web
deployments (Envoy grpc_web filter / grpcwebproxy / traefik) that v17's grpc-web-**text** reflection
path (`Degraded` by construction) could not — without `tonic`/`prost-build`/`protoc` and without
breaking the single-static-musl / one-chokepoint / no_smuggle invariants.

**Verdict up front: `FEASIBLE-BUT-COSTLY`.** The protocol shape is small and the crate recipe is
tonic-free and real, but the honest reach delta over grpc-web-text is *narrower than it looks* and
the invariant cost (a second physical h2 egress socket outside the reqwest chokepoint) is
structural, not cosmetic. Honest fallback ceiling: keep the three fronted deployments `Degraded` and
ship native-h2 reflection only against **native-h2-exposed** origins as a distinct `DiscoveryOnly`/
`Supported` runtime axis. Do NOT fake reach against a pure grpc-web-only proxy — it isn't there.

---

## 1. The ServerReflection protocol shape (HIGH — source-verified)

Canonical proto (`grpc.reflection.v1`, verbatim from grpc/grpc master):

```proto
service ServerReflection {
  rpc ServerReflectionInfo(stream ServerReflectionRequest)
      returns (stream ServerReflectionResponse);   // BIDI-STREAMING
}
message ServerReflectionRequest {
  string host = 1;
  oneof message_request {
    string file_by_filename        = 3;   // (tag 0x1A)
    string file_containing_symbol  = 4;   // (tag 0x22)
    ExtensionRequest file_containing_extension = 5;
    string all_extension_numbers_of_type       = 6;
    string list_services           = 7;   // (tag 0x3A)
  }
}
message ServerReflectionResponse {
  string valid_host = 1;
  ServerReflectionRequest original_request = 2;
  oneof message_response {
    FileDescriptorResponse  file_descriptor_response = 4;  // repeated bytes file_descriptor_proto=1
    ExtensionNumberResponse all_extension_numbers_response = 5;
    ListServiceResponse     list_services_response = 6;
    ErrorResponse           error_response = 7;
  }
}
```

**v1 vs v1alpha:** identical wire shape; only the package path differs
(`grpc.reflection.v1.ServerReflection` vs `grpc.reflection.v1alpha.ServerReflection`). Recon MUST try
v1 first and fall back to v1alpha on `grpc-status = 12 (UNIMPLEMENTED)` — v17 already implements this
fallback for the grpc-web path (`grpcweb_reflect_recon.rs` SC1). Older servers (pre-2023 grpc-go,
many Java) expose *only* v1alpha.

**DAST recon needs exactly three request variants:** `list_services: "*"` (enumerate the service
surface), `file_containing_symbol: <pkg.Service>` (pull the FileDescriptorProto set for a service),
and optionally `file_by_filename`. The reply carries `ListServiceResponse.service[].name` and
`FileDescriptorResponse.file_descriptor_proto[]` (opaque `FileDescriptorProto` wire bytes → decoded
by `prost-reflect`'s `DescriptorPool`).

**Single-request-then-read works — true bidi is NOT required (HIGH).** Although the RPC is *declared*
bidi-streaming, a recon client sends exactly one `ServerReflectionRequest`, **half-closes its send
side** (`END_STREAM` on the request DATA frame), and drains the response stream. HTTP/2's
half-closed(local) state is legal and every conformant reflection server answers the single request
and then closes with trailers-only `grpc-status`. This is precisely the half-close a browser fetch
*cannot* express, which is why grpc-web can't do it (see §2). The v17 reflection **message codec is
already hand-rolled and reusable byte-for-byte** — only the transport changes:

- `encode_server_reflection_request_bytes(&ReflectionQuery)` → raw protobuf (src/protocol/grpcweb_reflect.rs:118)
- `decode_server_reflection_response(&[u8])` → `ServerReflectionResponse` (bounds-checked, panic-free, skip-unknown; :224)

Native-h2 reuses these unchanged; it swaps the grpc-web-text base64 frame wrapper for the plain
5-byte gRPC length prefix (`[compressed:u8=0][len:BE u32][protobuf]`) — one data frame + `END_STREAM`.

---

## 2. Transport reachability crux — WHEN does native-h2 add reach? (the decisive question)

**Why grpc-web-text fails on the fronted deployments (HIGH — spec-verified):** `PROTOCOL-WEB.md`
lists **"Bidi-streaming, with flow-control"** as explicitly *unsupported* ("Pending on whatwg
fetch/streams"). `ServerReflectionInfo` is bidi-streaming, so a spec-compliant grpc-web bridge
(Envoy grpc_web filter, grpcwebproxy, traefik) cannot invoke it — the client can't stream a request
and half-close mid-stream over the grpc-web framing. v17's tests encode exactly this: the fronted
fixtures return `grpc-status 12` / "bidi reflection not invocable" and stay `Degraded` by
construction (`grpcweb_reflect_recon.rs:8-16, 282-286`).

**Does the ORIGIN native-h2 server stay externally reachable? — deployment-dependent (mixed
confidence):**

| Front | Native `application/grpc` over h2 reachable at the *same public endpoint*? | Confidence |
|---|---|---|
| **Envoy `grpc_web` filter** | **Usually YES.** The filter is a *content-type-gated bridge* — it activates only on `application/grpc-web[-text]` and transcodes those to `application/grpc` upstream (envoyproxy.io grpc_web_filter doc; PROTOCOL-WEB.md "easy for a proxy to translate"). A request arriving as native `application/grpc` over h2 on the same HCM listener is **not** intercepted by the filter and is routed to the same gRPC upstream cluster (which is already h2, required for grpc). So the very endpoint that serves grpc-web *also* serves native-h2 grpc → reflection reachable. | INFERENCE (filter semantics + HCM routing; not a single doc line) |
| **traefik** | **Often YES.** traefik's grpc-web middleware wraps an h2c/h2 gRPC router; the underlying router forwards native `application/grpc` to the same backend. | INFERENCE |
| **grpcwebproxy (Improbable)** | **Often NO.** A *dedicated* proxy whose listener speaks grpc-web only and dials the backend as a client; it does not generally forward inbound native `application/grpc` on its grpc-web port. The origin h2 grpc server sits on a separate internal address not externally routable. | INFERENCE |

**Reachability verdict (the honest reach delta):** Native-h2 reflection adds *real* reach **exactly
when the public endpoint speaks native HTTP/2 `application/grpc` (pass-through) AND the origin has
the reflection service registered** — i.e. the **Envoy-grpc_web-filter and traefik pass-through
cases**, where v17's grpc-web-text path was blocked *only* by the bidi limitation, not by
reachability. Against a **dedicated grpcwebproxy** listener that exposes grpc-web *only*, the origin
h2 server is not externally reachable and native-h2 adds **no reach** — the correct status stays
`Degraded`/`Unavailable`. The reach is therefore **partial**: leg 1 recovers the two pass-through
fronts and the "native-h2 grpc directly exposed, no proxy" case, but must NOT claim the
grpc-web-only-proxy case. This is `INFERENCE` at the deployment level — the spike MUST validate it
against a real Envoy grpc_web fixture (does the same listener answer native `application/grpc` over
h2?) before promoting any status; if the invariant/reach cost is unacceptable it ships honest
`Degraded` (proven, not faked), which is an acceptable outcome.

---

## 3. Tonic-free crate recipe with confirmed `h2 0.4` API (HIGH — docs.rs-verified)

**`tonic` is avoidable.** `tonic` exists to give codegen + a hyper/tower service stack; for a
*single client-initiated* reflection RPC we need only: raw h2 client + hand framing + the existing
prost-reflect decode. No server, no tower, no codegen, no second TLS stack (tonic pulls
hyper+its-own; BANNED).

**Confirmed `h2 0.4.15` client surface** (docs.rs/h2/latest/h2/client):

```rust
// handshake over an established (TLS) stream:
fn handshake<T>(io: T) -> Result<(SendRequest<Bytes>, Connection<T, Bytes>), h2::Error>
// drive the connection on a task:  tokio::spawn(async move { connection.await });
// SendRequest::ready().await -> ReadySendRequest, then:
fn send_request(&mut self, request: http::Request<()>, end_of_stream: bool)
    -> Result<(ResponseFuture, SendStream<Bytes>), h2::Error>
// half-close after the single framed message:
SendStream::send_data(&mut self, data: Bytes, end_of_stream: bool) -> Result<(), h2::Error>
// response: let (head, mut body) = response_future.await?.into_parts();
//           while let Some(chunk) = body.data().await { ... release_capacity(len) }
//           let trailers = body.trailers().await?;   // grpc-status / grpc-message
```

**Flow for reflection (single-request-then-read):**
1. TCP connect → rustls(ring) TLS with ALPN `h2` (§4) → `client::handshake(tls_stream)`.
2. spawn `connection` future (drives the socket).
3. Build `http::Request` with `:method = POST`, `:path =
   /grpc.reflection.v1.ServerReflection/ServerReflectionInfo`, `content-type: application/grpc`,
   `te: trailers`, `grpc-accept-encoding: identity`; `send_request(req, /*end_of_stream=*/false)`.
4. `SendStream::send_data(framed_request, /*end_of_stream=*/true)` — one 5-byte-prefixed message +
   half-close (this is the half-close grpc-web can't do).
5. Await response head, drain `body.data()` (response messages), read `body.trailers()`
   (trailers-only `grpc-status`). Decode with the existing hand-rolled
   `decode_server_reflection_response`; `FileDescriptorProto` bytes → `prost_reflect::DescriptorPool`
   (already vendored 0.16.5, used by v17).

`prost`/`prost-reflect` do message decode only (already in the `proto-grpcweb-reflect` graph);
the reflection request/response codec is hand-rolled bytes (no derive) so no new prost usage.
**`h2 0.4` is currently a DEV-dependency only** (Cargo.toml:313) — promoting it to an `optional`
direct dep under a new `proto-h2-reflect` feature adds a **direct dep declaration** but **zero new
compiled crate** to any `-e no-dev` graph (h2 already resolves transitively via `reqwest/http2` in
the `h2probe` graph; the default graph is untouched because the feature is off). This mirrors the
v16 honesty note (Cargo.toml:280-282) and must be stated, not hidden.

**Banned-class check:** `h2`, `tokio`, `futures`, `bytes`, `rustls`+`ring`, `prost`/`prost-reflect`
are all pure-Rust / static-musl-safe and already vendored. No `tonic`, no `hyper` second stack, no
`aws-lc`, no `*-sys`, no build.rs proto compilation. CLEAN.

---

## 4. ALPN / TLS (HIGH — source-verified)

Native gRPC over TLS **requires the `h2` ALPN protocol id** (PROTOCOL-HTTP2 mandates HTTP/2; TLS
deployments negotiate it via ALPN `h2`). The repo already proves rustls+ring can offer it:
`src/fetch.rs:37` sets `tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()]` — **already
cfg-gated behind `h2probe`** so the default ClientHello carries no ALPN and stays byte-identical. The
v16 fixture `tests/h2probe_transport.rs:245-309` already stands up a rustls(ring, `tls12`) ALPN-`h2`
loopback and negotiates HTTP/2 with the same `ClientConfig` shape — direct evidence the
ring+rustls+`h2` ALPN path works with no aws-lc. Reuse `rustls_config()` (extend its cfg gate to the
new feature) for the native-h2 client; **h2c (cleartext) is only for the net-free test fixtures**.

---

## 5. The invariant cost & minimal-blast-radius egress shapes

**The hard wall:** `tests/h2desync_no_smuggle.rs` bans `SendStream`, `send_data(`, `send_trailers(`,
`h2::client`, `h2::server` across **ALL of `src/detect/**`** — and the one chokepoint
(`src/detect/harness.rs`) lives *inside* that tree. A native-h2 reflection client structurally needs
`h2::client` + `SendStream::send_data`, so **it cannot live under `src/detect/**` at all.** Also: the
reqwest chokepoint carries SEC-02 auth-scoping + OriginScopedJar cookie isolation
(`identity.auth_ctx.send()`); a raw h2 socket bypasses that layer.

Three ranked options:

### Option A — RECOMMENDED: transport module OUTSIDE `src/detect/**`, harness delegates (minimal blast)
New `src/transport/h2grpc.rs` (or `src/protocol/h2_reflect.rs`) holds the raw h2 client +
`SendStream` framing, gated `#[cfg(feature = "proto-h2-reflect")]`. `harness.rs` grows a new gated
read door `inject_h2_reflect(identity, url, query)` that runs the SAME gate chain as
`inject_proto_read` (scope → **skip destructive** [reflection is a read] → budget → rate) and then
**calls** `transport::h2grpc::reflect(...)`. The banned tokens live in `src/transport/**`, which the
scan does not cover; `harness.rs` contains only a function call, no banned token → **no_smuggle still
PASSES**. The gate authority stays in the one chokepoint (all sends gated in one place); only the
raw-frame codec is relocated. Cost/honesty:
  - Adds a **second physical egress socket** (h2 client, not reqwest→hyper→h2). The "ONE chokepoint"
    invariant is preserved in the *gate* sense (single gate authority) but the "one physical send
    door" is now literally two — this MUST be stated as a locked-constraint honesty delta (same class
    as v15's "zero new crate in ANY graph no longer holds"). 
  - **Extend no_smuggle** with a companion clause: assert `src/transport/h2grpc.rs` is
    reflection-only + read-only (only `:path=.../ServerReflectionInfo`, only `application/grpc`, only
    `send_data(.., end_of_stream=true)` once — no arbitrary path/body), with a `test-bypass` firing
    negative control. This keeps the "no raw h2 in detect" spirit and walls the new door to
    reflection.
  - Scope the recon to **anonymous/unauthenticated** reads → sidesteps duplicating SEC-02
    auth-attachment + cookie isolation in the raw client (reflection recon does not need creds).
    Blast radius: 1 new module + 1 gated harness door + 1 feature + no_smuggle companion clause.

### Option B — feature-gated 2nd read door inlined in `harness.rs` (COSTLY, not recommended)
Put the h2 client directly in a `#[cfg(feature=...)]` fn in `harness.rs`. This **violates
no_smuggle** (`h2::client`/`SendStream` under `src/detect/**`), forcing the ban to carve a
harness.rs exemption for these tokens — which *weakens the architectural invariant* the whole
h2desync Branch-B story rests on. Rejected: trades a load-bearing safety scan for convenience.

### Option C — honest fallback ceiling: ship `Degraded`, no native egress (LOWEST cost, LOWEST reach)
If the spike finds the invariant delta (second socket + no_smuggle amendment + SEC-02 non-coverage)
unacceptable, record a typed `gate_result: infeasible/too-costly` and keep the three fronted
deployments at `Degraded`/`Unavailable` with the bidi-limitation proof (mirrors the P91 H2DESYNC-02
Branch-B precedent exactly). This is a legitimate ship, not a gap.

---

## Feasibility verdict

**`FEASIBLE-BUT-COSTLY`.** The protocol is trivial (reuse the v17 hand-rolled codec + a 5-byte
prefix), the crate recipe is genuinely tonic-free with a docs.rs-confirmed `h2 0.4` client surface,
and ALPN-`h2` over rustls+ring is already proven in-repo. The cost is real and structural: a second
physical h2 egress outside the reqwest chokepoint, a no_smuggle companion clause, and SEC-02
auth-coverage that the raw socket does not inherit (mitigated by scoping recon to anonymous reads).

**Honest ceiling / reach delta:** native-h2 reflection recovers reach **only** for
native-`application/grpc`-pass-through fronts (Envoy grpc_web filter, traefik) and directly-exposed
h2 grpc origins — where v17 was blocked purely by the grpc-web bidi limitation. It does **not** reach
a dedicated grpc-web-only proxy (grpcwebproxy) that hides the origin; those stay honestly `Degraded`.
The reachability advantage is `INFERENCE` at the deployment level and MUST be validated by the
feasibility spike against a real Envoy grpc_web fixture before any status is lifted; if unacceptable,
Option C ships proven-`Degraded`.

**Recommended path:** Option A behind an off-by-default `proto-h2-reflect` feature, anonymous
read-only reflection, no_smuggle companion clause, default binary byte-unchanged.

---

## Sources
- gRPC reflection v1 proto — grpc/grpc `src/proto/grpc/reflection/v1/reflection.proto` (verbatim §1).
- gRPC-Web protocol — grpc/grpc `doc/PROTOCOL-WEB.md`: "Bidi-streaming ... Pending on whatwg
  fetch/streams" (the bidi limitation, §2).
- Envoy gRPC-Web filter — envoyproxy.io `configuration/http/http_filters/grpc_web_filter`:
  content-type-gated bridge to a compliant gRPC server per PROTOCOL-WEB (§2 pass-through inference).
- `h2 0.4.15` client — docs.rs/h2/latest/h2/client: `handshake`, `SendRequest::send_request(req,
  end_of_stream)`, `SendStream::send_data`, `body.trailers()` (§3).
- Repo: `src/detect/harness.rs` (chokepoint doors `inject_proto_read`), `src/protocol/grpcweb_reflect.rs`
  (reusable hand-rolled reflection codec), `src/fetch.rs:37` (ALPN cfg-gate), `tests/h2desync_no_smuggle.rs`
  (ban list), `tests/h2probe_transport.rs:245` (rustls+ring ALPN-h2 fixture), `Cargo.toml:62-63,182-192,282,313`.
