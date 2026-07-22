# v16.0 Research — Dimension: STACK / FEASIBILITY

**Owner:** R_Stack
**Question this file decides:** Can EvoCrawl's ONE gated egress client (reqwest 0.13 + `http2` feature → hyper 1.x → h2 0.4) emit the deliberately malformed / ambiguous frames that h2-desync detection oracles require? Which oracles are REAL vs must ship honest-`Degraded`/`Unavailable`?
**Verdict up front:** Enabling `http2` is CLEAN and CHEAP (adds only pure-Rust `h2`, keeps `ring`, no `aws-lc`). But the reqwest/hyper/h2 stack is **spec-compliant by construction** and **actively rejects** the connection-specific / malformed / hand-crafted framing that most desync *attacks* need. Therefore the milestone's viable oracles are the **downgrade-observable / differential / timing** class, NOT the malformed-frame-injection class. Detail + per-primitive classification below.

Confidence legend: **HIGH** = source-verified (crate source / RFC / lockfile); **MEDIUM** = inferred from source but not end-to-end executed.

---

## 1. Enabling HTTP/2 in reqwest 0.13 & the version API

**Feature declaration** (reqwest 0.13.4 `Cargo.toml.orig`, docs.rs source):
```
http2 = ["dep:h2", "hyper/http2", "hyper-util/http2", "hyper-rustls?/http2"]
default = ["default-tls", "charset", "http2", "system-proxy"]
```
`http2` is ON in reqwest's *default* features, but EvoCrawl builds `default-features = false`, so today the repo has **no** `http2` (confirmed: `grep -c '"h2"' Cargo.lock` → `0`). Enabling = add `"http2"` to the reqwest feature list (feature-gated behind an EvoCrawl cargo feature per invariant). **HIGH.**

**Negotiation model** (reqwest `src/async_impl/client.rs`):
- `enum HttpVersionPref { Http1, Http2, Http3, All }`; the ClientBuilder **default is `HttpVersionPref::All`** (client.rs:332). **HIGH.**
- With `All` + `http2` feature, ALPN advertises `["h2","http/1.1"]` (client.rs:835-844) → **TLS ALPN auto-negotiation**; the server picks. Without the `http2` feature the `"h2"` entry is `#[cfg]`-compiled out, so only `http/1.1` is offered. **HIGH.**
- `.http2_prior_knowledge()` (client.rs:1563, gated `#[cfg(feature="http2")]`) forces `HttpVersionPref::Http2` → ALPN `["h2"]` and, over cleartext, prior-knowledge h2 (no upgrade dance). **HIGH.**
- `.http1_only()` (client.rs:1549) forces `HttpVersionPref::Http1` → ALPN `["http/1.1"]`. **HIGH.**
- Per-request version hint: `RequestBuilder::version(Version)` (request.rs:389) and `Request::version_mut()` (request.rs:138) set `http::Version` on the request; effective transport is still constrained by the connection ALPN result. **HIGH.**

**What the API exposes about the negotiated version:**
- `Response::version() -> http::Version` (response.rs:62) — the authoritative post-negotiation signal (`HTTP/2.0` vs `HTTP/1.1`). **HIGH.**
- `Request::version()` (request.rs:132) reflects the requested/hint version.
- Other h2 knobs (all `#[cfg(feature="http2")]`): `http2_initial_stream_window_size`, `http2_initial_connection_window_size`, `http2_adaptive_window`, `http2_max_header_list_size`, `http2_keep_alive_interval/timeout/while_idle` (client.rs:1581-1665). These are **flow-control / keepalive tuning only — NOT frame-content control.** **HIGH.**

> **Oracle-relevant takeaway:** `Response::version()` gives a clean, honest signal for a **downgrade-differential** oracle (send the same logical request, observe whether the front-end served h2 and/or whether an h2-vs-h1 differential appears). This needs **zero** malformed frames.

---

## 2. Dependency-graph impact of enabling `http2` (banned-class audit)

`http2 = ["dep:h2", "hyper/http2", "hyper-util/http2", "hyper-rustls?/http2"]`:
- **`dep:h2`** — reqwest declares `h2 = { version = "0.4", optional = true }`. This is a **NEW crate declaration** in the graph today (`grep -c '"h2"' Cargo.lock` → `0` currently). It is **pure Rust** (HPACK + framing, no `-sys`, no C). **HIGH.**
- **`hyper/http2`**, **`hyper-util/http2`** — enable the h2 dispatch code paths already vendored in `hyper` 1.10.1 / `hyper-util` 0.1.20 (both already in the lockfile); they pull `h2` but nothing else banned. **HIGH.**
- **`hyper-rustls?/http2`** — the `?` means it only activates *if `hyper-rustls` is already enabled* (it is, transitively via reqwest `__rustls`). It just enables **h2 ALPN** in hyper-rustls; no new crate, no provider change. **HIGH.**

**`aws-lc` audit — the critical banned-class check:**
- The ONLY path to `aws-lc-rs`/`aws-lc-sys` in reqwest's graph is the `__rustls-aws-lc-rs` feature, reached via the plain `rustls` feature: `rustls = ["__rustls-aws-lc-rs", ...]`. **EvoCrawl uses `rustls-no-provider` = `["dep:rustls-platform-verifier", "__rustls"]`** — which deliberately **omits `__rustls-aws-lc-rs`.** The `http2` feature string touches **none** of the `__rustls*` / `aws-lc` features. **Enabling `http2` cannot pull `aws-lc`.** Confirmed today: `grep -c aws-lc Cargo.lock` → `0`, and the repo stays on `rustls` + `ring` (`rustls = { features=["ring",...] }`, Cargo.toml:66). **HIGH.**
- Net new crate(s) from `http2`: **`h2` (pure Rust) only** — plus whatever `h2` 0.4 itself pulls (`fnv`, `slab`, `indexmap`, `tokio-util`, `atomic-waker` — all pure-Rust, most already present transitively). **No C / no `-sys` / no OpenSSL / no native-tls / no protobuf.** static-musl-safe. **HIGH** (final proof is a `cargo tree`/`cargo build --features` + `nm` cfg-coverage gate in-phase, per the musl invariant — flagged as the phase's acceptance check).

> **Invariant compliance:** feature-gated, keeps the ring provider, adds one pure-Rust crate. This satisfies "zero new *default-graph* crates" *iff* the EvoCrawl feature that turns on reqwest `http2` is itself non-default (like `proto-ws`/`authvuln`). The default static-musl binary stays byte-unchanged. **HIGH** (design constraint, verify with `nm`/`cargo tree` gate).

---

## 3. FEASIBILITY WALL — can the stack emit malformed/ambiguous frames?

The h2 client **validates every outbound HEADERS block** and **derives pseudo-headers itself**. Evidence from `h2` v0.4.14:

### 3a. Connection-specific / TE headers — HARD REJECT
`src/proto/streams/send.rs:81-97`, `check_headers`, run on **every** `send_headers` (and `send_push_promise`):
```rust
fn check_headers(fields: &http::HeaderMap) -> Result<(), UserError> {
    // 8.1.2.2. Connection-Specific Header Fields
    if fields.contains_key(http::header::CONNECTION)
        || fields.contains_key(http::header::TRANSFER_ENCODING)
        || fields.contains_key(http::header::UPGRADE)
        || fields.contains_key("keep-alive")
        || fields.contains_key("proxy-connection")
    { return Err(UserError::MalformedHeaders); }
    else if let Some(te) = fields.get(http::header::TE) {
        if te != "trailers" { return Err(UserError::MalformedHeaders); }
    }
    Ok(())
}
```
→ **`Transfer-Encoding`, `Connection`, `Upgrade`, `Keep-Alive`, `Proxy-Connection`, and any `TE` ≠ `trailers` are rejected before the frame is queued.** This walls off **H2.TE** and connection-header smuggling at the source. **HIGH.**

### 3b. Pseudo-headers — DERIVED, not injectable
`src/client.rs:1604-1660` `convert_send_message`: pseudo-headers are built by `Pseudo::request(method, uri, protocol)` from the `http::Request`'s method + URI. There is **no API to add `:path`/`:method`/`:authority`/`:scheme` as regular headers** — `http::HeaderName` rejects a name beginning with `:`. So **no duplicate `:path`, no arbitrary `:method`, no injected pseudo-headers.** **HIGH.**

### 3c. CR/LF / control chars / colons in header name-value — REJECTED UPSTREAM
The `http` crate's `HeaderName::from_*` / `HeaderValue::from_bytes` reject CR, LF, NUL, and structurally-invalid names *before* h2 ever sees them. reqwest/hyper never hand raw bytes to the codec. → **No header-value CRLF/colon smuggling.** **HIGH.**

### 3d. Content-Length disagreeing with DATA (H2.CL) — codec permits, but reqwest surface does NOT
- h2 does **NOT** validate CL-vs-DATA on the **send** path. Content-length tracking (`ContentLength::Remaining`, `dec_content_length`, `ensure_content_length_zero`) lives entirely on the **receive** side (`src/proto/streams/recv.rs:175-198`, `stream.rs:338-357`). So the *codec* wouldn't stop a mismatch. **HIGH.**
- **But the reqwest public API gives no way to set a `content-length` header that contradicts a fixed body.** reqwest derives length from the `Body` you hand it and hyper streams exactly those bytes over h2 `SendStream`. Producing a CL/DATA mismatch would require driving `h2::SendStream` directly (writing a short/long DATA payload against a manually-set CL) — i.e. bypassing reqwest/hyper = a **raw h2 codec = a second egress stack = banned.** → **H2.CL is NOT reachable through the one gated client.** **MEDIUM-HIGH** (codec fact HIGH; "no reqwest surface" MEDIUM-HIGH — no `RequestBuilder` method exposes independent CL vs body).

### 3e. Hand-crafted CONTINUATION frames (CONTINUATION-flood) — NOT achievable
h2 fragments a header block into CONTINUATION frames **internally**, only when the encoded block exceeds `max_frame_size`. There is **no public API to emit arbitrary/empty CONTINUATION frames or control the fragmentation.** Reproducing a CONTINUATION-flood (many CONTINUATION frames with no END_HEADERS) requires the **raw codec = banned.** **HIGH** (absence of API).

### 3f. RST_STREAM flood (rapid-reset, CVE-2023-44487) — only crude, indirect, and it's an *attack*
- reqwest emits `RST_STREAM` when a request future/stream is dropped/cancelled; there is **no direct RST_STREAM API.** You could approximate a rapid-reset by opening then immediately dropping many requests, but you **cannot precisely control** the HEADERS→RST_STREAM interleave or the framing rate at the reqwest layer. **MEDIUM.**
- More importantly this is a **DoS attack**, not a safe detection oracle. Under EvoCrawl's safe-by-construction + destructive-gate invariants, actually flooding a target is out of scope; a *detection* signal (e.g. does the server enforce SETTINGS_MAX_CONCURRENT_STREAMS / respond to a single open+reset probe) is at best `DiscoveryOnly`/`Degraded`. **MEDIUM.**

### Per-primitive classification

| Desych primitive | Through reqwest `http2`? | Basis |
|---|---|---|
| **H2.TE** (Transfer-Encoding in h2) | **NOT achievable** — needs raw codec (banned) | h2 `check_headers` reject (send.rs:81) **HIGH** |
| Connection/Upgrade/Keep-Alive header smuggling | **NOT achievable** | same reject **HIGH** |
| **H2.CL** (CL ≠ DATA length) | **NOT achievable via reqwest surface** (codec would allow, API won't) | recv-only CL check; no reqwest CL-override API **MEDIUM-HIGH** |
| Pseudo-header smuggling (dup `:path`, bogus `:method`) | **NOT achievable** | pseudo derived in `convert_send_message` **HIGH** |
| CRLF / header-value injection | **NOT achievable** | `http` crate rejects **HIGH** |
| **CONTINUATION-flood** (hand-crafted CONTINUATION frames) | **NOT achievable** — needs raw codec (banned) | no fragmentation API **HIGH** |
| **Rapid-reset / RST_STREAM flood** | **Partial & unsafe** — crude drop-based approximation only; DoS not a safe oracle | no direct RST API **MEDIUM** |
| **h2→h1 downgrade OBSERVABILITY** (differential/timing, no malformed frames) | **ACHIEVABLE** | `Response::version()`, dual-transport differential **HIGH** |

---

## 4. Is there ANY pure-Rust in-invariant path to raw framing? — Honest verdict

The `h2` crate *does* expose a lower-level API (`client::handshake` → `SendRequest`/`SendStream`, `Connection::poll`) — and this is exactly what hyper uses internally. But **using `h2` directly means constructing and driving a second HTTP/2 connection outside `reqwest`/`Harness`** — a **second egress client**, which violates EvoCrawl's HARD invariant (ONE gated send chokepoint at `src/detect/harness.rs`; v14 rejected HTTP/2 last-byte-sync races for exactly this reason). Even the h2 low-level API still runs `check_headers` on every `send_headers`, so it *also* won't emit H2.TE/connection headers without patching the crate. **There is no in-invariant, pure-Rust way to emit malformed h2 frames through the one gated client. Verdict: raw-frame desync oracles are INFEASIBLE under the current invariants. HIGH.**

---

## 5. Consequence for the v16 oracle suite (feasibility summary for the architect)

- **ENABLE `http2` on the gated client — cheap, clean, correct.** Adds pure-Rust `h2`, keeps `ring`, no `aws-lc`, feature-gated, default binary byte-unchanged. This unlocks the *observability* class. **HIGH.**
- **REAL oracles (Supported / DiscoveryOnly):** h2↔h1 **downgrade-differential** and **timing** detection built purely on `Response::version()` + differential/self-referential canary probes through `Harness` — **no malformed frames, safe-by-construction, destructive-gated.** This is the honest core of the milestone.
- **HONEST `Degraded`/`Unavailable` (§9.3 lattice):**
  - **H2.TE** → `Unavailable` (h2 `check_headers` reject; raw codec banned).
  - **H2.CL** → `Unavailable`/`Degraded` (no reqwest CL-override surface; raw codec banned).
  - **CONTINUATION-flood** → `Unavailable` (no framing API; raw codec banned).
  - **Rapid-reset** → `Degraded`/`DiscoveryOnly` at best (crude, and DoS-shaped — conflicts with safe-by-construction; a *single* open+reset capability probe is the most that's honest).
- **The milestone MUST reshape** away from "inject malformed h2 frames" toward "observe h2/h1 downgrade divergence." Any plan asserting H2.TE/H2.CL/CONTINUATION *injection* through the one client is infeasible and should be recorded as such with the source citations above.

---

## Sources (all verbatim-cited above)
- reqwest 0.13.4 `Cargo.toml.orig` — feature graph (`http2`, `rustls`, `rustls-no-provider`, `__rustls-aws-lc-rs`), `h2 = "0.4" optional`. https://docs.rs/crate/reqwest/0.13.4/source/Cargo.toml.orig
- reqwest 0.13.4 `src/async_impl/client.rs` — `HttpVersionPref` default `All` (:332), ALPN mapping (:530-541, :824-844), `http1_only` (:1549), `http2_prior_knowledge` (:1563), h2 tuning knobs (:1581-1665).
- reqwest 0.13.4 `src/async_impl/{request.rs,response.rs}` — `version`/`version_mut` (request.rs:132/138/389), `Response::version` (response.rs:62).
- h2 v0.4.14 `src/proto/streams/send.rs:81-97` — `check_headers` connection-specific/TE reject.
- h2 v0.4.14 `src/client.rs:1604-1660` — `convert_send_message` / `Pseudo::request` pseudo-header derivation.
- h2 v0.4.14 `src/proto/streams/recv.rs:175-198`, `stream.rs:338-357` — content-length validation is RECEIVE-only.
- EvoCrawl `Cargo.toml:58,66` — reqwest `rustls-no-provider` + `rustls`/`ring`; `Cargo.lock` — reqwest 0.13.4, hyper 1.10.1, `grep -c '"h2"'`/`grep -c aws-lc` → `0`.
- RFC 9113 §8.2.2 (HTTP/2) — connection-specific header fields prohibition (basis h2 enforces).
- PortSwigger / J. Kettle "HTTP/2: The Sequel is Always Worse" — H2.CL / H2.TE / downgrade taxonomy (technique framing; feasibility verified against source, not recalled).
