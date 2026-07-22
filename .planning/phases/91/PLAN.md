---
phase: 91
title: HTTP/2 transport enablement + feasibility resolution — executable plan
requirements: [H2-01, H2-02, BUILD-31, H2DESYNC-02]
---

# Phase 91 — executable PLAN (grounded against HEAD `6d64ec0`)

## Grounding corrections vs the roadmap anchors
- `HarnessResult` construction is NOT a single site: `harness.rs` has **6** construction sites
  (`inject_as_gated` @482, `submit_form_multi` @906, `submit_multipart` @1007, `replay_as` @1081,
  `replay_as_metered` @1149, `observe` @1202) + **1** test literal in `idor.rs` @1694. A gated
  `version` field must be threaded through ALL of them (each has a `response` in scope right before
  `read_capped_body`). Confirmed by grep.
- `candidate.rs` is NOT touched in P91 (its version-hint belongs to the oracle phase). BUILD-31's
  "files it touches" is the milestone-wide set; P91 touches only `fetch.rs` + `harness.rs` (+
  `Cargo.toml`, scripts, tests).
- `tokio-rustls` 0.26.4 is ALREADY resolved in the default `-e no-dev` graph (transitive via
  reqwest) — adding it as a **dev-dependency** for the TLS fixture adds ZERO crate to any `-e no-dev`
  graph. `h2` is NOT yet in the lock; it enters ONLY via `reqwest/http2` (h2probe graph) — the test
  fixture needs it directly, so `h2` is added as a **dev-dependency** (also `-e no-dev`-invisible).
- reqwest 0.13.4 APIs verified present: `ClientBuilder::{http1_only@1549, http2_prior_knowledge@1563,
  use_preconfigured_tls@2222}`, `Response::version@62` (→ `http::Version`).

## Build sequence

### Step 1 — Cargo.toml (H2-01 / BUILD-31)
- Add after `race = ["inject"]` (line 250):
  `h2probe = ["inject", "reqwest/http2"]` with the byte-unchanged rationale comment. Pulls the
  crate-free `inject` umbrella (§9.3 machinery is `inject`-gated — BLOCKER-1) + reqwest's pure-Rust
  `http2` (adds `h2 0.4`, keeps ring, NO aws-lc via `rustls-no-provider`+ring).
- Add dev-deps after `tokio-tungstenite` (line 273): `h2 = "0.4"` (h2c fixture server) and
  `tokio-rustls = { version = "0.26", default-features = false, features = ["ring","tls12"] }`
  (ALPN-over-TLS fixture). Both `-e no-dev`-invisible.

### Step 2 — `fetch.rs::rustls_config()` ALPN (H2-01, gated)
- Insert, gated `#[cfg(feature = "h2probe")]`, before `Ok(tls)` (line 27), a `tls.alpn_protocols =
  vec![b"h2".to_vec(), b"http/1.1".to_vec()];`. `tls` becomes `mut` only under the gate — use a
  gated shadow (`#[cfg] let mut tls = tls;`) so the default build has ZERO changed lines (the nm +
  no-source-diff guards enforce this).
- Add gated `build_h2_client()` + `build_h1_pinned_client()` helpers (the version-pinned PAIR) on
  the shared `rustls_config`. h2 client = ALPN default; h1 client = `.http1_only()` (a per-request
  `.version()` does NOT downgrade a pooled h2 connection — MAJOR-2). Both `redirect(none)`.

### Step 3 — `harness.rs` version seam (H2-02, gated)
- `HarnessResult` (@216): add `#[cfg(feature = "h2probe")] pub version: String,` (owned, wire-stable).
- At each of the 6 construction sites: before `let body = read_capped_body(response).await;` add
  `#[cfg(feature = "h2probe")] let version = format!("{:?}", response.version());` and add
  `#[cfg(feature = "h2probe")] version,` to the struct literal. `Version` Debug → `"HTTP/2.0"` /
  `"HTTP/1.1"` — honest readback of what ACTUALLY negotiated.
- `idor.rs` @1694 test literal: add `#[cfg(feature = "h2probe")] version: "HTTP/1.1".to_string(),`.
- `Identity::anonymous_with_client(client)` gated constructor (AuthScope::none, no creds) so a
  version-pinned PAIR client routes through the EXISTING `inject_as_gated` (no new door).

### Step 4 — scripts/banned-dep-gate.sh (BUILD-31)
- Add a NEW `h2probe` clause: `cargo tree --features h2probe -e no-dev` PERMITS `h2`, bans
  `aws-lc*`/`native-tls`/openssl/`*-sys`/`tonic`/`prost`/`protoc` (a dedicated
  `H2PROBE_EXTRA_BANNED` regex — NOT `RACE_EXTRA_BANNED`, which forbids h2; the race ban is
  untouched). Add an inverse **firing control** (passes h2-present/aws-lc-absent, fails if
  `aws-lc-sys` appears) + a positive membership check (grep `aws-lc|-sys` == empty; `h2` present).

### Step 5 — tests (net-free; all gated `#![cfg(feature = "h2probe")]` except the cfg-coverage + banned gates)
- `tests/h2probe_transport.rs`: (a) h2c prior-knowledge loopback (h2 dev-dep server) → h2 client
  reads `HTTP/2.0`, h1-pinned reads `HTTP/1.1`, BOTH via `Harness::inject_as` → `inject_as_gated`;
  (b) ALPN-over-TLS negotiation via a tokio-rustls+ring self-signed fixture → h2 client negotiates
  `HTTP/2.0` (or `#[ignore]` CI/manual with caveat if wiring is impractical).
- `tests/h2probe_feasibility.rs`: (i) WALL PROOF — a CL+TE contradiction is rejected/normalized by
  h2 (permanent H2DESYNC-04 negative control); (ii) self-canary observability — a `HTTP/1.1…\r\n`
  body echoes back as ordinary body bytes but framing stays canonical h2 (no request-line
  reinterpretation reachable).
- `tests/h2probe_cfg_coverage.rs` (UNGATED, runs on default `cargo test`): nm cfg-coverage
  (default rlib has none of the h2probe markers; `--features h2probe` has all) + cargo-tree default
  sha == `a7753795…` + no-always-compiled-source-diff guard over `fetch.rs`/`harness.rs`. Mirrors
  `tests/race_cfg_coverage.rs`; the strip handles `,`-terminated gated struct fields.
- `tests/banned_dep_gate.rs`: a `build31_h2probe_graph…` test (permits h2, bans the class) + a
  positive-membership/firing assertion, mirroring build25/build29.

### Step 6 — gates + verify + commit
- `cargo tree -e no-dev | sha256sum` == `a7753795…`; `cargo build`; `cargo build --features h2probe`;
  `cargo test --features h2probe`; the cfg-coverage + banned-dep tests on default; clippy baseline.
- Author SUMMARY.md (gate evidence + `gate_result` yaml) + VERIFICATION.md.
- `git add -A` EXCEPT `.smtc/memories/*`; commit
  `feat(h2probe): phase 91 — HTTP/2 transport enablement + feasibility verdict`.

## Feasibility hypothesis (to be CONFIRMED empirically, not assumed)
The research wall (h2 `check_headers` hard-rejects `transfer-encoding`/connection-specific headers;
`http` rejects CRLF; pseudo-headers derived from `Request`; content-length derived from body) implies
the client cannot transmit caller-influenced request-framing ambiguity ⇒ EXPECTED verdict
`infeasible` ⇒ P93 renders `Unavailable`. The self-canary can be planted as body bytes and observed,
but that proves only byte-echo, not a genuine smuggle primitive. **Report the truth the test shows.**
