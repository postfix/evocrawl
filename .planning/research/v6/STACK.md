# v6.0 STACK — protocol-adapter crate selection (pure-Rust / rustls-ring / musl-static)

_Author: architect (synthesized from StackResearch/librarian). Versions verified against crates.io 2026-07-17. All three adapters are feature-gated OFF by default, so the default single-static-musl graph is byte-unchanged by construction and the banned-dep-class gate PASSes trivially._

## Per-adapter verdicts

| Adapter | Crate (or none) | Version | Feature flags | musl / banned-dep verdict | Maint / License |
|---|---|---|---|---|---|
| **GraphQL** | **NONE** | — | uses existing `reqwest 0.13` + `serde_json 1.0` | **PASS** — zero new deps | n/a |
| GraphQL (optional SDL/doc parse) | `graphql-parser` | 0.4.1 | default | PASS — pure Rust (`combine`+`thiserror`) | low maint, MIT/Apache-2.0 |
| **OpenAPI v3** | **`oas3`** (primary) | 0.22.0 | `["yaml-spec"]` (keep default `preserve-order`) | **PASS** — pure Rust; deps derive_more/http/indexmap/log/once_cell/regex/semver/serde/serde_json/url/yaml_serde; MSRV 1.87 | active (2026-05-06), MIT |
| OpenAPI v3 (3.0-only alt) | `openapiv3` | 2.2.0 | default | PASS — leanest (indexmap+serde+serde_json); **3.0.x ONLY, rejects 3.1** | mature, MIT OR Apache-2.0 |
| **WebSocket** | **`reqwest-websocket`** (primary) | 0.6.0 | `default-features=false` | **PASS** — reuses the tree's reqwest 0.13 client → inherits rustls+**ring**; pulls async-tungstenite 0.32 + tungstenite 0.28 (pure Rust); **NO tokio-rustls, NO 2nd webpki-roots, NO aws-lc-rs**; web-sys wasm-only | active (2026-01-28), MIT |
| WebSocket (standalone alt) | `tokio-tungstenite` | 0.30.0 | `default-features=false, features=["connect","handshake","rustls-tls-webpki-roots"]` | PASS w/ notes — rustls dep default-features=false ⇒ **NO aws-lc-rs**; provider = app-installed **ring**. Pulls tokio-rustls 0.26 + a 2nd webpki-roots 0.26; a *parallel* client (mild §9.2 tension) | very active (2026-07-11), MIT |

## 1. GraphQL — no new crate

GraphQL is JSON-over-HTTP-POST; `reqwest 0.13` + `serde_json 1.0` are already direct deps. Three zero-dep parts:
1. **Introspection request** — POST `{"query": INTROSPECTION_QUERY}` via the harness reqwest client.
2. **Introspection query** — a fixed `const &str`, the canonical graphql-js `getIntrospectionQuery()` document (`__schema { queryType/mutationType/subscriptionType, types{...FullType}, directives{...} }` + `FullType`/`InputValue`/`TypeRef` fragments, `TypeRef` nested 9 levels). Ship the `descriptions:true` variant; drop optional `specifiedByURL`/`isRepeatable`/`oneOf`/`inputValueDeprecation` toggles for max server compat.
3. **Parse response** — roll-your-own `#[derive(Deserialize)]` structs modelling `__Schema/__Type/__Field/__InputValue/__EnumValue` + recursive `TypeRef{kind,name,of_type:Box<Option<..>>}`. Small, spec-frozen, maps 1:1 to serde; lighter + more robust than any crate.

Rejected: `apollo-parser`/`async-graphql-parser` parse SDL/source text (wrong input); `cynic-introspection` models introspection JSON but is MPL-2.0 + drags all of cynic ^3. Keep `graphql-parser 0.4.1` only for embedded-document/persisted-query recovery (§9.5), separately gated.

## 2. OpenAPI v3 — oas3 0.22

- **`oas3` 0.22.0** — pure-Rust serde model/parser for **OpenAPI 3.1.x** (current spec; degrades on 3.0.x). All deps pure Rust; `yaml-spec` enables a pure-Rust YAML backend (real specs are often YAML). MSRV 1.87 ≤ pkg 1.90. **Primary** (live specs are 3.1; JSON-Schema-2020-12 param semantics matter).
- **`openapiv3` 2.2.0** — leaner (indexmap+serde+serde_json), mature, but **3.0.x ONLY, rejects 3.1**. Dual-gate alongside oas3 only if the corpus mixes both versions (§9.1 evidence-fusion tolerates coexistence anyway).
- Reject: `utoipa` (generation-focused, wrong direction); `openapi 0.1.5` (abandoned 2017).

**Caveat:** no single crate covers both 3.0 and 3.1 with full fidelity — dual-gate + dispatch on the version field if needed.

## 3. WebSocket — reqwest-websocket 0.6 (primary)

- **`reqwest-websocket` 0.6.0** performs the WS handshake via `RequestBuilder::upgrade()` on the **existing reqwest 0.13 client**, then frames over the upgraded stream with async-tungstenite. Consequences:
  - TLS provider is reqwest's = rustls-no-provider + the process-installed **ring** provider — **no new TLS stack** (no tokio-rustls, no 2nd webpki-roots, no aws-lc-rs risk).
  - Reuses the harness's reqwest client (cookies, auth, proxy, rate-limit) → §9.2-aligned, no parallel client.
  - Requires reqwest **^0.13** = the tree's pin. Deps async-tungstenite 0.32 + tungstenite 0.28 pure Rust; web-sys is wasm-only.
  - **Verify at integration:** confirm `RequestBuilder::upgrade()` compiles under the tree's reqwest features (`default-features=false, rustls-no-provider,cookies,form,multipart`). Upgrade is core (not feature-gated), so expected to pass.
- **`tokio-tungstenite` 0.30.0** — standalone alt. Crypto clean: its `rustls ^0.23` dep is `default-features=false` (no aws-lc-rs); provider = app-installed ring. Costs: pulls `tokio-rustls 0.26` + a **2nd** `webpki-roots 0.26` (tree pins 1.0.8) and is a parallel client (mild §9.2 tension — extend the send-monopoly scan/spec if adopted). To dedup roots: enable only `__rustls-tls`, build `Connector::Rustls` from tree webpki-roots + `ClientConfig::builder_with_provider(ring)`, pass to `connect_async_tls_with_config`.
- **Reject:** any `native-tls`/`native-tls-vendored` (OpenSSL, banned); never enable rustls `aws_lc_rs`.

## Exact feature-gated Cargo.toml additions

```toml
# [dependencies]
oas3 = { version = "0.22", features = ["yaml-spec"], optional = true }
# (optional 3.0-only companion) openapiv3 = { version = "2.2", optional = true }
reqwest-websocket = { version = "0.6", default-features = false, optional = true }
# (standalone alt) tokio-tungstenite = { version = "0.30", default-features = false, features = ["connect","handshake","rustls-tls-webpki-roots"], optional = true }
# GraphQL: NO dependency line — uses existing reqwest + serde_json.

[features]
proto-graphql = []                        # gates GraphQL adapter code only; zero new deps
proto-openapi = ["dep:oas3"]              # + ["dep:openapiv3"] if strict 3.0.x fidelity needed
proto-ws      = ["dep:reqwest-websocket"] # or ["dep:tokio-tungstenite"] for the standalone client
```

All OFF by default (like `persist`/`jstier4_qjs`) → default graph + banned-dep gate untouched.

## Breaking-change / caveat flags

- rustls 0.23 default provider is **aws-lc-rs** — any rustls-touching dep MUST be `default-features=false` (verified for tungstenite/reqwest-websocket).
- reqwest-websocket 0.6 requires reqwest ^0.13 (earlier lines target 0.12 and won't resolve).
- Residual: run `cargo tree -e no-dev --features <adapter>` per feature once each dep lands (feature unification can differ from per-crate declarations).
