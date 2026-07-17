# v6.0 Protocol Reconstruction — Research SUMMARY

_Synthesized by architect (author of record) from 4 parallel researchers (StackResearch, FeaturesResearch, ArchIntegration, PitfallsResearch), 2026-07-17. Full dimension files alongside; live transcripts at `history://{StackResearch,FeaturesResearch,ArchIntegration,PitfallsResearch}` (this session)._

## Verdict in one line

v6 is **feasible with high confidence** as a feature-gated increment that leaves the default single-static-musl binary byte-unchanged. The single largest change is **one new gated harness send path for JSON bodies** (GraphQL POST + JSON-REST); everything else reuses shipped surface/detector/output plumbing. WebSocket **execution** is the one genuinely new egress class and its send-plane discipline (§9.2) is the top risk.

## Crate decisions (verified against crates.io 2026-07-17; all OFF-by-default)

| Adapter | Crate | Version / flags | Verdict |
|---|---|---|---|
| **GraphQL** | **NONE** | uses existing `reqwest 0.13` + `serde_json 1.0` | Ship the canonical graphql-js `getIntrospectionQuery()` document as a `const &str`; roll-your-own `#[derive(Deserialize)]` structs for the introspection response (`__Schema/__Type/__Field/__InputValue/__EnumValue` + recursive `TypeRef`). Zero new deps. |
| GraphQL (optional) | `graphql-parser` | 0.4.1, pure-Rust | ONLY if parsing embedded GraphQL documents / persisted-query manifests from JS bundles (§9.5); separately gated. Not needed for introspection. |
| **OpenAPI** | **`oas3`** | 0.22, `features=["yaml-spec"]` | Pure-Rust serde model/parser, OpenAPI **3.1.x** (best-effort-degrades on 3.0). musl-clean, MSRV 1.87, MIT. Primary. |
| OpenAPI (alt) | `openapiv3` | 2.2, pure-serde | OpenAPI **3.0.x only** (rejects 3.1). Dual-gate alongside `oas3` only if the corpus mixes 3.0 + 3.1. |
| **WebSocket** | **`reqwest-websocket`** | 0.6, `default-features=false` | **Recommended.** Upgrades the *existing* reqwest 0.13 client via `RequestBuilder::upgrade()` → inherits rustls+ring, cookies, auth, proxy → **no parallel client, §9.2-aligned**. Requires reqwest ^0.13 (tree pins it). Verify `RequestBuilder::upgrade()` compiles under the tree's reqwest feature set on first build. |
| WebSocket (alt) | `tokio-tungstenite` | 0.30, `default-features=false, features=["connect","handshake","rustls-tls-webpki-roots"]` | musl-safe (rustls dep is default-features=false → **no aws-lc-rs**) but a *standalone/parallel* client (mild §9.2 tension) + pulls a 2nd `webpki-roots 0.26`. Use only if `reqwest-websocket` upgrade path proves inadequate. |

**⚠ DESIGN-FORK (WS client) — resolve at the WS phase discuss/plan** with `anvil-design-options`: `reqwest-websocket` (send-monopoly-clean, preferred) vs `tokio-tungstenite` (mainstream, standalone). Both musl-clean.

## The two structural facts that shape the roadmap (grounded in shipped code)

1. **The send chokepoint has no JSON-body and no WS door today.** `src/detect/harness.rs` sends only `x-www-form-urlencoded` / GET / `multipart/form-data`. §9.2 ("no adapter may bypass the universal execution service") therefore forces a **new gated `Harness::inject_json(...)`** (same 5-gate order scope→method→destructive→budget→rate; `identity.client.post().json()`; reqwest `json` already available via serde) — and, for WS execution, a **new gated WS send** in `harness.rs` (the sanctioned place). This is the pivotal foundation work.
2. **`Candidate::Locus` only speaks `QueryParam | PathSegment | FormField`.** Reusing the shipped XSS/IDOR/BOLA detectors on protocol operations needs a **new `Locus::JsonBody{path: Vec<String>}`** variant (back-compat safe — `Candidate` is *not* serialized into `AttackSurface` JSON) or an adapter→`Candidate` bridge.

## Integration seams (confirmed file:symbol — from ArchIntegration, vetted against harness.rs/surface.rs)

- **Send:** new `Harness::inject_json` + `Harness::ws_send` (both MUST live in `harness.rs`). `reqwest`/`.send(`/`.execute(` tokens forbidden in any new `src/detect/**` adapter file (source-scan test `tests/sec_regression.rs`; `.smtc/analyzers/send-monopoly.yaml`).
- **Locus:** add `Locus::JsonBody{path}` in `src/detect/candidate.rs`; dispatch in `harness.rs::build_request`.
- **Surface:** new `GraphQLOperation` / `RestOperation` / WS types in `src/surface.rs`; add `#[cfg(feature=…)]` + `#[serde(default, skip_serializing_if="Vec::is_empty")]` fields to `AttackSurface` (`src/report.rs`) → **feature-off ⇒ field absent ⇒ default JSON byte-unchanged**. Recovered endpoint URLs also enter `endpoints[]` via `SurfaceInventory::observe()`. Frontier needs **no** change (protocol ops exercised in the scan phase, not the BFS crawl).
- **Detectors:** `Detector` trait gains `fn adapter_capabilities(&self) -> Vec<AdapterCapability> { vec![] }` (default-empty; shipped detectors untouched). New `GraphQLDetector`/`OpenApiDetector`/`WsDetector` under `src/detect/`, registered in `main.rs` behind `#[cfg(feature=…)]`. Recovery/parsing logic (no reqwest) lives under `src/protocol/…` outside `detect/`.
- **Output:** `AdapterCapability` + `CapabilityStatus` (7 §9.3 statuses) mirror v5's `RelationCoverage`/`CoverageStatus`; `ScanReport.adapter_capabilities` renders in JSON/NDJSON/SARIF like the v5 8-row coverage table. **Reuse the v5 honesty machinery** (`src/detect/relation.rs::CoverageStatus`) rather than inventing a new enum.
- **Typed deps (§6.8):** do **not** extend `evo::deps::RevealMap`; if a finding demands, add a separate feature-gated `ProtocolDependencyGraph` (producer-consumer / token-freshness edges on the operation model), leaving the evo GA core byte-identical.

## Capability inventory — the minimal-but-honest v6 line (§9.3)

**MUST ship (SUPPORTED / DEGRADED):**
- Uniform `ProtocolAdapter` trait (8 methods + `capability_id`), feature-gated.
- The new gated JSON-body harness send + `Locus::JsonBody`.
- **GraphQL:** discover + introspection import + observed/embedded normalize + minimal read synthesize/execute + `__typename`/id correlation reusing IDOR/BOLA. Introspection disabled ⇒ **DEGRADED** with the §9.5 fallback ladder (observed ops, embedded docs, persisted-query manifests, validation-error field suggestion, `__typename`, bounded probing under a reserved `EnumBudget`).
- **REST/OpenAPI:** import (oas3) + JS-callsite/observed normalize + id producer-consumer correlation feeding BOLA/IDOR + read-only GET synth/execute; stale-spec vs live-route retained as competing evidence (§9.1), promoted only by a controlled discriminator.
- **Capability registry:** all 7 statuses, `NOT_OBSERVED ≠ NOT_PRESENT` enforced (spec/test).

**Honestly DISCOVERY_ONLY at ship:**
- **WebSocket** discover + observed-message normalize (transport/execute is a differentiator, not table-stakes; existing `qjs.rs` shim already records `websocket`/`eventsource`).
- REST **mutating**-operation validation (needs the §9.4 request-bootstrap solver + a §7 discovery capsule with declared effects + cleanup — deferred).
- GraphQL mutations against state (same capsule/cleanup gate; reads first).

**Anti-features → v7+ (NOT v6):** any new vuln family (GraphQL DoS/complexity, WS fuzzing), gRPC/WSDL/SOAP/AsyncAPI adapters, Schemathesis-grade stateful fuzzing, subscription exploitation, federation/stitching.

## Watch out for (top pitfalls — see PITFALLS.md for all 11)

- **C1 (Critical):** rustls 0.23's *default* provider is aws-lc-rs → `aws-lc-sys` (C/cmake) → banned-dep gate FAILS. Every rustls-touching dep MUST be `default-features=false`. (Verified safe for tungstenite/reqwest-websocket.)
- **C2 (Critical):** any protocol crate reachable from `default` byte-changes the default binary. All three features OFF by default + a firing negative control per adapter graph.
- **C3 (Critical):** WS is the first true non-reqwest egress → could bypass the harness AND escape the source-scan (which only scans `src/detect/**` + `src/evo/**`). **Extend the source-scan module list AND `.smtc` spec `sources` to the adapter module(s), add a `test-bypass` negative control that fires on a direct WS connect/send, before P-WS lands.** (`reqwest-websocket` largely sidesteps this by routing through the reqwest client.)
- **H1:** no process-default CryptoProvider installed → WS TLS must be given a ring `ClientConfig` explicitly; never `install_default` a second provider.
- **H2:** introspection disabled ⇒ report DISCOVERY_ONLY/DEGRADED, never "clean".
- **H3:** never trust a stale OpenAPI spec — retain conflicts (§9.1), confirm by probe.
- **H4:** never auto-fire REST mutations — synthesize `Candidate`s through the existing destructive gate (`allow_destructive` + `is_destructive`); no parallel client.
- **M3:** determinism — fixed probe sets, seeded ordering, bounded read windows, in-process fixture servers; net-free tests (BUILD-10 discipline).
- **Supply-chain:** prefer JSON specs; if YAML, use `serde_norway`/`yaml-rust2` — **never** `serde_yml` (RUSTSEC-2025-0068). `oas3`'s `yaml-spec` uses a pure-Rust yaml backend.

## Proposed phase vocabulary (roadmap input; architect finalizes)

`P-Foundation` (feature-gating + banned-dep-gate matrix extension + `ProtocolAdapter` contract + `CapabilityStatus` registry) → `P-SendGate` (the gated JSON-body + WS send doors + `Locus::JsonBody` + send-monopoly scan/spec extension) → `P-REST` (OpenAPI import + description-free recovery + id-correlation) → `P-GraphQL` (introspection + fallback ladder + reuse detectors) → `P-WS` (discover/normalize table-stakes; gated execute differentiator; **design-fork on client**) → `P-Honesty/Output` (capability table across JSON/NDJSON/SARIF) → `P-Determinism/CI/Close` (net-free suite + banned-dep matrix + release).

## Confidence

HIGH — crate facts verified against crates.io upstream Cargo.toml; integration seams verified against shipped `harness.rs`/`surface.rs`/`report.rs`/`detect/mod.rs`; constraints cross-checked against the runnable banned-dep gate + send-monopoly source-scan. Residual verification the architect must still run: `cargo tree -e no-dev --features <adapter>` per feature once each dep lands (feature unification can differ from per-crate declarations), and the `reqwest-websocket` `upgrade()` compile check.
