# v6.0 ARCHITECTURE — integration seams (confirmed file:symbol)

_Author: architect (synthesized from ArchIntegration/code-explorer; vetted against `harness.rs`/`surface.rs`/`report.rs`/`detect/mod.rs`). All references confirmed against shipped code at HEAD._

## 1. Send chokepoint — `src/detect/harness.rs`

Current gated sends (all enforce scope→method→destructive→budget→rate, then the sole `identity.auth_ctx.send(rb,&url)`): `inject`, `inject_as`, `submit_form_multi`, `submit_form_multipart`, `replay_as`, `replay_as_metered`, `observe`. `build_request` dispatches `Locus`: `QueryParam`→GET, `PathSegment`→GET, `FormField`→`post().form()` (`x-www-form-urlencoded`). **No JSON-body, no WS.**

**New method (GraphQL + JSON-REST):**
```rust
pub async fn inject_json(&self, identity: &Identity, url: &str, method: &str,
    json_body: serde_json::Value, inject_path: &[&str], payload: &str)
    -> Result<HarnessResult, HarnessError>
```
Same 5-gate order; POST/PUT/PATCH are destructive ⇒ need `allow_destructive`. Gate 6: `identity.client.post(url).json(&mutated_body)` (reqwest `json` available via serde). `ReproducibleRequest` content-type `application/json`, body = pretty JSON.

**New method (WebSocket):** `ws_send(identity, url, message) -> Result<WsResult, HarnessError>` — gates scope→destructive(config)→budget→rate (method gate N/A). `WsResult{response_frames, handshake_status}`. Must live in `harness.rs` (the sanctioned send site). **Recommended:** use `reqwest-websocket`'s `RequestBuilder::upgrade()` on the identity's reqwest client → auth/cookies/scope reused automatically (resolves the OriginScopedJar landmine). Alt tokio-tungstenite requires manual cookie/auth replication + a ring `Connector::Rustls`.

**Send-monopoly landmines:** `.smtc/analyzers/send-monopoly.yaml` (`sources:[detect,evo]`) + `tests/sec_regression.rs` source-scan of `src/detect/**` + `src/evo/**` for `reqwest`/`.send(`/`.execute(`. A new detector file under `src/detect/` is auto-scanned → must contain ZERO reqwest tokens (call harness methods only). Recovery/parsing code lives under `src/protocol/…` (outside detect/).

## 2. Surface + frontier

`src/report.rs::AttackSurface{ seed, stopped_reason, pages, forms, endpoints, discovered_endpoints, evo, evo_fidelity, target_revision }`. `src/surface.rs::DiscoveredEndpoint{url, method, source}` (raw discovery record carried even when never fetched). `src/frontier.rs::Frontier` is URL-only (`Normalized{key, fetch_url}`) — **no change needed**.

**Attach point:** new cfg-gated surface types + fields:
```rust
#[cfg(feature="proto-graphql")] pub struct GraphQLOperation{ endpoint_url, operation_type, operation_name, schema_sdl:Option<String>, variables:serde_json::Value, source }
#[cfg(feature="proto-openapi")] pub struct RestOperation{ method, path_template, resolved_url, body_schema:Option<serde_json::Value>, source }
// AttackSurface gains:
#[cfg(feature="proto-graphql")] #[serde(default, skip_serializing_if="Vec::is_empty")] pub graphql_operations: Vec<GraphQLOperation>,
#[cfg(feature="proto-openapi")] #[serde(default, skip_serializing_if="Vec::is_empty")] pub rest_operations: Vec<RestOperation>,
```
**Feature-off ⇒ field entirely absent ⇒ default JSON byte-unchanged.** Feature-on + `serde(default)` ⇒ old surface JSON still deserializes. WS endpoint enters as `DiscoveredEndpoint{source:"ws:observed"}` or a gated `WsEndpoint`. Recovered endpoint URLs also flow into `endpoints[]` via `SurfaceInventory::observe()` in `AttackSurface::from_report()`. Protocol ops are exercised in the SCAN phase (like forms/endpoints), not the BFS crawl.

## 3. Output — `src/detect/mod.rs` / `src/report.rs` / `src/detect/sarif.rs`

NDJSON record order: `meta`→`page`→`form`→`endpoint`→`discovered_endpoint`→`xss:taint`; ScanReport adds `finding`+`coverage` (8 rows from `IdorDetector::coverage()`). v5 precedent: `ScanReport.coverage: Vec<RelationCoverage>` collected via `registry.detectors.iter().flat_map(|d| d.coverage())`.

**v6 capability table follows the identical pattern:**
```rust
pub struct AdapterCapability{ adapter, capability, status: CapabilityStatus, note }
#[serde(rename_all="snake_case")] pub enum CapabilityStatus{ Supported, DiscoveryOnly, Degraded, PolicyBlocked, Unavailable, NotObserved, Unassessed }
// Detector trait: fn adapter_capabilities(&self) -> Vec<AdapterCapability> { Vec::new() }  // default-empty, back-compat
// ScanReport: #[serde(default, skip_serializing_if="Vec::is_empty")] pub adapter_capabilities: Vec<AdapterCapability>,
```
NDJSON emits `{kind:"adapter_capability", ...}`; `summary()` appends the table (mirrors v5's prose); SARIF gains an `adapter_capability` rule or run properties. **Reuse v5's `src/detect/relation.rs::CoverageStatus` machinery** rather than a fresh enum where possible. All cfg-gated ⇒ default output byte-unchanged.

## 4. Detectors — `src/detect/mod.rs`

`Detector{ name, candidates(&AttackSurface)->Vec<Candidate>, run(&Candidate,&Harness)->Future<Vec<Finding>>, coverage()->Vec<RelationCoverage> }`. `run_scan` iterates detectors, `candidates()` then `run()` per candidate (per-candidate fault tolerance: warn+continue). New `GraphQLDetector`/`OpenApiDetector`/`WsDetector`:
1. `candidates()` iterate `surface.graphql_operations`/`rest_operations` (cfg-gated); one Candidate per (operation, injectable field).
2. `Candidate.locus` = new `Locus::JsonBody{path: Vec<String>}` (`src/detect/candidate.rs`). **Back-compat safe**: `Candidate` is NOT serialized into `AttackSurface` JSON (surface holds pages/forms/endpoints/discovered_endpoints only), so extending `Locus` never breaks cross-version surface loading.
3. `run()` → `harness.inject_json(...)` → existing XSS/IDOR/BOLA oracles.
4. `adapter_capabilities()` → capability rows.
Registration `src/main.rs`: `#[cfg(feature="proto-graphql")] registry.register(Box::new(GraphQLDetector::new(&attack_surface)));` etc.

## 5. evo deps (§6.8 typed edges) — `src/evo/deps.rs`

`RevealMap` trait + `ObservedRevealMap{ table: HashMap<ElementRef,Vec<ElementRef>> }` is untyped DOM-reveal only. **Do NOT extend it.** If a finding demands typed §6.8 edges (producer-consumer value flow, token freshness), add a separate feature-gated `ProtocolDependencyGraph` (`src/evo/protocol_deps.rs` or on `GraphQLOperation.dependencies`) built from schema analysis — the evo GA operators + `ObservedRevealMap` stay byte-identical.

## 6. Feature / lib / CLI plumbing

- **`Cargo.toml [features]`** (mirror `persist`/`jstier2`): `proto-graphql=[]` (zero deps), `proto-openapi=["dep:oas3"]`, `proto-ws=["dep:reqwest-websocket"]` — all OFF by default.
- **`src/lib.rs`**: `#[cfg(feature="proto-graphql")] pub mod protocol_graphql;` … or a `pub mod protocol;` umbrella with cfg-gated submodules. Detectors under `src/detect/…` (scanned); parsing under `src/protocol/…` (not scanned).
- **`src/cli.rs`** (direct-flag convention like `--evo`/`--sidecar`): `#[cfg(feature="proto-graphql")] #[arg(long="graphql-introspect")] graphql_introspect: bool`; `#[cfg(feature="proto-openapi")] #[arg(long="openapi-schema")] openapi_schema: Option<PathBuf>`; `#[cfg(feature="proto-ws")] #[arg(long="ws-message-budget", default_value="100")]`. Wire into `ProtocolOptions` pushed onto the surface / `ScanConfig` in `main.rs`.

## 7. AuthScope / OriginScopedJar (v5) — WS relevance

`src/auth.rs::AuthScope::allows(&url)` = true only if `host:port` matches the seed origin; governs `Authorization` + `Cookie` attachment. GraphQL/REST on the seed origin: credentials flow unchanged. **WS:** with `reqwest-websocket` (upgrade the identity's reqwest client), the OriginScopedJar + AuthContext apply automatically — **the recommended path avoids the manual-cookie landmine.** With tokio-tungstenite, `ws_send` must replicate scope+credential logic (extract cookies from the jar, set `Cookie:` header, honor `AuthScope`) — SEC-02 risk if forgotten.

## 8. Landmines requiring design decisions

- **LM-1** send-monopoly source-scan covers `src/detect/**` — new detector files must be reqwest-free.
- **LM-2** banned-dep gate — all three features OFF by default; verify `cargo tree --features <adapter>` shows no `*-sys`/native-tls.
- **LM-3** rustls+ring only — no aws-lc-rs second provider.
- **LM-4** WS auth/OriginScopedJar — solved by `reqwest-websocket` (upgrade path); manual otherwise.
- **LM-5/6** `Locus`/`AttackSurface` serde back-compat — safe via `serde(default)`+`skip_serializing_if`; `Candidate` not in surface JSON.
- **LM-7 §9.2** introspection request itself must go through the harness — **scan-phase-only introspection** (load surface → introspect via harness → add to surface → run detectors) is lower risk than crawl-phase changes.
- **LM-8** WS stateful session vs per-request gate — **one-shot connect/send/recv/close** is the simplest defensible v6 model (per-message gate application); a stateful `WsSession` is more complex (budget ref across awaits).

## Essential files

`src/detect/harness.rs`, `src/detect/mod.rs`, `src/detect/candidate.rs`, `src/report.rs`, `src/surface.rs`, `src/frontier.rs`, `src/crawl.rs`, `src/evo/deps.rs`, `src/cli.rs`, `src/lib.rs`, `src/auth.rs`, `tests/sec_regression.rs`, `.smtc/analyzers/send-monopoly.yaml`, `Cargo.toml`, north-star §9.
