# v6.0 PITFALLS — prioritized, prevention-first

_Author: architect (synthesized from PitfallsResearch/librarian). External crate facts verified against upstream Cargo.toml; enforcement facts verified against shipped code. Owner-phase names are the proposed v6 vocabulary (see SUMMARY/ROADMAP)._

## CRITICAL

**C1 — rustls default features pull aws-lc-rs → aws-lc-sys → C/cmake → banned-dep gate FAILS.** rustls 0.23's DEFAULT provider is `aws-lc-rs` (pulls `aws-lc-sys`, a C/cmake build). Any new TLS-using crate that enables `rustls` WITH default features drags it in; `scripts/banned-dep-gate.sh` + `tests/banned_dep_gate.rs` ban `aws-lc-sys` and every `*-sys`. **Prevention:** every rustls-touching dep `default-features=false` (VERIFIED SAFE for tungstenite/reqwest-websocket). Extend the gate's negative-control matrix to run the `*-sys` detector against each adapter-feature graph (`--features proto-ws/proto-openapi/proto-graphql`) and assert `aws-lc-sys`/`*-sys` absent. **Owner: P-Foundation.**

**C2 — a protocol crate leaking into the DEFAULT graph** byte-changes the default binary + fails the class gate. **Prevention:** every new crate `dep:`-optional + off-by-default feature (like `persist`); assert default `cargo tree -e no-dev` unchanged; add a firing negative control that DETECTS a banned class when an adapter feature is switched on with bad TLS wiring. **Owner: P-Foundation.**

**C3 — WebSocket as a SECOND send plane that bypasses the harness AND escapes the enforcement scan.** reqwest can't speak WS; a naive WS adapter opens its own socket+TLS = a parallel client that (a) skips `harness.rs` gates and (b) is invisible to the source-scan (`src/detect/**`+`src/evo/**`) and `.smtc` spec (`sources:[detect,evo]`). §9.2 violated silently, guard stays green. **Prevention:** route every WS frame + handshake through ONE ws-send chokepoint re-applying scope→origin/destructive→budget→rate (`ScanConfig`/`EnumBudget`); extend BOTH the cargo source-scan module list AND the `.smtc` spec `sources` to the adapter module(s); add a `#[cfg(feature="test-bypass")]` negative control that FIRES on a direct WS connect/`.send()` in the adapter. **(`reqwest-websocket` largely sidesteps this by upgrading the reqwest client — but the scan/spec extension still lands.)** **Owner: P-SendGate (with/before P-WS).**

## HIGH

**H1 — no process-default CryptoProvider installed → WS connect fails at runtime or smuggles aws-lc.** The project installs no process-default provider (`ClientConfig::builder_with_provider(ring)` explicit; reqwest `use_preconfigured_tls`). tokio-tungstenite's auto path calls `CryptoProvider::get_default()`→None→error; the careless "fix" (`aws_lc_rs::default_provider().install_default()`) re-triggers C1. **Prevention:** build a ring `ClientConfig` and pass `Connector::Rustls(Arc<..>)` to `connect_async_tls_with_config` (tokio-tungstenite), or use `reqwest-websocket` which reuses reqwest's preconfigured ring. Never rely on the default provider; never install a second. **Owner: P-WS.**

**H2 — GraphQL introspection disabled in prod reported as "clean."** Production servers disable `__schema` (400/403/empty). Reporting "no GraphQL/clean" is the `NOT_OBSERVED==NOT_PRESENT` error (§9.3). **Prevention:** on denial set DISCOVERY_ONLY/DEGRADED/UNASSESSED and fall to the §9.5 evidence set (observed ops, embedded docs, persisted-query manifests, validation-error probing, `__typename`, bounded probing). Reuse `relation.rs::CoverageStatus`/`RelationCoverage`. **Owner: P-GraphQL + P-Honesty.**

**H3 — trusting a stale OpenAPI spec vs live routes.** §9.1 requires conflicts RETAINED and resolved by validation, not by trusting the doc. A spec-only "operation exists/tested" claim without a live probe is unfounded (black-box). **Prevention:** import spec ops as typed evidence (provenance=specification, validation=raw); keep observed routes separate; reconcile by discriminator probe before promoting reachability; spec op stays `candidate` until replay confirms (§6.8). **Owner: P-REST.**

**H4 — REST mutating ops (POST/PUT/DELETE) auto-fired outside the destructive gate.** An OpenAPI adapter that "exercises operations" will fire mutations. The harness already gates this (`DESTRUCTIVE_METHODS`, `allow_destructive`, `is_destructive`, budget) — but only if the adapter synthesizes THROUGH `Harness::inject_as`/`inject_json`, not its own client. **Prevention:** REST adapter emits `Candidate`s executed by the existing gate chain (no parallel client, no gate change); default read-only; mutations require `allow_destructive` + reversible-resource tagging + cleanup; request-body bootstrap runs in a §7 discovery capsule with declared effects+cleanup; size-bound bodies; never fabricate destructive payloads. **Owner: P-REST.**

## MEDIUM

**M1 — GraphQL depth/complexity/batching/aliasing + the four-authz-layer confusion.** Deep/complex/batched/aliased queries get rejected or trip complexity limits (look like DoS, §19.1); conflating schema-existence/operation-reachability/field-authz/resource-authz manufactures false "authz bypass" (REV-14 false positives). **Prevention:** bounded deterministic probe budget (reserved `EnumBudget` partition so it can't starve detect); treat server rejection as SIGNAL not error; keep the four authz layers as separate evidence classes; reuse XSS/IDOR/BOLA — no new vuln family (v7). **Owner: P-GraphQL.**

**M2 — WebSocket auth/Origin/subprotocol/lifecycle black-box via the identity.** WS auth is heterogeneous (cookie, `Sec-WebSocket-Protocol` token, `?access_token=`, first-message) + Origin checks + heartbeats + idle timeouts. **Prevention:** build the upgrade request from `Identity`'s OriginScopedJar + AuthContext under the same `AuthScope` (automatic with `reqwest-websocket`); support the four auth carriers; bound connection lifetime + a deterministic read window; deterministic close; honor Origin; behind the P-SendGate chokepoint. **Owner: P-WS.**

**M3 — determinism of bounded enumeration/probing + net-free testability.** WS is bidirectional/async (server push, heartbeats) → non-deterministic ordering; REST/GraphQL bounded probing can drift. Project discipline is deterministic + network-free (in-process fixture servers, seeded `rand_chacha`; BUILD-10). **Prevention:** fixed probe sets; seeded ordering; bounded read windows with deterministic timeouts; in-process fixture WS/HTTP servers; assert byte-identical decision logs; no live-net test. **Owner: P-Determinism/CI (+ each adapter ships fixture tests).**

**M4 — missing per-adapter capability declaration.** A feature-off/unreached adapter emitting nothing reads as "protocol absent" (§9.3/REV-08). **Prevention:** implement `report_capability()` over the 7-status lattice; extend the coverage table with a per-protocol row in JSON/NDJSON/SARIF; a feature-disabled adapter reports UNAVAILABLE (present in the table), never omitted; reuse `CoverageStatus`/`RelationCoverage` + the SARIF PropertyBag path. **Owner: P-Honesty/Output.**

## LOW / supply-chain (track, don't block)

- **OpenAPI YAML is a supply-chain trap.** `serde_yaml` archived/deprecated; `serde_yml` = RUSTSEC-2025-0068 (unsound+unmaintained). Prefer JSON specs (`/openapi.json`, needs only present `serde_json`). If YAML required, feature-gate a musl-clean MAINTAINED parser: `serde_norway` (pure-Rust libyaml-norway port) or `yaml-rust2`/`serde-saphyr`. `oas3`'s `yaml-spec` uses a pure-Rust backend — acceptable. **Never `serde_yml`.**
- **Duplicate crate majors (pure-Rust, not banned, size only).** tokio-tungstenite pulls `webpki-roots 0.26` (tree 1.0.8), `rand 0.10` (tree 0.9), `sha1 0.11` — compile side-by-side; adds size under opt-level=z; dedup by supplying own roots via `Connector::Rustls`. `reqwest-websocket` avoids all of it.
- **proc-macro/build-dep vs runtime C-dep.** A proc-macro/build-dep runs on the HOST, doesn't link into the static binary → musl-clean. A runtime `*-sys` (aws-lc-sys) links in + needs a musl C toolchain → banned. The `*-sys` regex is a proxy; human rule: banned = anything adding a runtime C link OR a cmake/cc build to the DEFAULT graph. `openssl-probe` (pure-Rust CA-path finder, not `-sys`) stays allowed.
- **MSRV.** tungstenite/tokio-tungstenite 0.30 rust-version 1.85 < project 1.90 — no conflict.

## Enforcement caveats (carried v4/v5)

- send-monopoly enforcement is scoped to `src/detect/**` + `src/evo/**` ONLY — new adapter modules escape it unless the scan module list AND `.smtc` `sources` are extended (a WS adapter is the first true non-reqwest egress).
- smtc Rust sink-detection yields 0 for the send-monopoly spec (carried limitation); the fireable cargo source-scan is the load-bearing gate — extend THAT.
- musl static-LINK + ldd + reproducible-binary legs are CI-ONLY here (x86_64-linux-musl toolchain absent locally); the banned-dep-class half runs anywhere via `cargo tree`.
- Verdicts on C-cleanliness rest on upstream Cargo.toml; run `cargo tree -e no-dev --features <adapter>` once each dep lands (feature unification can differ).

## Severity table

| # | Sev | Trap | Owner |
|---|---|---|---|
| C1 | Critical | rustls default→aws-lc-sys breaks banned-dep gate | P-Foundation |
| C2 | Critical | protocol crate leaks into default graph | P-Foundation |
| C3 | Critical | WS second send plane bypasses harness + escapes scan | P-SendGate |
| H1 | High | no process-default CryptoProvider → WS TLS fails/smuggles aws-lc | P-WS |
| H2 | High | introspection-off reported as clean | P-GraphQL/Honesty |
| H3 | High | trusting stale OpenAPI vs live routes | P-REST |
| H4 | High | auto-firing REST mutations outside destructive gate | P-REST |
| M1 | Med | GraphQL depth/complexity/batch/alias + 4-authz confusion | P-GraphQL |
| M2 | Med | WS auth/Origin/subprotocol/lifecycle | P-WS |
| M3 | Med | async determinism + net-free testability | P-Determinism/CI |
| M4 | Med | missing per-adapter capability declaration | P-Honesty/Output |
