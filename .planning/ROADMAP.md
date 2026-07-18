# Roadmap: EvoCrawl (Rust) — v10.0 New protocol families

## Overview

Extend the v6 protocol-reconstruction layer with three new black-box `ProtocolAdapter` families —
**SOAP/WSDL**, **gRPC-Web**, and **AsyncAPI** — so the crawler reaches enterprise-SOAP,
modern-gRPC-Web, and event-driven API surface it is currently blind to. Each family is one
implementation of the shipped §9.2 `ProtocolAdapter` trait (`src/protocol/mod.rs:161-225`), behind
its own OFF-by-default cargo feature (`proto-soap`, `proto-grpcweb`, `proto-asyncapi`); recovery and
synthesis stay **pure**, and the only I/O (`execute`) flows through the one gated `Harness`
(`src/detect/harness.rs`). Recovered operations feed the crawl frontier + the v2 detect engine
(XSS/IDOR/injection/authvuln) exactly as OpenAPI/GraphQL recovery already do. First reach-extension
since v6; north-star §protocol-families. Under the locked constraints (single-static-musl default
byte-unchanged, one gated send chokepoint extended-never-bypassed, black-box, read-safe, parse-safe,
honest coverage) and the 8 adoption guardrails.

**Why this is tractable — the v6 seam was designed for exactly this.** The `ProtocolAdapter` trait has
7 pure recovery methods + 1 I/O method (`execute`); all but `capability_id`/`report_capability` have
empty default impls, so each adapter implements only what it honestly does. The whole `src/protocol/**`
tree is already `#[cfg(feature="proto")]`-gated (`lib.rs:48-49`), so the default single-static-musl
graph is **byte-unchanged by construction** — v10 only adds three `pub mod` lines under their own
feature gates, three blocks in `adapter_capability_table()`, and (at most) one new optional pure-Rust
crate per family. `capability.rs`'s 7-status lattice (`Unavailable`/`DiscoveryOnly`/`Degraded`/
`PolicyBlocked`/`NotObserved`/`Supported`) already has the exact vocabulary the honesty story needs;
`ScanReport`'s capability field is already `#[cfg(proto)]`+skip-if-empty threaded, so new rows
serialize across JSON/NDJSON/SARIF free.

**The reachability gradient fixes the risk-first order (SOAP → gRPC-Web → AsyncAPI):** SOAP is fully
black-box reachable (plain XML-over-HTTP/1.1 POST, closest to the shipped `oast` `Locus::XmlBody` arm —
highest yield, lands first) > gRPC-Web is transport-reachable but schema recovery is the wall
(protobuf is opaque without a reflection/FileDescriptorSet, commonly disabled in prod) > AsyncAPI is
doc-recoverable but half its transports are out of a black-box HTTP/WS crawler's reach (ws/http
reachable; kafka/mqtt/amqp/nats first-class `Unavailable`).

**The load-bearing engineering question is the send doors.** All three families are HTTP-reachable
only as POST-with-a-body (SOAP, gRPC-Web) or WS-upgrade (AsyncAPI's ws binding), so `replay_as`
(GET-only, `harness.rs:849-904`) is unusable and `inject_json` (hardcodes `application/json`) is the
wrong content-type. **SOAP and gRPC-Web each need one new gated POST-body door** (a new `Locus`
variant vs cfg-widening the `oast` `Locus::XmlBody` arm at `harness.rs:1127-1140` — a P61 plan call)
that sets a caller-chosen content-type + a tiny fixed header allowlist and routes through `inject_as`
so the `scope→method→destructive→budget→rate` gate order is inherited verbatim; **AsyncAPI's ws
binding reuses `Harness::ws_send` (`harness.rs:556-635`) with zero new plumbing** (which forces
`proto-asyncapi ⇒ proto-ws`). gRPC-Web's binary protobuf framing fits the String-typed
`ExecutableMessage.body` cleanly via the base64 `application/grpc-web-text` wire variant — no trait
type-widening.

> Grounded in `.planning/research/v10/SUMMARY.md` (+ STACK / FEATURES / ARCHITECTURE / PITFALLS, all
> source-cited; every integration seam verified at HEAD against `protocol/mod.rs` / `openapi.rs` /
> `graphql.rs` / `ws.rs` / `harness.rs` / `capability.rs` / `candidate.rs` / `sec_regression.rs` /
> `Cargo.toml` / `scripts/banned-dep-gate.sh`).

> **Red-team fold — `.planning/ROADMAP-REDTEAM-v10.md` (independent `anvil-roadmap-red-team` pass): verdict
> SHIP-WITH-CHANGES, coverage PASS (13/13 mapped) — 1 blocker / 6 majors / 4 minors, ALL folded here as
> AUTHORITATIVE amendments (they override any diverging inline wording below).** Verified sound at HEAD:
> `inject_as` carries the full gate chain; `replay_as` GET-only; `inject_json` hardcodes `application/json`;
> `proto-asyncapi ⇒ proto-ws` genuinely forced by `ws_send`'s cfg; the recursive `src/protocol/**` scan
> covers new files by construction (required-file-set extension is the only reqwest-path edit); `content-type`
> IS in the default RETAINED set; the banned-dep-gate extension shape (incl. adding `libxml` to the name-grep)
> is correct; `quick-xml` XXE-safe-by-construction is the right SEC-11 posture. Folds:
>
> - **[RT:asyncapi-yaml] (BLOCKER · P60/P63):** `serde_norway` is NOT in the `proto-asyncapi` graph — it
>   comes only transitively via `oas3`, which is pulled **exclusively** by `proto-openapi` (`Cargo.toml:79,147`),
>   and `oas3` parses OpenAPI, not AsyncAPI. Fold: add `serde_norway = { version = "0.9", optional = true }`
>   and redefine **`proto-asyncapi = ["proto", "proto-ws", "dep:serde_norway"]`**; the adapter deserializes
>   AsyncAPI YAML **directly** with `serde_norway` (JSON with `serde_json`). AsyncAPI adds **exactly one** new
>   crate (`serde_norway`) — honest, within budget; the "adds no crate / via oas3" wording (ADAPTER-03,
>   ASYNCAPI-01, P60 SC1, P63 SC1) is corrected. Extend the `banned-dep-gate.sh` name-grep over
>   `--features proto-asyncapi` (assert `serde_norway` present, `serde_yaml`/`serde_yml` absent).
> - **[RT:door] (MAJOR · P60) — resolves [FORK:soap-door] toward a GENERIC door.** A SOAP-only
>   `Locus::SoapBody{…,soap_action}` cannot carry `x-grpc-web`, yet P62 executes "via the P60 door" — a hidden
>   inter-phase dependency. Fold: P60 lands **ONE generic** `#[cfg(any(feature="proto-soap",feature="proto-grpcweb"))]
>   Locus::ProtoBody { base, content_type: String, headers: Vec<(String,String)> }` (header allowlist enforced
>   at construction: only `SOAPAction`/`x-grpc-web`), one `build_request` arm routed through `inject_as`,
>   carrying BOTH the SOAP content-types AND the gRPC-Web `application/grpc-web-text`+`x-grpc-web` path
>   (protobuf decode stays P62; the door needs no protobuf knowledge — the base64 body is just a `String`).
> - **[RT:grpcweb-status] (MAJOR · P62) — `grpc-status` is NOT always body-only; retain_headers DOES change.**
>   Trailers-only gRPC-Web errors (auth failure / unknown method) emit `grpc-status`/`grpc-message` as **HTTP
>   response headers** under HTTP 200 with no body trailer frame; the default RETAINED const drops them
>   (`harness.rs:1271`). Fold: under `proto-grpcweb` extend RETAINED with `grpc-status`+`grpc-message`;
>   **refactor** the mutually-exclusive whole-const RETAINED pair (`#[cfg(not(authvuln))]`/`#[cfg(authvuln)]`,
>   `harness.rs:1270-1281`) into a **base const + cfg-gated extension slices** so `authvuln` × `proto-grpcweb`
>   compose; extend the load-bearing whole-const behavior test (`harness.rs:1357-1391`) for all cfg combos; add
>   a trailers-only-in-headers fixture. **[FLAG:retain-headers]'s "likely no change" default is WRONG for
>   gRPC-Web.**
> - **[RT:grpcweb-binary] (MAJOR · P62) — `-text` is FORCED, not a convenience.** The harness read path is
>   `String::from_utf8_lossy` (`harness.rs:1308-1319`), so a **binary** `application/grpc-web` response is
>   mangled (→ U+FFFD) before the adapter sees it — unrecoverable. Fold: `synthesize`/`execute` MUST request
>   `application/grpc-web-text`; `normalize` MUST treat any body that fails base64-decode as `Degraded` (never
>   parse it as a frame). Drop the "binary variant" parse fixture; add a fixture where the server answers
>   binary to a `-text` request ⇒ adapter reports `Degraded`, no panic.
> - **[RT:wsdl-fetch] (MAJOR · P61/P63) — the doc FETCH path is unspecified and impossible in `discover`/`import`.**
>   Those methods are **pure** (no `Harness` handle, `mod.rs:172-185`); only `execute` gets `&Harness`. Fold:
>   add an **`enrich_surface`-style inherent orchestration** to the SOAP and AsyncAPI adapters (mirror
>   `openapi.rs:317-367`) that fetches the WSDL / AsyncAPI doc through the harness **`observe`** read door
>   (send-monopoly-clean, capped by `MAX_INJECTION_BODY_BYTES`) + an optional `?wsdl` / `asyncapi.json|.yaml`
>   active probe gated by `DiscoveryPolicy.allow_active_probe`. Name it a P61/P63 deliverable. (Parse cap for a
>   crawl-fetched doc is `crawl.rs::MAX_BODY_BYTES`, not the harness const — cite by path.)
> - **[RT:detect-fold] (MAJOR · Overview/SOAP-01/GRPCWEB-01) — "feeds the v2 detect engine exactly as
>   OpenAPI/GraphQL" OVER-claims for POST-body families.** The shipped fold injects only concrete reachable
>   **GET endpoints** → `QueryParam`/`PathSegment`/`FormField` loci; the candidate extractor has **no
>   XML/protobuf body locus** (`candidate.rs:31-46`), so body-level injection into a SOAP envelope / protobuf
>   field is NOT wired into detection in v10. Fold: recovered SOAP/gRPC-Web ops fold as **endpoints +
>   adapter-`execute` targets**; body-level parameter injection is explicitly a **future family**
>   (`mutate` → `PolicyBlocked`). The honest v10 value is new reachable *surface* + honest coverage, not new
>   deep-injection loci.
> - **[RT:dep] (MAJOR · P60/P62) — `proto-grpcweb` def incomplete; protobuf graph UNVERIFIED.** Correct to
>   **`proto-grpcweb = ["proto", "dep:<protobuf>", "dep:base64"]`** — `base64` is `optional` (`Cargo.toml:99`)
>   and already in `Cargo.lock` via reqwest-multipart, so it adds **no new crate** (the `authvuln` precedent);
>   the "≤1 new crate" budget is spent only on the protobuf crate. Add a P62 gate: run `banned-dep-gate.sh`
>   over the real `--features proto-grpcweb` graph and assert no `*-sys`/`aws-lc*`/`h2` **before** the crate
>   pin lands — `prost`/`prost-reflect` banned-class-clean is **[UNVERIFIED at HEAD]**.
> - **[RT:unassessed] (MINOR · P60/P64) — the mapping is a 7-status lattice; add `Unassessed`.** The shipped
>   enum has a 7th status `CapabilityStatus::Unassessed` ("budget/reachability prevented assessment",
>   `capability.rs:44`; GraphQL maps budget-exhaustion to it, `harness.rs:509-513`). Since v10 uses per-family
>   `EnumBudget` partitions, exhaustion ⇒ `Unassessed`. Add it to the canonical mapping + the P64 "never
>   silently omitted" row list.
> - **[RT:scan-token] (MINOR · P62) — extend the scan token set for bespoke clients.** When `grpcweb.rs` lands,
>   add `hyper` / ` h2` / `TcpStream` / `std::net` to the `scan_protocol_file` token set (`sec_regression.rs:498-503`)
>   — the gRPC-Web hand-rolled-client temptation the reqwest-only token set misses; keep the per-adapter
>   `_bypass_direct_send` control fireable.
> - **[RT:body-type] (MINOR) — `ExecutableMessage.body` is `Option<String>`** (`mod.rs:132`), not `String`; the
>   "no type-widening" point stands (base64 is ASCII). **[RT:p60-split] (MINOR):** commit P60's cut — (a)
>   features + registry + `nm`/banned-dep gates; (b) the generic `Locus::ProtoBody` door ([RT:door]) +
>   send-monopoly scan extension + per-adapter negative controls — the door is the load-bearing item both P61
>   and P62 depend on, so it is a named, independently-verifiable sub-plan.

## Design forks & plan-time unknowns (resolve at the named phase plan)

- **[FORK:soap-door] (P60) — RESOLVED by [RT:door] toward a GENERIC door.** Land ONE
  `#[cfg(any(feature="proto-soap",feature="proto-grpcweb"))] Locus::ProtoBody { base, content_type: String,
  headers: Vec<(String,String)> }` (header allowlist enforced at construction — only `SOAPAction` /
  `x-grpc-web`), one `build_request` arm routed through `inject_as` (gate order inherited), serving BOTH
  SOAP (`text/xml`|`application/soap+xml`) and gRPC-Web (`application/grpc-web-text`). The per-family
  `Locus::SoapBody` option is rejected (it can't carry `x-grpc-web`, leaving P62 with un-scaffolded door
  work). Confirm the final shape at the P60 plan; candidate `anvil-design-options` only if the co-driver
  wants the allowlist/type tradeoff formally analyzed.
- **[FORK:grpcweb-crate] (P62 / STACK) — protobuf handling.** `prost` runtime (+ `prost-reflect` for a
  runtime FileDescriptorSet) vs a hand-rolled varint/length-delimited scanner. The 5-byte frame codec is
  trivial to hand-roll; the open question is message-field *decode*, which is only meaningful with a
  descriptor anyway. Whatever is chosen is `optional=true`, `default-features=false`, pure-Rust,
  banned-class-clean, gated under `proto-grpcweb`. **Never** `tonic`/`tonic-web`/`prost-build`/
  `tonic-build` (h2/aws-lc/`protoc`). Resolve at the P62 plan.
- **[FLAG:grpcweb-reflection] (P62) — reflection reachability.** `grpc.reflection.v1.ServerReflection`
  is a **bidirectional-streaming** RPC; gRPC-Web over HTTP/1.1 may only reach unary/server-stream ⇒
  reflection-based `import` may be `Degraded`/`Unavailable`. Default: descriptor-import `Supported` +
  reflection `Degraded`; verify the wire reachability at plan, ship honest coverage rather than guess.
- **[FLAG:retain-headers] (P60/P62) — likely NO `retain_headers` change** (contrast v9's CORS
  additive): `content-type` is already retained (branches gRPC-Web text vs binary); gRPC-`status` rides
  the body trailer frame; SOAP faults are HTTP-500 + body. Confirm at plan; if any header must be
  retained, gate the **whole const** and behavior-test both directions (the `nm` gate can't see a
  fn-local const).
- **[FLAG:soap-readsafe] (P61) — SOAP read-only classification.** Default destructive-gated (POST);
  classify a WSDL op read-only (routing `inject_as_gated(..., enforce_method_gate=false)` like GraphQL
  queries) only with a reliable side-effect-free signal — WSDL rarely proves it.
- **[FLAG:findings] (P64) — recovered-surface finding set + CWEs.** Which findings each family emits
  (exposed WSDL → CWE-651, reflection-enabled endpoint) vs left to the authz detectors (recovery is
  never itself an authz finding — GraphQL's stance, `graphql.rs:11-15`). Confirm at the close.

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default — with a LOCAL gate.** The
  default-feature `x86_64-unknown-linux-musl` build stays fully static; `proto-soap`/`proto-grpcweb`/
  `proto-asyncapi` are OFF by default, so the default `cargo tree -e no-dev` graph is **unchanged and
  adds no crate**. Each new feature pulls `proto` + at most one new `optional=true`, pure-Rust crate; no
  C / OpenSSL / native-tls / `aws-lc*` / `*-sys` in any graph; TLS stays rustls+ring. **Every v10 edit
  to an always-compiled file** (a `Locus` arm, `adapter_capability_table()`, any `retain_headers` touch)
  is wholly `#[cfg]`-gated with **zero un-gated lines**; a touched fn-local const is whole-const gated.
  Because binary-hash / `ldd` / reproducible legs are **CI-only** (no local musl toolchain — carried
  v4–v9 caveat), the **local, load-bearing** proof is the **`nm` cfg-coverage gate** (default rlib
  contains no `proto-*` v10 symbols) + an unchanged-default behavior test + `cargo tree -e no-dev`
  before==after.
- **Send-monopoly holds — ONE probe chokepoint, no bespoke client.** Every byte that leaves the process
  funnels through `src/detect/harness.rs` and the `scope → method → destructive → budget → rate` chain.
  Adapters introduce **zero** new `reqwest` / `.send(` / `.execute(` / `.upgrade(` / `into_websocket`
  tokens on a live line; recovery/framing/synthesis are pure; `execute` calls a sanctioned door (SOAP +
  gRPC-Web via the new POST-body door routed through `inject_as`; AsyncAPI ws via `ws_send`). The
  shipped recursive `src/protocol/**` source-scan (`tests/sec_regression.rs`, `collect_rs_files`) covers
  the new adapters **by construction** — its required-file set is extended to
  `soap.rs`/`grpcweb.rs`/`asyncapi.rs`, and each adapter ships a
  `#[cfg(feature="test-bypass")] _bypass_direct_send` firing negative control.
- **Black-box only; read-safe; parse-safe.** No target instrumentation; only externally observable
  signals (fetched docs, observed content-types + envelope/frame signatures, status, retained headers,
  bodies). No destructive/mutating probe — SOAP/gRPC-Web POSTs are method+destructive-gated by default;
  mutation/fuzzing campaigns are `PolicyBlocked`. The scanner's own parsing of untrusted wire formats is
  safe: XML is **XXE-safe by construction** (`quick-xml`, no external-entity/DTD resolution); all
  parsing is bounded by the shipped `MAX_INJECTION_BODY_BYTES` (10 MiB) cap; frame/doc parsers are
  bounds-checked and **panic-free on hostile input**.
- **Honest coverage — one canonical status mapping.** Every applicable family/binding reports a
  `CapabilityStatus`; **`NotObserved` is never `NotPresent`**. Canonical, test-enforced mapping:
  feature/precondition absent (no reachable WSDL; no gRPC-Web descriptor/reflection; a non-HTTP/WS
  broker binding) ⇒ `Unavailable`; recovered-but-not-exercised ⇒ `DiscoveryOnly`; partial (opaque
  protobuf without a descriptor; HTTP-streaming/SSE) ⇒ `Degraded`; destructive confirm gated off ⇒
  `PolicyBlocked`; fired-but-no-hit ⇒ `NotObserved`; confirmed ⇒ `Supported`; never omitted, never a
  false-clean. **No guessed protobuf field decode; no faked broker reach.** Each family ships a
  **firing negative control**.
- **Determinism.** Seeded `ChaCha` for any minted probe labels + `AtomicUsize` counters; **net-free**
  tests via in-process fixture servers (WSDL / SOAP / gRPC-Web / AsyncAPI / WS); per-family `EnumBudget`
  partitions so recovery never starves the shipped XSS / IDOR / v7 / v8 / v9 oracles.

## Phases

| # | Phase | Goal | Requirements | Success criteria |
|---|---|---|---|---|
| 60 | Foundation, module scaffold & shared send-door plumbing | The three off-by-default features (`proto-asyncapi` pulls `proto-ws`) + three honest stub adapters registered in `adapter_capability_table()` (order soap→grpcweb→asyncapi) + the shared gated POST-body door plumbing + extended send-monopoly scan + extended banned-dep matrix + the `nm` byte-unchanged gate — families 61–63 become additive adapter impls | ADAPTER-03, ADAPTER-04, BUILD-19 | 5 |
| 61 | SOAP / WSDL | WSDL 1.1/2.0 recovery + description-free discover + SOAP 1.1/1.2 synth/execute via the P60 door (destructive-gated) + XXE-safe parse with an entity-bomb firing control | SOAP-01, SOAP-02, SEC-11 | 5 |
| 62 | gRPC-Web | Panic-free HTTP/1.1 frame codec (BE len, `0x80` trailer, `-text` base64, `grpc-status` outcome) + descriptor `import` + honest reflection coverage (never a guessed decode) | GRPCWEB-01, GRPCWEB-02 | 5 |
| 63 | AsyncAPI | 2.6/3.0 doc recovery + ws/wss channels via reused `ws_send` + pub/sub `correlate` EffectLinks + first-class `Unavailable` broker bindings | ASYNCAPI-01, ASYNCAPI-02 | 4 |
| 64 | Honest output, safety, determinism & close | Six-family capability table across JSON/NDJSON/SARIF + send-monopoly scan over the three adapters + banned-dep matrix + byte-unchanged re-verify + net-free determinism suite + docs + security review + milestone audit | OUT-13, SEC-12, BUILD-20 | 5 |

### Phase 60 — Foundation, module scaffold & shared send-door plumbing

**Goal:** Land all shared v10 substrate + the send-door plumbing so families 61–63 are additive adapter
impls and the default binary is provably (locally) byte-unchanged. No family recovery/exercise logic yet
(honest stub adapters + the test scaffolding carry the phase). Mirrors v6 P33 / v7 P40 / v8 P46 / v9 P53.

**Requirements:** ADAPTER-03, ADAPTER-04, BUILD-19.

**Success criteria (observable):**
1. Three OFF-by-default features exist — `proto-soap = ["proto", "dep:<xml>"]`,
   `proto-grpcweb = ["proto", "dep:<protobuf>"]`, `proto-asyncapi = ["proto", "proto-ws"]` (the WS-door
   dependency, `[FLAG:retain-headers]`/§ARCH forces `proto-ws`); default `cargo build` compiles/links
   none of the v10 code; `cargo build --features proto-soap|proto-grpcweb|proto-asyncapi` (and combined)
   compiles; the default `cargo tree -e no-dev` graph is identical to v9 HEAD and adds **no crate**.
   (ADAPTER-03)
2. Three adapter submodules (`src/protocol/{soap,grpcweb,asyncapi}.rs`, each `#[cfg(feature="proto-*")]`,
   mirroring `openapi.rs`/`ws.rs`) exist, each implementing `capability_id` (`"soap"`/`"grpcweb"`/
   `"asyncapi"`) + an honest all-`Unavailable`/`DiscoveryOnly` `report_capability`; `adapter_capability_table()`
   (`mod.rs:44-85`) is extended in deterministic order **soap→grpcweb→asyncapi appended after websocket**
   (the v6 golden order unchanged; feature-off ⇒ a single `Unavailable` row, never omitted) and its doc
   comment updated; the adapters are `--scan`-selectable by `capability_id`. Reserved per-family
   `EnumBudget` partitions added only under the v10 features. (ADAPTER-03)
3. The shared gated POST-body door plumbing exists ([FORK:soap-door]): a new gated door (new `Locus`
   variant vs XmlBody-widen) for SOAP (caller content-type `text/xml`|`application/soap+xml` + optional
   `SOAPAction`) and gRPC-Web (`application/grpc-web-text` + `x-grpc-web`, **no `te:trailers`**), routed
   through `inject_as` so `scope→method→destructive→budget→rate` is inherited verbatim; AsyncAPI reuses
   `Harness::ws_send` (no new door). Any `retain_headers` touch is whole-const gated + behavior-tested
   both directions; the default retained set is byte-unchanged. All wholly `#[cfg]`-gated, zero un-gated
   lines. (ADAPTER-04)
4. The send-monopoly source-scan is extended: `tests/sec_regression.rs`'s `scan_protocol_file`
   required-file set grows to include `soap.rs`/`grpcweb.rs`/`asyncapi.rs`; each new adapter ships a
   `#[cfg(feature="test-bypass")] _bypass_direct_send` firing negative control (a direct send there MUST
   fire under `--features test-bypass`). (BUILD-19 / SEC-12 spine)
5. BUILD-19: the local **`nm` cfg-coverage gate** passes (default rlib has no `proto-soap`/`-grpcweb`/
   `-asyncapi` v10 symbols) + an unchanged-default behavior test; `scripts/banned-dep-gate.sh` is
   extended (the three features added to `PROTO_FEATURES` + the combined-graph assertion; the explicit
   `serde_yaml|serde_yml|libxml` name-grep extended to the new graphs) and PASSes with a firing negative
   control — asserting `openssl`/`aws-lc*`/`native-tls`/`*-sys` absent in each new feature graph AND
   combined.

**Notes / risk:** high — the milestone's risk peak (all shared substrate + the send-door plumbing + the
byte-unchanged proof + the dep decisions). Plan as **multiple sub-plans** if the door plumbing + registry
+ dep/gate work split cleanly. Resolve [FORK:soap-door] + [FORK:grpcweb-crate] enough to scaffold; final
crate pins land with their families.

### Phase 61 — SOAP / WSDL (most tractable: XML-over-HTTP/1.1 POST)

**Goal:** The first family — plain XML-over-HTTP/1.1 POST, closest to the shipped `XmlBody` arm; no binary
framing. Validates the door + coverage + negative-control contract on the highest-yield family first.

**Requirements:** SOAP-01, SOAP-02, SEC-11.

**Success criteria (observable):**
1. The SOAP adapter `import`s a fetched WSDL 1.1/2.0 doc into `RecoveredOperation`s (operation name,
   `soapAction`, port `address` endpoint, binding style) and `discover`s description-free from observed
   surface (`?wsdl` URLs, `text/xml`/`application/soap+xml` bodies, SOAP-envelope signatures — mirrors
   `openapi::recover_from_surface`). A spec-only op is `reachable:false`/`DiscoveryOnly` (never asserted
   reachable, `openapi.rs` H3 honesty). Recovered ops fold into the crawl surface for the v2 detect
   engine. (SOAP-01)
2. The SOAP adapter `synthesize`s a SOAP 1.1 (`text/xml` + required `SOAPAction`) / 1.2
   (`application/soap+xml`) envelope, `execute`s it via the P60 door (destructive-gated by default;
   [FLAG:soap-readsafe]), and `normalize`s the response (HTTP 200 success vs HTTP 500 + `<soap:Fault>`).
   `mutate` (envelope fuzzing) ⇒ `PolicyBlocked`. Firing negative control + net-free in-process WSDL/SOAP
   fixture. (SOAP-02)
3. SEC-11: the scanner's own WSDL/SOAP XML parse is **XXE-safe** — `quick-xml` (≥ 0.41, RUSTSEC-2026-0194
   pin) with no external-entity/DTD resolution, bounded by the 10 MiB cap. A firing negative control (a
   WSDL carrying `<!ENTITY … SYSTEM "file:///…">` + a nested-entity/billion-laughs body ⇒ **no** file
   read, **no** egress, **no** OOM, entity text inert) fires; the `proto-soap` graph is asserted free of
   `libxml`/`*-sys`/any C XML binding. (CWE-611/776)
4. Honest coverage threaded: `Unavailable` when no WSDL is reachable; `DiscoveryOnly` for recovered-not-
   exercised ops; per-op status never omitted.
5. `[FLAG:soap-door]`/`[FLAG:soap-readsafe]` resolved at the P61 plan (new `Locus::SoapBody` recommended;
   destructive-gated default) and recorded as typed `gate_result`s.

**Notes / risk:** medium — the XXE own-goal (Pitfall 1) is the load-bearing safety check; the door
mechanism + read-safety classification are the plan-time calls; the recovery pattern mirrors OpenAPI.

### Phase 62 — gRPC-Web (framing + reflection)

**Goal:** The binary-framing family — HTTP/1.1 length-prefixed frames + reflection-recovery nuance; lands
after the door pattern is proven. The risk is concentrated in **panic-free framing on hostile bytes** and
**honest schema coverage** (no guessed protobuf decode).

**Requirements:** GRPCWEB-01, GRPCWEB-02.

**Success criteria (observable):**
1. The gRPC-Web adapter `discover`s endpoints schema-free from `application/grpc-web*` content-types +
   `/pkg.Service/Method` path structure (always honest), and `import`s a FileDescriptorSet into
   service/method/field facts **only when a real descriptor is available** (reflection reachable, or an
   operator-supplied descriptor). No descriptor ⇒ `Degraded`/`DiscoveryOnly` (paths recovered, fields NOT
   decoded — never a guessed field); reflection off/unreachable ⇒ `Unavailable`, never a silent gap.
   ([FLAG:grpcweb-reflection]; GRPCWEB-01)
2. The gRPC-Web adapter `synthesize`s a length-prefixed request frame (5-byte prefix = 1 flag + 4-byte
   **big-endian** length), carried as base64 `application/grpc-web-text` so `ExecutableMessage.body` stays
   a `String` (no trait type-widening); `execute`s via the P60 door (`x-grpc-web`, **no `te:trailers`**,
   destructive-gated); `normalize`s framed response bytes with **bounds-checked, panic-free** parsing
   (bail if a declared length exceeds the buffer; last frame flag byte MSB `0x80` = the trailers frame),
   reading the outcome from the trailer's `grpc-status` (decimal ASCII; `0` = OK) — **not** the HTTP
   status (almost always 200). `mutate` ⇒ `PolicyBlocked`. (GRPCWEB-02)
3. Net-free fixtures cover binary + `-text` variants, a trailer-only response, a **truncated/oversized
   frame ⇒ no panic**, an error `grpc-status` under HTTP 200, and (if bit-0 set) a compressed payload ⇒
   `Degraded` (not garbage). Firing negative control (a schemaless/opaque endpoint reports `Degraded`,
   never a field-level finding).
4. `[FORK:grpcweb-crate]` resolved at the P62 plan (prost-runtime + prost-reflect vs hand-roll; whatever
   is chosen is optional/pure-Rust/banned-class-clean; **no** tonic/prost-build/protoc) and recorded as a
   typed `gate_result`; the banned-dep matrix re-verified for the `proto-grpcweb` graph.
5. `[FLAG:retain-headers]` confirmed: no `retain_headers` change (content-type already retained; status in
   the body) — or, if a header must be retained, whole-const gated + behavior-tested both directions.

**Notes / risk:** high — the panic-on-hostile-body class (the v7-close char-boundary lesson) + the
protobuf-opacity honesty (Pitfall 5/6) are the care points; framing wire facts are HIGH-confidence, the
reflection reachability verdict is the open question.

### Phase 63 — AsyncAPI (WS-door reuse + honest broker coverage)

**Goal:** Mostly reuse of `ws_send`; the interesting work is honest "most bindings are out of reach"
coverage + the pub/sub `correlate` edges.

**Requirements:** ASYNCAPI-01, ASYNCAPI-02.

**Success criteria (observable):**
1. The AsyncAPI adapter `import`s a **2.6 and 3.0** doc (handling the 3.0 restructure — `operations` with
   `action: send|receive`, channel `address`, `messages`, server `host`/`pathname`/`protocol`) into
   channels/operations/messages/servers; `discover`s `asyncapi.json`/`.yaml` docs + `ws://`/`wss://`
   channel endpoints (deduped vs the shipped WS adapter). YAML parse reuses the in-graph `serde_norway`
   backend (via `oas3`) or `serde_json` — **never `serde_yaml`/`serde_yml`**. Recovered ws/http ops fold
   into the crawl surface. (ASYNCAPI-01)
2. The AsyncAPI adapter `execute`s a `ws`/`wss`-bound channel via the reused `Harness::ws_send` (an
   `http`-bound channel via `inject_json`); `correlate` emits pub/sub `EffectLink`s (DEPS-01 — a channel
   is a producer→consumer edge by construction). (ASYNCAPI-02)
3. **Kafka/MQTT/AMQP/NATS bindings are first-class `Unavailable`** (no broker transport in a black-box
   HTTP/WS crawler — never a family-level `Supported`, never a silent omission); HTTP-streaming/SSE ⇒
   `Degraded`. Firing negative control + net-free in-process WS/doc fixture.
4. Honest coverage: `Unavailable` when no AsyncAPI doc is discovered; per-binding status never omitted;
   2.x-vs-3.0 skew handled (a 2.x `publish`/`subscribe` doc recovers correctly, not silently mis-mapped).

**Notes / risk:** low–medium — mostly WS-door reuse; the care is honest broker coverage (never faked) and
the 2.x/3.0 document-shape skew.

### Phase 64 — Honest output, safety, determinism & close

**Goal:** The shipped close pattern (v7 P45 / v8 P52 / v9 P59) — render honest coverage, prove the
guardrails at the locally-provable bar, run the net-free determinism suite + scope/consent docs, and
close.

**Requirements:** OUT-13, SEC-12, BUILD-20.

**Success criteria (observable):**
1. OUT-13: the six-family adapter-capability table + any recovered-surface findings serialize across
   JSON / NDJSON / SARIF 2.1.0 relying only on the shipped `rule_for` auto-derivation (candidate
   kinds/CWEs confirmed — [FLAG:findings]; e.g. exposed WSDL → CWE-651); the table renders in every
   format in deterministic order (openapi→graphql→websocket→soap→grpcweb→asyncapi);
   `Unavailable`/`Degraded`/`DiscoveryOnly`/`PolicyBlocked`/`NotObserved` rows never silently omitted
   (test-enforced). Recovery is never itself an authz finding.
2. SEC-12: the `src/protocol/**` send-monopoly source-scan (covers the three new adapters by construction
   — recursive `collect_rs_files`; required-file set extended in P60) stays green, with a **per-adapter
   firing negative control** (a rogue direct send in each MUST fire under `test-bypass`); a parse-safety
   test asserts no target-supplied bytes (hostile WSDL / frame / doc) cause a panic or out-of-scope egress
   (composes with SEC-11); mutation/message-fuzz confirms stay `PolicyBlocked`.
3. BUILD-19 re-verified: the default musl static binary is byte-unchanged (`nm` cfg-coverage gate +
   unchanged-default behavior test; `cargo tree -e no-dev` default graph unchanged); the banned-dep-class
   matrix over the `proto-soap`/`proto-grpcweb`/`proto-asyncapi` (+ combined) graphs PASSes with a firing
   negative control + the explicit `serde_yaml|serde_yml|libxml` name-grep.
4. BUILD-20: a deterministic, network-free test suite covers every adapter path (seeded RNG, in-process
   fixture servers for WSDL/SOAP/gRPC-Web/AsyncAPI/WS) with a **firing negative control per family**; the
   three feature sets build + test green individually and combined; docs (README + ARCHITECTURE) refreshed
   for the three families, the new `--scan` names, the finding kinds/CWEs, the honest per-binding-coverage
   semantics, and a **scope / consent / RoE** note; release reproducible (CI).
5. Independent **security review** (`security-engineer`) + **MILESTONE-AUDIT** (architect, system re-read)
   both PASS; MILESTONES.md updated; `docs/` refreshed by the archaeologist.

**Notes / risk:** medium — the close aggregates the honesty + parse-safety + determinism gates; the
security review of the untrusted-wire-parsing surface (XXE, framing panics) is the load-bearing check.

## Coverage validation

All 13 v10.0 requirements are mapped to exactly one phase; 100% coverage:

| REQ-ID | Phase |
|---|---|
| ADAPTER-03, ADAPTER-04, BUILD-19 | 60 |
| SOAP-01, SOAP-02, SEC-11 | 61 |
| GRPCWEB-01, GRPCWEB-02 | 62 |
| ASYNCAPI-01, ASYNCAPI-02 | 63 |
| OUT-13, SEC-12, BUILD-20 | 64 |

_(BUILD-19 is established in P60 and re-verified at close (P64); SEC-12's send-monopoly scan extension is
scaffolded in P60 and proven at P64; the honest-coverage mapping is the P60 spine each family threads.)_
