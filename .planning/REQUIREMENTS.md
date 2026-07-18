# Requirements: EvoCrawl (Rust) — v10.0 New protocol families

Milestone type: **brownfield build** on the shipped v1.0–v9.0 foundation. Extend the v6
protocol-reconstruction layer with three new black-box `ProtocolAdapter` families — **SOAP/WSDL**,
**gRPC-Web**, and **AsyncAPI** — so the crawler reaches enterprise-SOAP, modern-gRPC-Web, and
event-driven API surface it is currently blind to. Each family is one implementation of the shipped
§9.2 `ProtocolAdapter` trait (`src/protocol/mod.rs:161-225`), behind its own OFF-by-default cargo
feature; recovery/synthesis stay **pure**, and the only I/O (`execute`) flows through the one gated
`Harness` (`src/detect/harness.rs`). Recovered operations feed the crawl frontier + the v2 detect
engine exactly as OpenAPI/GraphQL recovery already do. North-star §protocol-families; governed by the
**8 adoption guardrails** (`docs/ideal_modern_dast_architecture_REVIEW.md`).

Grounded in `.planning/research/v10/` (SUMMARY + STACK + FEATURES + ARCHITECTURE + PITFALLS, all
source-cited, code-verified, seams read at HEAD).

## Milestone scope (co-driver, LOCKED at kickoff)

- **Three families:** SOAP/WSDL, gRPC-Web, AsyncAPI — "light": no heavy HTTP/2 transport work.
- **Reachability gradient (fixes the risk-first order):** SOAP fully black-box reachable (highest
  yield, lands first) > gRPC-Web transport-reachable but schema recovery is the wall > AsyncAPI
  doc-recoverable but half its transports are out of a crawler's reach.
- **Full gRPC over HTTP/2 is OUT** (needs the banned `h2`/`aws-lc` class; reqwest here has no http2
  compiled). gRPC-**Web** over HTTP/1.1 is the scope.

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v10 code sits behind
   NEW OFF-by-default cargo features — **`proto-soap = ["proto", "dep:<xml>"]`**,
   **`proto-grpcweb = ["proto", "dep:<protobuf>", "dep:base64"]`** (`base64` is already in `Cargo.lock` via
   reqwest-multipart ⇒ no new crate; `[RT:dep]`), and **`proto-asyncapi = ["proto", "proto-ws", "dep:serde_norway"]`**
   (reuses the WS door ⇒ must activate `proto-ws`; `serde_norway` is AsyncAPI's one new crate for YAML — it is
   NOT reachable via `oas3`, `[RT:asyncapi-yaml]`). Each pulls `proto` + **at most one new `optional=true`, pure-Rust,
   banned-class-clean crate**. The whole `src/protocol/**` tree is already `#[cfg(feature="proto")]`
   -gated (`lib.rs:48-49`), so nothing v10 adds compiles into `default = ["jstier2"]`. `cargo tree -e
   no-dev` default graph adds **no crate** and stays byte-unchanged; **no C / OpenSSL / native-tls /
   `aws-lc*` / `*-sys`** in any graph (TLS stays rustls+ring). Every v10 edit to an always-compiled
   file (a `Locus` arm, a `retain_headers` touch, `adapter_capability_table()`) is wholly `#[cfg]`
   -gated with zero un-gated lines; a fn-local const touched (e.g. `retain_headers`) is gated as a
   **whole const** (the `nm` gate can't see it — a behavior test is load-bearing). The **local**
   byte-unchanged proof is the `nm` cfg-coverage gate (default rlib has no `proto-soap`/`-grpcweb`/
   `-asyncapi`-only symbols) + an unchanged-default behavior test; binary-hash / `ldd` /
   reproducible-release legs are **CI-only** (carried v4/v6/v7/v8/v9 caveat).
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every byte that leaves the
   process funnels through the harness `scope → method → destructive → budget → rate` chain. Adapters
   under `src/protocol/**` construct **no** HTTP/WS client and introduce **no** new `reqwest` /
   `.send(` / `.execute(` / `.upgrade(` / `into_websocket` tokens on a live line — recovery/framing/
   synthesis are pure; `execute` calls a sanctioned Harness door. SOAP + gRPC-Web each route through a
   new gated POST-body door (routed via `inject_as`, gate order inherited verbatim); AsyncAPI's ws
   binding reuses `Harness::ws_send`. The shipped recursive `src/protocol/**` source-scan
   (`tests/sec_regression.rs`) covers the new adapters by construction; its required-file set is
   extended to `soap.rs`/`grpcweb.rs`/`asyncapi.rs`, and each adapter ships a
   `#[cfg(feature="test-bypass")] _bypass_direct_send` firing negative control.
3. **Black-box only; read-safe; non-destructive.** No target instrumentation. Recovery uses only
   externally observable signals (fetched WSDL / AsyncAPI docs, observed content-types + envelope /
   frame signatures, status, retained headers, response bodies). No probe is destructive: SOAP/
   gRPC-Web sends are POST → gated behind method+destructive by default (an op is classified read-only
   only with a reliable side-effect-free signal); mutation / envelope- / message-fuzzing campaigns are
   `PolicyBlocked` (a future family).
4. **The scanner's own untrusted-wire parsing is safe.** v10 is the first time target-controlled XML
   (WSDL/SOAP), protobuf frames, and AsyncAPI docs enter the scanner's own process. The XML reader is
   **XXE-safe by construction** (`quick-xml`: no external-entity / DTD resolution); all parsing is
   bounded by the shipped `MAX_INJECTION_BODY_BYTES` (10 MiB) cap; frame/doc parsers are
   bounds-checked and **panic-free on hostile input** (no slice-past-end, no unbounded expansion).
5. **Honesty first — one canonical `CapabilityStatus` mapping.** Every applicable family/binding
   reports an honest status (`src/capability.rs`); **`NotObserved` is never `NotPresent`**:
   feature/precondition absent (no reachable WSDL; no gRPC-Web descriptor/reflection; a non-HTTP/WS
   broker binding) ⇒ `Unavailable`; recovered-but-not-exercised ⇒ `DiscoveryOnly`; partial (opaque
   protobuf without a descriptor; HTTP-streaming/SSE) ⇒ `Degraded`; destructive confirm gated off ⇒
   `PolicyBlocked`; fired-but-no-hit ⇒ `NotObserved`; confirmed ⇒ `Supported`. **No guessed protobuf
   field decode; no faked broker reach.** Each family ships a **firing negative control**.
6. **Determinism.** Seeded `ChaCha` for any randomized probe labels + `AtomicUsize` counters;
   **net-free** tests via in-process fixture servers (WSDL / SOAP / gRPC-Web / AsyncAPI / WS);
   per-family `EnumBudget` partitions so recovery never starves the shipped XSS / IDOR / v7 / v8 / v9
   oracles.

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: SOAP, GRPCWEB, ASYNCAPI. **Extended** from v1–v9:
ADAPTER (v6 §9.2 contract), OUT, SEC, BUILD (numbering continues).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) reqs — all VALIDATED and SHIPPED.** See `.planning/MILESTONES.md` / `MILESTONE-AUDIT.md`.
> Not re-listed here.

> **Red-team folds (v10.0):** `.planning/ROADMAP-REDTEAM-v10.md` (verdict SHIP-WITH-CHANGES, coverage 13/13,
> 1 blocker / 6 majors / 4 minors) is folded into `ROADMAP.md` as AUTHORITATIVE amendments and amends the
> requirement text below where it diverges: `[RT:asyncapi-yaml]` (AsyncAPI YAML needs its own `dep:serde_norway`
> — NOT via `oas3`), `[RT:door]` (P60 lands ONE generic `Locus::ProtoBody` door for BOTH SOAP + gRPC-Web),
> `[RT:grpcweb-status]` (gRPC-Web DOES need a `retain_headers` additive — `grpc-status`/`grpc-message` for
> trailers-only errors; refactor the whole-const pair to compose with `authvuln`), `[RT:grpcweb-binary]`
> (`grpc-web-text` is FORCED by the harness's `from_utf8_lossy` read — binary bodies ⇒ `Degraded`),
> `[RT:wsdl-fetch]` (SOAP/AsyncAPI need an `enrich_surface`-style harness-`observe` fetch method — `discover`/
> `import` are pure), `[RT:detect-fold]` (recovered POST-body ops fold as endpoints + `execute` targets, NOT
> body-injection loci — that is a future family), `[RT:dep]` (verify `prost`/`prost-reflect` banned-class-clean
> over the real graph before pinning), `[RT:unassessed]` (add the 7th status `Unassessed` to the coverage
> mapping).

## v10.0 Requirements

### ADAPTER — feature, module scaffold & shared send-door plumbing (extends v6 §9.2)

- [ ] **ADAPTER-03**: Three new OFF-by-default cargo features — `proto-soap = ["proto", "dep:<xml>"]`,
  `proto-grpcweb = ["proto", "dep:<protobuf>", "dep:base64"]`, `proto-asyncapi = ["proto", "proto-ws", "dep:serde_norway"]` — and three
  new adapter submodules (`src/protocol/{soap,grpcweb,asyncapi}.rs`, each `#[cfg(feature="proto-*")]`,
  mirroring `openapi.rs`/`ws.rs`) exist. Each implements the `ProtocolAdapter` trait with its
  `capability_id` (`"soap"` / `"grpcweb"` / `"asyncapi"`) + an honest `report_capability`, and is
  registered into `adapter_capability_table()` (`mod.rs:44-85`) in a **new deterministic order
  soap→grpcweb→asyncapi appended after websocket** (the v6 three keep their golden order); a
  feature-disabled family contributes a single `Unavailable` row, never a silent omission. The
  adapters are `--scan`-selectable by `capability_id`. `default = ["jstier2"]` unchanged ⇒ default
  binary byte-unchanged (BUILD-19 proves it locally).
- [ ] **ADAPTER-04**: The shared gated send-door plumbing exists so families 61–63 are additive:
  SOAP + gRPC-Web each get a new `#[cfg(feature="proto-soap")]` / `#[cfg(feature="proto-grpcweb")]`
  POST-body door (a new `Locus` variant, or a cfg-widened generalization of the `oast` `XmlBody` arm —
  resolved at the P61 plan) that lets the caller set the content-type + a small fixed header allowlist
  (`SOAPAction` for SOAP; `x-grpc-web` for gRPC-Web — **no `te:trailers`**) and routes through
  `inject_as`, preserving `scope→method→destructive→budget→rate` verbatim. AsyncAPI reuses
  `Harness::ws_send` (no new door; hence `proto-asyncapi ⇒ proto-ws`). Any `retain_headers` touch is
  whole-const gated and behavior-tested both directions; the default retained set is byte-unchanged
  (research: likely no change needed — content-type is already retained, gRPC-status rides the body).

### SOAP — SOAP/WSDL adapter

- [ ] **SOAP-01**: The SOAP adapter recovers operations from a target: `import` parses a fetched WSDL
  1.1/2.0 document into `RecoveredOperation`s (operation name, `soapAction`, port `address` endpoint,
  binding style); `discover` performs description-free recovery from observed surface signals (`?wsdl`
  URLs, `text/xml` / `application/soap+xml` bodies, SOAP-envelope signatures — mirrors
  `openapi::recover_from_surface`). A spec-only operation is reported `reachable:false` /
  `DiscoveryOnly` (never asserted reachable, mirroring `openapi.rs` H3 honesty). Recovered operations
  are folded into the crawl surface for the v2 detect engine.
- [ ] **SOAP-02**: The SOAP adapter exercises a recovered operation: `synthesize` builds a SOAP 1.1
  (`text/xml` + required `SOAPAction`) or SOAP 1.2 (`application/soap+xml`) envelope `ExecutableMessage`;
  `execute` sends it via the ADAPTER-04 door (destructive-gated by default — a SOAP POST requires
  `--allow-destructive` unless a reliable read-safe signal classifies the op read-only); `normalize`
  classifies the response (HTTP 200 success vs HTTP 500 + `<soap:Fault>`). `mutate` (envelope/parameter
  fuzzing) is `PolicyBlocked`. Firing negative control + net-free in-process WSDL/SOAP fixture.
- [ ] **SEC-11**: The scanner's own WSDL/SOAP XML parsing is **XXE-safe**: no external-entity or DTD
  expansion (a hostile WSDL cannot read a local file or SSRF the scanner host), parsing bounded by the
  10 MiB body cap, and inert on an entity-bomb ("billion laughs"). Verified by a firing negative
  control fixture (a WSDL carrying `<!ENTITY … SYSTEM "file:///…">` + a nested-entity body ⇒ no file
  read, no egress, no OOM, entity text treated as inert) and a `proto-soap`-graph assertion that
  `libxml`/`*-sys`/any C XML binding is absent (CWE-611 / CWE-776).

### GRPCWEB — gRPC-Web adapter

- [ ] **GRPCWEB-01**: The gRPC-Web adapter recovers services/methods and reports **honest schema
  coverage**: `discover` recognizes gRPC-Web endpoints from `application/grpc-web*` content-types +
  `/pkg.Service/Method` path structure (schema-free, always honest); `import` decodes a FileDescriptorSet
  into service/method/field facts **only when a real descriptor is available** (server reflection
  reachable, or an operator-supplied descriptor). Without a descriptor the payload is structurally
  opaque ⇒ `Degraded`/`DiscoveryOnly` (endpoint + method paths recovered, fields NOT decoded) — **never
  a guessed field decode**. Reflection unreachable / off ⇒ `Unavailable`, never a silent gap.
- [ ] **GRPCWEB-02**: The gRPC-Web adapter frames and exercises a call over HTTP/1.1: `synthesize`
  builds a length-prefixed request frame (5-byte prefix = 1 flag byte + 4-byte big-endian length),
  carried as the base64 `application/grpc-web-text` wire variant — **forced**, not a convenience: the harness
  read path is `from_utf8_lossy`, so a binary `application/grpc-web` body is unrecoverable (`[RT:grpcweb-binary]`);
  the `Option<String>` body needs no type-widening (base64 is ASCII). `execute` POSTs via the ADAPTER-04 door (`x-grpc-web`, **no `te:trailers`**,
  destructive-gated); `normalize` parses framed response bytes with **bounds-checked, panic-free**
  framing (bail if a declared length exceeds the buffer; the last frame's flag byte MSB `0x80` is the
  trailers frame), reading the outcome from `grpc-status` (decimal ASCII; `0` = OK) — from the body trailer
  frame, OR for a **trailers-only** error from the retained `grpc-status`/`grpc-message` HTTP headers under 200
  (the `proto-grpcweb` `retain_headers` additive, `[RT:grpcweb-status]`) — **not** the HTTP status. `mutate`
  (message-field fuzzing) is `PolicyBlocked`. `normalize` treats any body that fails base64-decode as `Degraded`
  (never parses it as a frame). Firing negative control + net-free fixtures (`-text`; a binary response to a
  `-text` request ⇒ `Degraded`, no panic; truncated/oversized frame ⇒ no panic; a trailers-only error with
  `grpc-status` in HTTP headers under 200 read correctly).

### ASYNCAPI — AsyncAPI adapter

- [ ] **ASYNCAPI-01**: The AsyncAPI adapter recovers an event-driven API from a document: `import`
  parses an AsyncAPI **2.6 and 3.0** doc (handling the 3.0 restructure — `operations` with
  `action: send|receive`, channel `address`, `messages`, server `host`/`pathname`/`protocol`) into
  channels/operations/messages/servers; `discover` finds `asyncapi.json`/`.yaml` docs + `ws://`/`wss://`
  channel endpoints (deduped against the shipped WS adapter). Recovered ws/http operations are folded
  into the crawl surface. AsyncAPI YAML parsing uses the optional `serde_norway` crate — AsyncAPI's one new dep,
  activated by `proto-asyncapi` (**NOT** reachable via `oas3`; `[RT:asyncapi-yaml]`) — and `.json` via the
  in-graph `serde_json`; **never `serde_yaml`/`serde_yml`** (hard-banned).
- [ ] **ASYNCAPI-02**: The AsyncAPI adapter exercises reachable bindings and reports honest per-binding
  coverage: `execute` sends to a `ws`/`wss`-bound channel via the reused `Harness::ws_send` (an
  `http`-bound channel via `inject_json`); `correlate` emits pub/sub `EffectLink`s (DEPS-01 — a channel
  is a producer→consumer edge by construction). **Kafka/MQTT/AMQP/NATS bindings are first-class
  `Unavailable`** (no broker transport in a black-box HTTP/WS crawler — never a family-level
  `Supported`, never a silent omission); HTTP-streaming/SSE ⇒ `Degraded`. Firing negative control +
  net-free in-process WS/doc fixture.

### OUT — Honest v10 output (extends v1–v9 OUT)

- [ ] **OUT-13**: The six-family adapter-capability table + any recovered-surface findings serialize
  across JSON / NDJSON / SARIF 2.1.0 relying only on the shipped `src/detect/sarif.rs::rule_for`
  auto-derivation (a finding emits its `kind` + severity + CWE and the rule is auto-derived — candidate
  kinds/CWEs confirmed at P64, e.g. exposed WSDL → CWE-651). The `adapter_capability_table()` renders
  in every format in deterministic order (openapi→graphql→websocket→soap→grpcweb→asyncapi);
  `Unavailable` / `Degraded` / `DiscoveryOnly` / `PolicyBlocked` / `NotObserved` rows are never silently
  omitted (test-enforced). Recovery is never itself an authz finding (GraphQL's stance).

### SEC — v10 egress stays safe, scoped & parse-safe (extends v1–v9 SEC)

- [ ] **SEC-12**: All v10 adapters obey the shipped safety + scoping model: every request goes through
  the one harness chokepoint (**zero** new client-construction / `reqwest` / `.send(` / `.execute(` /
  `.upgrade(` / `into_websocket` tokens on a live line in `src/protocol/{soap,grpcweb,asyncapi}.rs`);
  recovery/synthesis are pure; sends are read-safe (mutating POST/message confirms `PolicyBlocked` /
  behind `--allow-destructive`); the shipped recursive `src/protocol/**` send-monopoly source-scan is
  **extended** (required-file set grows to the three new adapters) and stays fireable, verified by (a)
  the scan staying green, (b) a per-adapter `_bypass_direct_send` firing negative control (a rogue
  direct send MUST fire under `test-bypass`). No target-supplied bytes cause a panic or an
  out-of-scope egress (composes with SEC-11).

### BUILD — Packaging, determinism & release (extends v1–v9 BUILD)

- [ ] **BUILD-19**: The default musl static binary is **byte-unchanged** by v10 — `proto-soap` /
  `proto-grpcweb` / `proto-asyncapi` are OFF by default; `cargo tree -e no-dev` default graph unchanged
  and adds **no crate**. The banned-dep-class gate (`scripts/banned-dep-gate.sh`) is **extended** to add
  the three new features to `PROTO_FEATURES` + the combined-graph assertion, asserts
  `openssl`/`aws-lc*`/`native-tls`/`*-sys` absent in each new feature graph AND the combined graph, and
  the explicit name-grep is extended to catch `serde_yaml`/`serde_yml`/`libxml` in the new graphs
  (pure-Rust banned crates are invisible to the `*-sys` regex); the gate stays green with a firing
  negative control. The **local** byte-unchanged proof is the `nm` cfg-coverage gate (default rlib has
  no `proto-*` v10 symbols) + an unchanged-default behavior test (incl. any `retain_headers` touch,
  both directions).
- [ ] **BUILD-20**: A deterministic, network-free test suite covers every adapter path (seeded RNG for
  any minted labels, in-process fixture servers for WSDL/SOAP/gRPC-Web/AsyncAPI/WS, bounded flows) with
  a **firing negative control per family**; the `proto-soap` / `proto-grpcweb` / `proto-asyncapi`
  feature sets build + test green individually and combined (feature unification differs). Docs (README
  + ARCHITECTURE) are refreshed for the three families, the new `--scan` names, the new finding
  kinds/CWEs, the honest per-binding-coverage semantics, and a **scope / consent / RoE** note. The
  release (default binary + the feature-gated artifacts) is reproducible (CI).

## Future Requirements (deferred to later milestones)

- **Business-logic / workflow families** (typed invariants, workflow bypass, source-to-sink chains) — next milestone.
- **Full gRPC over HTTP/2** — needs the banned `h2`/`aws-lc` transport class; gRPC-Web is the v10 scope.
- **Protocol mutation / fuzzing campaigns** (SOAP envelope, protobuf field, AsyncAPI message) —
  destructive; `PolicyBlocked` in v10, a future family behind `allow_destructive` + cleanup.
- **Non-HTTP broker transports** (Kafka / MQTT / AMQP / NATS) — no broker transport in a black-box
  HTTP/WS crawler; first-class `Unavailable` in v10.
- **Evolutionary API/schema operation discovery** (GA ↔ protocol-recovery cooperative loop) — planned future milestone.

## Out of Scope (v10.0, with reasoning)

- **Full gRPC over HTTP/2 / a second HTTP or WS client** — send-monopoly + banned-class (h2/aws-lc);
  reqwest here has no http2. gRPC-Web rides the existing HTTP/1.1 client through the Harness.
- **A guessed protobuf decode without a descriptor** — protobuf is non-self-describing; opaque
  payloads report `Degraded`/`Unavailable`, never invented fields.
- **Broker (Kafka/MQTT/AMQP/NATS) transport** — out of a black-box HTTP/WS crawler's reach; honest
  `Unavailable`.
- **Destructive / state-mutating confirmations** — blocked by the method+destructive gate; recovery +
  read-safe execution only unless `--allow-destructive`.
- **A C XML library** (`libxml`) or `serde_yaml`/`serde_yml` — banned dep class / hard-banned; XML =
  `quick-xml`, YAML = the in-graph `serde_norway` backend.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

## Traceability

| REQ-ID | Phase |
|---|---|
| ADAPTER-03, ADAPTER-04, BUILD-19 | 60 |
| SOAP-01, SOAP-02, SEC-11 | 61 |
| GRPCWEB-01, GRPCWEB-02 | 62 |
| ASYNCAPI-01, ASYNCAPI-02 | 63 |
| OUT-13, SEC-12, BUILD-20 | 64 |

_v10.0 requirement count: 13 (ADAPTER 2, SOAP 2, GRPCWEB 2, ASYNCAPI 2, OUT 1, SEC 2, BUILD 2). SEC-11 (XXE-safe parse) is grouped with the SOAP phase (61); SEC-12 / BUILD-20 / OUT-13 close in phase 64._
