# v10.0 Research — ARCHITECTURE dimension

**Project:** EvoCrawl (Rust DAST security web crawler/scanner)
**Milestone:** v10.0 — New protocol families (SOAP/WSDL, gRPC-Web, AsyncAPI) as v6-style feature-gated `ProtocolAdapter`s over the existing HTTP door
**Dimension:** Architecture — how the 3 families plug into the shipped spine (`ProtocolAdapter` contract + `Harness` send-monopoly + `capability.rs` honesty registry) under the byte-unchanged + send-monopoly invariants
**Researched:** 2026-07-18
**Confidence:** HIGH on integration facts (every seam verified at HEAD, file:line cited); MEDIUM on send-door proposals (new-method-vs-cfg-widen calls) and per-family layout, which are settled at phase-plan.

---

## Executive Summary

The v6.0 protocol seam was **designed for exactly this**: a uniform `ProtocolAdapter` trait
(`src/protocol/mod.rs:161-225`) with 7 pure recovery methods + 1 I/O method (`execute`), all sends
funneled through `Harness` doors, honest coverage in `capability.rs`, and per-adapter feature gates
under an internal `proto` umbrella (`Cargo.toml:145-148`). v10 adds **three new adapter submodules**
(`src/protocol/soap.rs`, `grpcweb.rs`, `asyncapi.rs`), three new off-by-default features
(`proto-soap`, `proto-grpcweb`, `proto-asyncapi`), and extends two deterministic-order registries
(the module `cfg(any(...))` in `lib.rs`, the `adapter_capability_table()` in `protocol/mod.rs`). The
default single-static-musl graph is byte-unchanged by construction — the entire `protocol` tree is
already `#[cfg(feature = "proto")]`-gated at `lib.rs:48-49`, so nothing v10 adds compiles into the
default build.

**The load-bearing question is the send doors.** All three families are HTTP-reachable *only* as
**POST-with-a-body** (SOAP + gRPC-Web) or **WS upgrade** (AsyncAPI's ws binding) — never GET — so
`replay_as` (GET-only, `harness.rs:849-904`) is unusable and `inject_json` (hardcodes
`application/json`, `harness.rs:1101-1113`) is the wrong content-type. The finding: **SOAP and
gRPC-Web each need one new gated POST-body door** (or a cfg-widened generalization of the existing
`Locus::XmlBody` arm at `harness.rs:1127-1140`) that lets the caller set the content-type + a small
fixed header allowlist (`SOAPAction` for SOAP; `x-grpc-web` for gRPC-Web) — while preserving the
scope→method→destructive→budget→rate gate order verbatim; **AsyncAPI's ws binding reuses
`Harness::ws_send` (`harness.rs:556-635`) with zero new plumbing**, and its Kafka/MQTT/AMQP bindings
are honestly `Unavailable` (no transport in a black-box HTTP crawler). gRPC-Web's binary protobuf
framing fits the String-typed `ExecutableMessage.body` (`mod.rs:132`) cleanly by choosing the
base64 wire variant `application/grpc-web-text` — a real architectural simplification.

Risk-first order (SOAP → gRPC-Web → AsyncAPI) matches tractability: SOAP is plain XML-over-HTTP/1.1
POST (closest to the shipped `XmlBody` arm); gRPC-Web adds binary framing + reflection-recovery
nuance; AsyncAPI is mostly WS-door reuse plus the honest "most bindings are out of reach" coverage
story. A **Foundation phase (P60)** front-loads the features, module scaffold, the shared send-door
plumbing, and the byte-unchanged + send-monopoly gates, mirroring v6 P33 / v7 P40 / v8 P46 / v9 P53.

---

## Key Findings

### 1. Module layout & gating

**Each family is one submodule under the already-gated `protocol` tree.** The whole tree is compiled
only under the internal `proto` umbrella (`src/lib.rs:48-49`:
`#[cfg(feature = "proto")] pub mod protocol;`), and each adapter submodule is *additionally* gated on
its own feature (`src/protocol/mod.rs:35-40`):

```rust
#[cfg(feature = "proto-graphql")]  pub mod graphql;
#[cfg(feature = "proto-openapi")]  pub mod openapi;
#[cfg(feature = "proto-ws")]       pub mod ws;
```

v10 adds three siblings, mirroring this exactly:

```rust
#[cfg(feature = "proto-soap")]      pub mod soap;      // src/protocol/soap.rs
#[cfg(feature = "proto-grpcweb")]   pub mod grpcweb;   // src/protocol/grpcweb.rs
#[cfg(feature = "proto-asyncapi")]  pub mod asyncapi;  // src/protocol/asyncapi.rs
```

**`Cargo.toml` features** extend the P33 precedent (`Cargo.toml:145-148`): `proto` stays the internal
umbrella (empty, dep-free), each new feature pulls `proto` + at most one *new `optional=true` crate*:

```toml
proto-soap     = ["proto"]                          # likely zero new crate (quick-xml OR in-tree scraper — STACK decides)
proto-grpcweb  = ["proto"]                          # zero new crate if hand-rolled framing (prost is a candidate — STACK decides)
proto-asyncapi = ["proto", "proto-ws"]              # reuses the WS door; YAML/JSON parse via oas3's yaml OR serde_yaml-free path
```

- The `proto` module is declared in `lib.rs` under `#[cfg(feature = "proto")]`; v10's new features
  all imply `proto`, so no change to the `lib.rs:48` gate is required — only the three new
  `pub mod` lines inside `protocol/mod.rs:35-40`.
- `capability.rs` is gated `#[cfg(any(feature = "proto", feature = "inject"))]` (`lib.rs:55-56`);
  since every v10 feature implies `proto`, the capability lattice is already in scope — **no
  `lib.rs` capability-gate change**.
- **`proto-asyncapi` depending on `proto-ws`** is the one non-obvious edge: AsyncAPI's only reachable
  send path is `Harness::ws_send` (`harness.rs:556`, gated `#[cfg(feature = "proto-ws")]`), so
  `proto-asyncapi` must activate `proto-ws` to reach it — otherwise the door isn't compiled.
  *(Confidence: HIGH — the door's own `#[cfg]` at `harness.rs:555` forces this.)*

**`adapter_capability_table()` must extend, preserving deterministic order** (`mod.rs:44-85`). Today
it emits, in fixed order, openapi → graphql → websocket, each contributing either its real
`report_capability()` (feature ON) or a single `Unavailable` row (feature OFF, `mod.rs:56-62`). v10
appends three more blocks in a **new fixed order** — recommend **soap → grpcweb → asyncapi** (append
after websocket, so existing golden-output ordering for the v6 three is unchanged):

```rust
#[cfg(feature = "proto-soap")]
caps.extend(soap::SoapAdapter::new().report_capability());
#[cfg(not(feature = "proto-soap"))]
caps.push(AdapterCapability::new("soap", "adapter", CapabilityStatus::Unavailable,
    "proto-soap feature not enabled in this build"));
// … grpcweb ("grpcweb") … asyncapi ("asyncapi") …
```

The doc comment at `mod.rs:49` ("Deterministic order: openapi, graphql, websocket") must be updated
to the full six-family order. **Coverage-test impact:** the `tests/sec_regression.rs`
`scan_protocol_file` required-set at line 550 (`["mod.rs", "graphql.rs", "openapi.rs", "ws.rs"]`)
must grow to include `soap.rs`, `grpcweb.rs`, `asyncapi.rs` (§3 below).

---

### 2. The `ProtocolAdapter` mapping per family

The trait (`mod.rs:161-225`) declares `capability_id` + 8 §9.2 methods; **all but `capability_id`
and `report_capability` have empty default impls** (`mod.rs:177-224`), so each adapter implements
only what it honestly does. Concrete types flowing (`mod.rs:92-155`): `DiscoveryPolicy`,
`RecoveredOperation` (owned-String facts, `reachable: bool`), `ExecutableMessage`
(`body: Option<String>`, `mod.rs:124-133`), `ProtocolObservation` (`status: u16`, `body: String`),
`EffectLink`.

| Method | SOAP/WSDL | gRPC-Web | AsyncAPI |
|---|---|---|---|
| `capability_id` | `"soap"` | `"grpcweb"` | `"asyncapi"` |
| `import` | **Supported** — parse WSDL 1.1/2.0 doc → operations (name, `soapAction`, port `address` endpoint) → `RecoveredOperation` | **Degraded/Supported** — parse a `.proto` or a reflection `FileDescriptorProto` into service/method facts (see reflection flag §Research Flags) | **Supported** — parse AsyncAPI 3.0 doc → channels/operations + server bindings → `RecoveredOperation` |
| `discover` | **Supported** — description-free recovery from observed surface: `?wsdl` URLs, `text/xml`/`application/soap+xml` bodies, SOAP-envelope signatures (mirrors `openapi::recover_from_surface`, `openapi.rs:406-415`) | **Degraded** — recover gRPC-Web endpoints from JS callsites/`application/grpc-web*` content-types on the surface | **Degraded** — recover `ws://`/`wss://` channel endpoints (overlaps `ws::discover_from_surface`, `ws.rs:45-60`) |
| `normalize` | **Supported** — fold an observed SOAP response/fault into operation facts | **Supported** — decode a framed gRPC-Web response body (flag+len frames + trailers frame) into facts | **Supported** — reuse `ws::normalize`-style envelope classification (`ws.rs:65-73`) for observed frames |
| `synthesize` | **Supported** — build a SOAP envelope `ExecutableMessage` (body = XML string) from a recovered op + bindings | **Supported** — build a framed request `ExecutableMessage` (body = base64 of `flag‖len‖protobuf`, see §3) | **Degraded** — build a WS-frame `ExecutableMessage` for a ws-bound channel; **None** for kafka/mqtt/amqp bindings |
| `execute` | **Supported (destructive-gated)** — send the XML envelope via the new/widened POST-XML door (§3); SOAP is POST-only → **not** `replay_as` | **Supported (destructive-gated)** — send the framed body via the new/widened POST door (§3) | **Supported (destructive-gated)** for ws binding via `Harness::ws_send` (`harness.rs:556`); **Unavailable** for broker bindings |
| `mutate` | **PolicyBlocked** — envelope/parameter fuzzing is a future family (mirrors `ws.rs:125-130`, `openapi.rs:397-402`) | **PolicyBlocked** — message-field fuzzing deferred | **PolicyBlocked** — message-mutation campaigns deferred |
| `correlate` | **Degraded/NotObserved** — WSDL rarely carries producer→consumer id edges; emit `EffectLink`s only when observed (openapi does DEPS-01 at `openapi.rs:5`) | **NotObserved** | **Supported/Degraded** — pub/sub channels ARE producer-consumer edges by construction; `correlate` can emit `EffectLink`s per channel |
| `report_capability` | all rows present, honest (mirror `openapi.rs:375-404`) | all rows present, honest | all rows present, honest; broker-binding rows `Unavailable` |

**Type-flow note (gRPC-Web, load-bearing):** `ExecutableMessage.body` is `Option<String>`
(`mod.rs:132`) and `ProtocolObservation.body` is `String` (`mod.rs:143`) — both text. gRPC-Web's wire
body is *binary* protobuf framing. Rather than widen these types (which would ripple through
`Locus::JsonBody`/`XmlBody` and every adapter), **use the base64 wire variant
`application/grpc-web-text`** so the framed body is naturally a `String` and the response is base64
text the adapter decodes in `normalize`. This keeps the concrete types unchanged and is a real
architectural simplification. *(Confidence: HIGH — gRPC-Web spec defines the `-text` base64 content
subtype for exactly transport-transparency reasons.)*

---

### 3. Harness send doors — the plumbing changes (the load-bearing analysis)

The gate chain lives in one place — `inject_as_gated` (`harness.rs:372-444`): **scope (1) → method
(2) → destructive-URL (3) → budget (4) → rate (5) → build (6) → `identity.auth_ctx.send()` (7)**.
Every shipped door either delegates to it (`inject_json`/`inject_json_read[_metered]`,
`harness.rs:455-535`, routing a `Locus::JsonBody` candidate) or **re-applies the identical gate order
inline** (`ws_send`, `harness.rs:568-597`; `replay_as`, `harness.rs:857-881`). The v6 precedent for a
"new door" is P34's JSON door (`inject_json`, `harness.rs:446-475`) and P37's WS door (`ws_send`,
`harness.rs:546-635`); both are `#[cfg]`-gated so the default build is byte-unchanged, and both
either reuse `inject_as` or copy the gate order verbatim. **The existing raw-XML precedent is the
`Locus::XmlBody` build arm (`harness.rs:1127-1140`, `candidate.rs:40-46`), gated `oast`, which does a
POST with `content-type: application/xml` and the injected payload as the body — routed through
`inject_as`'s gate chain, no new send method.** This is the closest existing shape to what SOAP
needs.

**SOAP — needs one gated door; recommend cfg-widening + generalizing the XmlBody path.**
- Wire (verified against W3C specs): SOAP 1.1 → `Content-Type: text/xml; charset=utf-8` + a
  **required `SOAPAction` header** (may be `""`); SOAP 1.2 → `Content-Type: application/soap+xml;
  charset=utf-8` with the action as an optional content-type parameter. Body is a POST XML envelope.
- The existing `Locus::XmlBody` arm hardcodes `application/xml` and sets **no** `SOAPAction` header
  (`harness.rs:1137`), and is gated `oast` (`candidate.rs:45`). So SOAP cannot reuse it verbatim.
- **Recommendation:** add a **new gated door `Harness::inject_soap`** (mirroring `inject_json`,
  `harness.rs:455-475`) that builds a candidate whose build arm sets a *caller-supplied* content-type
  (`text/xml` | `application/soap+xml`) + an optional `SOAPAction` header, then routes through
  `inject_as` so gates 1/2/3/4/5/7 are inherited unchanged. Implement it as either (a) a **new
  `Locus::SoapBody { base, content_type, soap_action }` variant** gated `#[cfg(feature="proto-soap")]`
  (`candidate.rs:16-47` pattern — the enum already carries `proto`/`inject`/`oast`-gated variants,
  each with a build arm), or (b) **generalize the `XmlBody` arm** to carry content-type + a small
  header allowlist and cfg-widen it to `any(oast, proto-soap)` (mirrors v9's `inject_json` cfg-widen
  from `proto` to `any(proto, authvuln)` per `ROADMAP-v9` `[RT:locus]`). Option (a) is cleaner
  (no cross-feature coupling with `oast`); option (b) reuses code but couples two milestones.
  **Gate order is preserved either way** because both delegate to `inject_as`. SOAP is POST → gate 2
  (method) means a SOAP send requires `allow_destructive` unless classified read-only; a genuinely
  side-effect-free SOAP *query* operation could route through `inject_as_gated(..., enforce_method_gate=false, ...)`
  exactly as GraphQL queries do (`harness.rs:487-507`), but **default to destructive-gated** (WSDL
  can't reliably prove read-safety) and mark read-only ops as a plan-time refinement.
- **Feature-gated:** the new door + Locus variant + build arm are all `#[cfg(feature="proto-soap")]`
  → default build byte-unchanged (the `nm` cfg-coverage gate proves no `proto-soap` symbol in the
  default rlib). *(Confidence: HIGH on shape; MEDIUM on new-Locus-vs-widen — a phase-plan call.)*

**gRPC-Web — needs one gated door; a POST-body door with content-type + `x-grpc-web` header.**
- Wire (verified against the grpc/grpc-web `PROTOCOL-WEB.md` spec): gRPC-Web runs over **HTTP/1.1**
  (this is why it's reachable — full gRPC needs HTTP/2 trailers, which reqwest's build does NOT
  compile in, per LOCKED transport reality). Content-Type is one of `application/grpc-web`,
  `application/grpc-web+proto`, `application/grpc-web-text`, `application/grpc-web-text+proto`. Request
  body = length-prefixed frames: **1 flag byte + 4-byte big-endian length + message bytes**; the
  response appends a **trailers frame** (flag byte with MSB `0x80` set) carrying `grpc-status`/
  `grpc-message` — moved into the body precisely so HTTP/1.1 works. **`te: trailers` is NOT required
  for gRPC-Web** (that header is a full-gRPC-over-HTTP/2 requirement; gRPC-Web trailers ride the body,
  not HTTP trailers). The only useful request header is the optional `x-grpc-web: 1`.
  **This corrects the co-driver's `te:trailers` hypothesis** — the new door does **not** need to set
  `te: trailers`, and would be wrong to.
- **Recommendation:** add a **new gated door `Harness::inject_grpcweb`** (mirroring `inject_json`)
  that POSTs a caller-supplied body with `content-type: application/grpc-web-text` (base64 variant →
  `ExecutableMessage.body` stays `String`, §2) + `x-grpc-web: 1`, routed through `inject_as` so all
  gates are inherited. Same `Locus`-variant-vs-widen decision as SOAP; recommend a new
  `#[cfg(feature="proto-grpcweb")]` `Locus::GrpcWebBody { base, use_text }` variant. gRPC-Web is
  POST → destructive-gated by gate 2; a unary read-method *could* be read-classified but **default
  destructive-gated** (a `.proto`/reflection descriptor can't prove server-side read-safety).
- **No `retain_headers` change** (contrast v9's CORS additive, `ROADMAP-v9` `[RT:hdr]`): gRPC-Web
  status is in the *body* trailers frame, not a response header, so the adapter parses it from the
  `ProtocolObservation.body` — the RETAINED const (`harness.rs:1258-1294`) needs no additive.
  *(Confidence: HIGH on the wire facts + no-header-change; MEDIUM on the exact door signature.)*

**AsyncAPI — reuses `Harness::ws_send`; NO new send door.**
- AsyncAPI 3.0 describes message-driven APIs whose *bindings* name the transport (kafka, mqtt, amqp,
  ws, http, …). Only the **ws/wss** binding (and a plain **http** binding) are black-box reachable by
  this crawler. The ws binding maps directly onto the shipped `Harness::ws_send`
  (`harness.rs:556-635`) — connect → send one frame → bounded read → clean close, gate order
  scope→destructive→destructive-URL→budget→rate already enforced inline (`harness.rs:568-597`). An
  http-bound channel reuses `inject_json` (`harness.rs:455`).
- **Because `ws_send` is gated `#[cfg(feature="proto-ws")]` (`harness.rs:555`), `proto-asyncapi` must
  activate `proto-ws`** (§1). No new harness method, no new Locus variant, no cfg-widen — pure reuse
  (the "extend, don't fork the client" precedent WS itself set).
- **Kafka/MQTT/AMQP bindings are honestly `Unavailable`** — they need broker TCP protocols this
  black-box HTTP/WS crawler has no transport for, and adding one would violate the banned-dep-class
  + send-monopoly invariants. This is a first-class `CapabilityStatus::Unavailable` row per broker
  binding, **never** a silent omission (§9.3 honesty, `capability.rs:19-24`). *(Confidence: HIGH.)*

**Send-monopoly enforcement (`tests/sec_regression.rs:466-582`).** The `scan_protocol_file` scan
bans `reqwest` + WS-client tokens (`.upgrade(`, `into_websocket`, `connect_async`,
`sec_regression.rs:498-501`) in every `src/protocol/**` file, requires a `_bypass_direct_send`
negative control to exist (line 567-569), and asserts a required file set (line 550). v10 must:
(a) **extend the required set** to `["mod.rs","graphql.rs","openapi.rs","ws.rs","soap.rs","grpcweb.rs","asyncapi.rs"]`;
(b) give **each new adapter a `#[cfg(feature="test-bypass")]` `_bypass_direct_send`** control that
does a direct `reqwest`/WS egress so the scan stays fireable (mirrors `graphql.rs:582-585`,
`ws.rs:273-279`); (c) confirm the **existing token set already catches** the new families — gRPC-Web
+ SOAP go through `reqwest` (the `reqwest` token catches any direct client), so **no new banned token
is needed** unless a family pulls a client crate other than reqwest (it must not). *(Confidence:
HIGH — the scan is source-grounded at HEAD.)*

---

### 4. Capability registry + coverage / SARIF

- **`AdapterCapability` / `CapabilityStatus` / `FamilyCoverage` need no type change.** The
  7-status lattice (`capability.rs:28-45`) already has the exact vocabulary v10 needs:
  `Unavailable` (broker bindings, feature-off), `DiscoveryOnly` (recovered but not exercised),
  `Degraded` (limited binding/reflection support), `PolicyBlocked` (mutate), `NotObserved`,
  `Supported`. Each adapter adds rows via `AdapterCapability::new(...)` exactly as
  `openapi.rs:375-404` / `ws.rs:100-132` do — data-only, no new struct.
- **Wire encoding is inherited free** — the manual snake_case `Serialize`/`Deserialize`
  (`capability.rs:114-145`) keys on the `status` string, so new *rows* serialize across
  JSON/NDJSON/SARIF with zero code change; only the golden-output ordering test updates (the six
  families now appear).
- **`ScanReport` threading is already in place** (`src/detect/mod.rs:200-205`): the capability table
  field is `#[cfg(feature = "proto")]` + `skip_serializing_if = "Vec::is_empty"` (default output
  byte-identical), set by `main` from `protocol::adapter_capability_table()`. The NDJSON tag is
  `kind:"adapter_capability"` (`mod.rs:288-289`). Because v10's features all imply `proto`, the field
  is in scope and the three new families' rows flow through automatically once
  `adapter_capability_table()` is extended (§1).
- **SARIF `rule_for` reuse (two distinct row kinds — keep them distinct):**
  - *Adapter capability rows* — the `AdapterCapability` table (which family supports what) — are the
    §9.3 honesty registry, rendered as `kind:"adapter_capability"` rows, **not** findings. They do
    not need a `rule_for` rule.
  - *Recovered-surface findings* — if a family emits an actual finding (e.g. an exposed WSDL, a
    reflection-enabled gRPC endpoint, an AsyncAPI doc leak), it goes through the shipped SARIF
    `rule_for` auto-derivation (kind+CWE → rule id, the pattern `inject/reserved.rs:65-70` and
    `ROADMAP-v9` OUT-12 use). Candidate CWEs to confirm at plan time: exposed WSDL/description →
    CWE-651 (information exposure through WSDL); reachable-but-unauthenticated service → the existing
    authz detectors' job, **not** a new adapter finding (mirror GraphQL's "recovering a field is
    never itself an authz finding", `graphql.rs:11-15`). *(Confidence: HIGH on the mechanism; MEDIUM
    on which findings each family should emit vs. leave to the authz detectors — a features/plan
    call.)*

---

## Implications for Roadmap

Suggested phase structure (phases continue from 59 → **v10.0 starts at phase 60**), risk-first
(SOAP → gRPC-Web → AsyncAPI). Mirrors the shipped v6/v7/v8/v9 shape: Foundation first, one family
per phase, honest-output/close last.

### Phase 60 — Foundation, module scaffold & shared send-door plumbing
**Rationale:** every family needs the features + module skeleton + the byte-unchanged/send-monopoly
gates before any adapter logic. Mirrors v6 P33 / v7 P40 / v8 P46 / v9 P53.
**Delivers:** the three off-by-default features (`proto-soap`, `proto-grpcweb`,
`proto-asyncapi = [..., "proto-ws"]`) in `Cargo.toml:145-148` style; three stub adapter submodules
(`soap.rs`/`grpcweb.rs`/`asyncapi.rs`) gated in `protocol/mod.rs:35-40`, each implementing only
`capability_id` + `report_capability` (all-`Unavailable`/`DiscoveryOnly` honest stubs) + a
`_bypass_direct_send` negative control; `adapter_capability_table()` extended (deterministic order
soap→grpcweb→asyncapi, `mod.rs:44-85`) + its doc comment; the `scan_protocol_file` required-set +
coverage assertions extended (`sec_regression.rs:550`); the shared **gated POST-body door plumbing**
(the `Locus::SoapBody` + `Locus::GrpcWebBody` variants OR the generalized-XmlBody widen, plus
`Harness::inject_soap`/`inject_grpcweb` skeletons routing through `inject_as`); the `nm`
cfg-coverage + `cargo tree -e no-dev` byte-unchanged gates + a default-behavior-unchanged test.
**Avoids:** single-static-musl regression; a send door that bypasses the gate chain; an
un-covered adapter file.

### Phase 61 — SOAP / WSDL (most tractable: XML-over-HTTP/1.1 POST)
**Rationale:** closest to the shipped `XmlBody` POST arm; no binary framing.
**Delivers:** WSDL 1.1/2.0 `import` → operations (`soapAction`, port address); description-free
`discover` from `?wsdl`/SOAP-envelope surface signals; `synthesize` SOAP 1.1/1.2 envelopes;
`normalize` SOAP responses/faults; `execute` via the P60 SOAP door (destructive-gated; content-type
+ `SOAPAction`); honest `report_capability` (mutate `PolicyBlocked`); firing negative control;
net-free in-process fixture tests.
**Avoids:** wrong content-type / missing `SOAPAction`; a spec-only op reported reachable
(mirror `openapi.rs:17-20` H3 honesty).

### Phase 62 — gRPC-Web (framing + reflection)
**Rationale:** binary framing + reflection-recovery nuance; lands after the door pattern is proven.
**Delivers:** gRPC-Web frame codec (flag+len frames + trailers-frame parse; base64 `-text` variant
to keep `ExecutableMessage.body` a String); `import` from `.proto`/reflection descriptor (see flag);
`discover` from `application/grpc-web*` surface signals; `execute` via the P60 gRPC-Web door
(`x-grpc-web`, **no `te:trailers`**, destructive-gated); `normalize` decodes framed responses +
`grpc-status`; honest coverage (reflection `Degraded/Unavailable`); firing negative control;
net-free tests.
**Avoids:** assuming HTTP/2 (out of scope — not compiled in); the `te:trailers` mistake; binary body
type-widening.

### Phase 63 — AsyncAPI (WS-door reuse + honest broker coverage)
**Rationale:** mostly reuse of `ws_send`; the interesting work is honest "most bindings are out of
reach" coverage.
**Delivers:** AsyncAPI 3.0 `import` → channels/operations + server bindings; `discover` ws/wss
channels (dedup vs the WS adapter); `execute` ws-bound channels via `Harness::ws_send` (no new door);
`correlate` pub/sub `EffectLink`s; **`Unavailable` rows for kafka/mqtt/amqp** bindings (first-class,
never omitted); firing negative control; net-free tests.
**Avoids:** faking broker coverage; a second WS door (reuse P37's).

### Phase 64 — Honest output, safety, determinism & close
**Rationale:** the shipped close pattern (v7 P45 / v8 P52 / v9 P59).
**Delivers:** the six-family capability table renders across JSON/NDJSON/SARIF (golden-output order
updated; `Unavailable`/`Degraded`/`PolicyBlocked`/`NotObserved` never omitted); recovered-surface
findings via `rule_for` where applicable; send-monopoly source-scan over the three new adapters +
firing negative controls; banned-dep-class matrix over `proto-soap`/`proto-grpcweb`/`proto-asyncapi`
(+ combined) feature graphs; net-free determinism suite; docs (README + ARCHITECTURE) refresh;
release verification; independent security review + MILESTONE-AUDIT.
**Avoids:** dishonest coverage; determinism/net-in-tests; a banned dep class slipping into a v10
feature graph; send-monopoly regression.

**Phases with standard patterns (skip deep research-phase):** 60, 63, 64 (mirror shipped
v6/v7/v8/v9). **Deeper plan-time grounding:** 61 (SOAP door: new-Locus vs XmlBody-widen; read-only
classification), 62 (gRPC-Web framing + reflection reachability; door signature).

---

## Research Flags (plan-time unknowns)

- **P60/P61 — SOAP door: new `Locus::SoapBody` variant vs. cfg-widening the `oast`-gated
  `Locus::XmlBody` arm.** New variant = cleaner (no cross-milestone coupling), one more enum arm +
  build arm (`candidate.rs:16-47`, `harness.rs:1127-1140`). Widen = code reuse, but couples
  `proto-soap` to `oast`'s XmlBody and forces a content-type/header generalization of a v8 path.
  **Recommend the new variant**; confirm at the P61 plan. *(MEDIUM)*
- **P61 — SOAP read-only classification.** Default is destructive-gated (POST). Whether any WSDL
  operation can be *safely* classified read-only (routing through `inject_as_gated(...,
  enforce_method_gate=false)` like GraphQL queries, `harness.rs:487-507`) is a per-op honesty call —
  WSDL rarely proves side-effect-freedom. **Recommend: destructive-gated by default**, revisit only
  if a reliable read-safety signal emerges. *(MEDIUM)*
- **P62 — gRPC-Web reflection reachability.** The `grpc.reflection.v1.ServerReflection` service is a
  **bidirectional-streaming** RPC; gRPC-Web supports server-streaming but browser/HTTP-1.1 bidi is
  constrained. Reflection-based `import` may be `Degraded` (only unary/server-stream reachable) or
  `Unavailable` (bidi required). Verify against the grpc-web protocol spec at plan time; **default to
  `.proto`-import Supported + reflection `Degraded`.** *(MEDIUM — the wire facts are HIGH; the
  reachability verdict is the open question.)*
- **P62 — gRPC-Web crate vs hand-roll.** Whether framing needs `prost` (protobuf) or a hand-rolled
  frame codec (the flag+len framing is trivial; protobuf message *encoding* is the real question) is
  a STACK-dimension call under the banned-dep-class constraint. Architecture only requires: whatever
  is chosen is `optional=true`, `default-features=false`, pure-Rust, banned-class-clean, and gated
  under `proto-grpcweb`. *(Defer to STACK.)*
- **P60 — `ExecutableMessage.body: Option<String>` sufficiency.** The base64 `-text` gRPC-Web variant
  keeps binary bodies in a String (§2), so **no type widening is proposed**. If a family genuinely
  needs raw bytes later, that's a trait-type change touching every adapter — explicitly out of scope
  for v10. *(HIGH that the String path suffices via base64.)*
- **P64 — which recovered-surface findings each family emits vs. leaves to authz detectors.** Mirror
  GraphQL's stance (`graphql.rs:11-15`): recovery is not itself an authz finding. Confirm the finding
  set (exposed WSDL/description, reflection-enabled endpoint) + CWEs at the close phase. *(MEDIUM —
  features/plan boundary.)*

---

## Confidence Assessment

| Area | Confidence | Basis |
|---|---|---|
| Module layout + gating (lib.rs/mod.rs/Cargo.toml) | **HIGH** | Verified at HEAD: `lib.rs:48-56`, `mod.rs:35-40,44-85`, `Cargo.toml:145-148`. Direct mirror of shipped precedent. |
| `ProtocolAdapter` method mapping | **HIGH** (SOAP/AsyncAPI), **MEDIUM** (gRPC-Web reflection) | Trait + types read at `mod.rs:161-225,92-155`; per-family method choice grounded in shipped adapters; reflection reachability open. |
| Send-door analysis (SOAP + gRPC-Web new door; AsyncAPI reuse) | **HIGH** on gate-order/feature-gating/AsyncAPI-reuse; **MEDIUM** on new-method-vs-cfg-widen | `inject_as_gated`/`inject_json`/`ws_send`/`XmlBody` all read at `harness.rs:372-444,455-475,556-635,1127-1140`; wire facts verified vs W3C SOAP + grpc-web specs. |
| `te:trailers` NOT needed for gRPC-Web | **HIGH** | gRPC-Web moves trailers into the body (grpc-web PROTOCOL-WEB.md); `te:trailers` is a full-gRPC-over-HTTP/2 requirement. Corrects the co-driver hypothesis. |
| Capability registry + SARIF | **HIGH** | `capability.rs:28-145`, `detect/mod.rs:200-205,288-289` read; no type change needed; row-only extension. |
| Send-monopoly test extension | **HIGH** | `sec_regression.rs:466-582` read; required-set + control + token-set all source-grounded. |
| Phase breakdown | **HIGH** on shape/order | Mirrors shipped v6/v7/v8/v9 Foundation-first risk-first structure; v9 ended at P59 (`ROADMAP.md:344`). |

**Overall confidence: HIGH.** Every integration seam is verified at HEAD with file:line; the two
MEDIUM areas (new-Locus-vs-widen door decision; gRPC-Web reflection reachability + crate) are
deliberately deferred to phase-plan and flagged.

## Gaps to Address

- **SOAP door mechanism** (new `Locus::SoapBody` vs XmlBody widen) — resolve at P61 plan.
- **gRPC-Web reflection reachability** over HTTP/1.1 gRPC-Web — verify at P62 plan; default
  `.proto`-import Supported + reflection Degraded.
- **gRPC-Web protobuf crate** (prost vs hand-roll) — STACK-dimension + banned-class verification.
- **Per-family finding set + CWEs** vs. authz-detector boundary — confirm at P64.
- **Read-only SOAP/gRPC-Web classification** — default destructive-gated; revisit only with a
  reliable read-safety signal.

## Sources

### Primary — shipped code (HIGH; verified at HEAD)
- `src/lib.rs:48-56` — `protocol`/`capability` module gating (`proto`, `any(proto,inject)`).
- `src/protocol/mod.rs:35-40` (submodule gates), `:44-85` (`adapter_capability_table`, deterministic
  order), `:92-155` (`DiscoveryPolicy`/`RecoveredOperation`/`ExecutableMessage`/`ProtocolObservation`/
  `EffectLink`), `:161-225` (`ProtocolAdapter` trait, 8 §9.2 methods + empty defaults).
- `src/protocol/openapi.rs:375-423` (report_capability/discover/import), `:1-20` (send-monopoly +
  `replay_as` usage + H3 honesty), `:406-415` (recover_from_surface pattern), `:560-565` (control).
- `src/protocol/graphql.rs:11-23` (recovery-not-authz-finding stance; `inject_json_read` usage),
  `:506-577` (impl + to_recovered), `:582-585` (negative control).
- `src/protocol/ws.rs:45-92` (discover/normalize/exercise via `ws_send`), `:100-144` (impl +
  report_capability), `:273-279` (negative control).
- `src/detect/harness.rs:326-444` (gate chain `inject`/`inject_as`/`inject_as_gated`), `:446-535`
  (`inject_json`/`inject_json_read[_metered]`), `:546-635` (`ws_send`), `:849-904` (`replay_as`
  GET-only), `:1028-1142` (`build_request` Locus arms: JsonBody `:1101-1113`, Header `:1115-1125`,
  XmlBody `:1127-1140`), `:1258-1294` (`retain_headers` RETAINED const).
- `src/detect/candidate.rs:16-63` (`Locus` enum + gated variants + `key()`).
- `src/capability.rs:28-145` (`CapabilityStatus` 7-status lattice, `AdapterCapability`, manual serde).
- `src/detect/mod.rs:200-205` (ScanReport capability field, `#[cfg(proto)]` + skip_if_empty),
  `:288-289` (NDJSON `kind:"adapter_capability"`).
- `Cargo.toml:58,64` (reqwest / reqwest-websocket edges), `:117-179` (feature graph; `proto*` at
  `:145-148`).
- `tests/sec_regression.rs:449-582` (protocol send-monopoly source-scan: token set `:498-501`,
  required-set `:550`, control assertion `:567-569`), `:600-660` (default-manifest no-browser gate).
- `.planning/ROADMAP.md:165-378` (v9 phase structure; P59 close = the tail v10 continues from).
- `.planning/research/v9/SUMMARY.md` (output-format precedent + risk-first Foundation-first pattern).

### Primary — external protocol specs (HIGH; verify-don't-recall)
- W3C SOAP 1.1 (Note, 2000) §6 HTTP binding — `text/xml` + required `SOAPAction` header.
- W3C SOAP 1.2 Part 2 (Rec, 2007) — `application/soap+xml` + optional `action` content-type param.
- W3C WSDL 1.1 (Note, 2001) / WSDL 2.0 (Rec, 2007) — operations, bindings, service `address`.
- grpc/grpc-web `doc/PROTOCOL-WEB.md` — content subtypes (`+proto`/`-text` base64), flag+4-byte-len
  framing, trailers-in-body (MSB `0x80`), HTTP/1.1 support, `te:trailers` NOT required for grpc-web.
- gRPC Server Reflection Protocol (`grpc.reflection.v1.ServerReflection`) — bidi-streaming RPC.
- AsyncAPI 3.0 spec — channels/operations/servers + protocol bindings (kafka/mqtt/amqp/ws/http).
- CWE-651 (WSDL information exposure) — candidate finding CWE (confirm at P64).

---
*Architecture research completed: 2026-07-18. Ready for roadmap: yes (2 MEDIUM items flagged for phase-plan).*
