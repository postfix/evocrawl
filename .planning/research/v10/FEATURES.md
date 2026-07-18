# v10.0 Research — FEATURES dimension: attack-surface RECOVERY capability landscape

**Project:** EvoCrawl (Rust DAST security web crawler/scanner)
**Milestone:** v10.0 — new protocol families (SOAP/WSDL, gRPC-Web, AsyncAPI) as v6-style feature-gated `ProtocolAdapter`s over the existing HTTP door
**Dimension:** FEATURES — what a black-box DAST adapter should *recover* and *exercise* per family
**Researched:** 2026-07-18
**Confidence:** HIGH (integration seams code-grounded; protocol facts spec-verified) — with two named MEDIUM/LOW honesty forks (gRPC-Web reflection reachability, gRPC-Web binary-body door)

---

## Executive Summary

Each family plugs into the ONE shipped seam — `ProtocolAdapter` (`src/protocol/mod.rs:161-225`, 9 methods, all recovery/transform methods PURE + empty-default, only `execute` does I/O through `Harness`) — and reports honesty across the 7-status lattice (`src/capability.rs:26-45`). The recovery pipeline is identical to the three shipped adapters (openapi/graphql/ws): **discover** the description document / endpoints from the crawled surface (`AttackSurface.pages`/`discovered_endpoints`/`ws_endpoints`, `report.rs:266-311`) → **import**/**normalize** into `RecoveredOperation` facts (`mod.rs:100-118`) → **synthesize** an `ExecutableMessage` (`mod.rs:120-133`) → **execute** through a sanctioned `Harness` door → **normalize** the `ProtocolObservation` → **correlate** producer/consumer `EffectLink`s (`mod.rs:146-155`, DEPS-01).

The three families sit on a **descending reachability gradient** that dictates risk-first ordering and honest coverage:

1. **SOAP/WSDL — fully black-box reachable, highest recovery yield.** WSDL is fetchable (`?wsdl`), fully parseable, and SOAP is plain HTTP POST of an XML envelope. Fault-vs-success is directly observable (HTTP 500 + `<soap:Fault>`). It rides the existing raw-XML-body send path (`Locus::XmlBody`, `harness.rs:1127-1140`) and **overlaps the v8 XXE oracle** — a SOAP envelope IS an XXE injection surface. Nearly everything ships `Supported`/`DiscoveryOnly`.

2. **gRPC-Web — reachable transport, but schema recovery is the wall.** The transport is HTTP/1.1 with length-prefixed framing in the body (co-driver-confirmed reachable), so endpoint discovery + frame synth/parse are black-box. But **schema acquisition is the hard blocker**: server reflection is a *bidirectional-streaming* RPC (`grpc.reflection.v1(alpha).ServerReflection`), and gRPC-Web binary mode is **unary-only** — so reflection is largely **not reachable** over the light HTTP/1.1 door. Without reflection or a supplied `FileDescriptorSet`, messages are opaque protobuf → this family ships mostly **`Degraded`/`Unavailable`** honestly, with `discover` + trailer-status observation as the `Supported` core.

3. **AsyncAPI — half the spec is out of a crawler's reach by construction.** The AsyncAPI document is discoverable + fully parseable (`Supported` recovery), but the *transports it describes* split hard: `ws`/`http` bindings are HTTP/WS-reachable (reuse `proto-ws`'s `Harness::ws_send` / the JSON door); `kafka`/`mqtt`/`amqp`/`nats` bindings are broker protocols a black-box HTTP crawler cannot speak → honest **`Unavailable`** per-channel, never a false capability.

Every recovered operation becomes **new reachable surface for the shipped v2 detect engine** — folded back like `OpenApiAdapter::concrete_get_endpoints` folds GET endpoints — so existing XSS/IDOR/injection/authvuln oracles get new targets for free (SOAP params, gRPC-Web message fields, AsyncAPI HTTP/WS channels). Each family has a real DEPS-01 `correlate` opportunity (SOAP create→read id chains; gRPC-Web request-id/resource-id links; AsyncAPI producer-channel → consumer-channel message links).

---

## Method

Integration claims cite shipped code (`file:line`, verified this session). Protocol claims are spec-verified against the gRPC-Web protocol doc, gRPC reflection `.proto`, AsyncAPI 3.0/2.6 spec, and SOAP/WSDL specs (Sources). Each capability row is tagged **black-box-observable?** and the **`ProtocolAdapter` method** it lands in, and graded HIGH/MEDIUM/LOW. Table-stakes = Must; differentiator = Should; honest-coverage / out-of-reach = Defer.

Proposed feature names follow the shipped precedent (`Cargo.toml:145-148`: `proto` umbrella + `proto-openapi=["proto","dep:oas3"]`, `proto-ws=["proto","dep:reqwest-websocket"]`): **`proto-soap`**, **`proto-grpcweb`**, **`proto-asyncapi`**, each `["proto", ...]`, all off-by-default, each new crate `optional = true` behind its feature (byte-unchanged default graph).

---

## Family 1 — SOAP / WSDL

**Reachability verdict: FULLY black-box reachable.** WSDL is a fetchable XML document; SOAP is an HTTP POST of an XML envelope; fault-vs-success is observable from status + body. This is the highest-yield, lowest-risk family → lands first (risk-first).

### What is black-box observable vs needs the WSDL

- **Observable without the WSDL:** the existence of a SOAP endpoint (a crawled body / response with a SOAP content-type or a `<soap:Envelope>`/`<soap:Fault>`, an `.asmx`/`.svc`/`?wsdl` URL), and fault-vs-success on any POST. This is honest `DiscoveryOnly` when no WSDL is recovered.
- **Needs the WSDL:** operation names, `SOAPAction` values, port-type/binding structure, message part schemas (the input element names/types to fill an envelope). Recovering these promotes the family to `Supported` synth+execute.

### Must-have (table stakes)

| Capability | Black-box observable? | Adapter method | Conf | Notes |
|---|---|---|---|---|
| Discover WSDL via `?wsdl` + common paths (`/service?wsdl`, `.asmx?WSDL`, `.svc?wsdl`) | Yes (fetch through Harness GET) | `discover` (candidate URLs; confirm via read-GET door) | HIGH | Mirror `GraphQlAdapter::discover_endpoints` (`graphql.rs:112-122`) + `OpenApiAdapter` spec-URL probing; confirm-reachable via a read-classified GET (`Harness::replay_as`, `harness.rs:849`). |
| Discover inline WSDL / SOAP from crawled bodies (`<wsdl:...>`, `<soap:Envelope>`, `xmlns` SOAP namespaces) | Yes (passive, from `AttackSurface.pages`/`discovered_endpoints.source`, `report.rs:272-279`) | `discover` | HIGH | Passive regex/namespace sniff over already-crawled bodies — zero extra sends, mirrors graphql `recover_from_surface` (`graphql.rs:130`). |
| Import WSDL 1.1: recover services/ports/bindings/portTypes/operations/messages/part schemas | Doc-parse (pure) | `import` | HIGH | Pure XML parse → `RecoveredOperation{ id=op-name, method="POST", endpoint=soap:address location, evidence=["wsdl-spec"], reachable:false }`. Spec-only ⇒ `reachable:false` (honesty H3, `openapi.rs:17-20`). |
| Extract `SOAPAction` (WSDL `<soap:operation soapAction=...>`) + binding SOAP version (soap vs soap12 ns) | Doc-parse (pure) | `import` | HIGH | Drives the correct execute headers; soap12 binding ns ⇒ SOAP 1.2. |
| Synthesize SOAP 1.1 envelope: `text/xml` body + `SOAPAction` HTTP header | Pure synth | `synthesize` → `ExecutableMessage{ body=envelope }` | HIGH | SOAP 1.1 requires `Content-Type: text/xml; charset=utf-8` AND a distinct `SOAPAction` header (spec-verified). |
| Synthesize SOAP 1.2 envelope: `application/soap+xml` (optional `action` content-type param) | Pure synth | `synthesize` | HIGH | SOAP 1.2 folds the action into the content-type `action=` param; no separate `SOAPAction` header (spec-verified). |
| Execute: HTTP POST the envelope through the Harness; observe fault vs success | Yes (one gated POST) | `execute` → `ProtocolObservation{status,body}` | HIGH | Fault = HTTP 500 + `<soap:Fault>` body; success = 200 + response envelope. Both captured by the existing status+capped-body path (`harness.rs:430-433`). |
| Report honest per-capability status across the 7-status lattice | n/a | `report_capability` | HIGH | Mirror `WsAdapter::report_capability` (`ws.rs:100-132`). |

### Should-have (differentiator)

| Capability | Black-box observable? | Adapter method | Conf | Notes |
|---|---|---|---|---|
| Feed recovered SOAP element/part params into the v8 XXE oracle (SOAP body = XXE surface) | Yes (when `oast`/XXE built) | `execute` reuses `Locus::XmlBody` (`harness.rs:1127-1140`); surface hand-off | HIGH | **Overlap/reuse:** the XXE oracle already POSTs raw XML via `Locus::XmlBody`. A SOAP envelope is a first-class XXE injection surface (DOCTYPE/external-entity in the body). SOAP recovery *hands the XXE oracle real, well-formed envelopes to mutate* instead of blind XML. When XXE feature off ⇒ this row is `NotObserved`. |
| `mutate`: read-only envelope variants (empty/boundary values) for reachability discrimination | Pure (send stays gated) | `mutate` | MEDIUM | Read-only variants by default; state-changing SOAP ops (create/update/delete-shaped) stay `PolicyBlocked` behind the destructive gate (mirror `openapi.rs:19-20` mutating-op policy). |
| `correlate`: create→read id EffectLinks across SOAP ops (DEPS-01) | Derived from observations | `correlate` → `EffectLink` | MEDIUM | A `Create*` response returns an id later consumed by `Get*`/`Update*` — produce producer/consumer edges (`mod.rs:146-155`), same shape as the DEPS-01 REST correlation. |
| Recover WSDL 2.0 (`<description>`/`<interface>`/`<binding>` model) | Doc-parse (pure) | `import` | MEDIUM | WSDL 2.0 is a distinct schema (W3C REC) and rare in the wild; support as an additive parse path, `Degraded` if only partially modeled. |
| Distinguish RPC/encoded vs document/literal binding style | Doc-parse | `import` | MEDIUM | Affects envelope body shape; document/literal is dominant — RPC/encoded can ship `Degraded`. |

### Defer (honest coverage)

| Capability | Why deferred / honest status | Adapter method |
|---|---|---|
| Auto-firing state-changing SOAP operations (create/update/delete) | Destructive ⇒ `PolicyBlocked` default; `--allow-destructive` gated + cleanup, later | `mutate`/`execute` |
| MTOM / SwA attachment (multipart XOP) envelopes | Niche; `Degraded` — recover the op, don't synth the attachment | `synthesize` |
| WS-Security / WS-Addressing SOAP headers synthesis | Needs credentials/policy config; `Degraded`/`NotObserved` black-box | `synthesize` |
| UDDI registry discovery | Effectively dead protocol; anti-feature | — |

### Honesty flags (SOAP)

- Envelope synth needs **a raw-XML-body send door with a caller-chosen content-type + a `SOAPAction` header** — the shipped `Locus::XmlBody` hard-codes `application/xml` and adds no `SOAPAction` (`harness.rs:1137-1138`), and it is `#[cfg(feature="oast")]`-gated. **Architecture fork (flag for ArchitectureResearch):** either widen/parameterize `Locus::XmlBody` (content-type + optional headers, re-gate to `any(oast, proto-soap)`) or add a `Locus::SoapBody{content_type, soap_action}`. Either way, one gated door — no new client. This is the single real plumbing item for SOAP.
- WSDL-absent SOAP endpoints ship `DiscoveryOnly` (endpoint known, operations not) — never a false `Supported`.

---

## Family 2 — gRPC-Web

**Reachability verdict: transport reachable, schema recovery is the wall.** gRPC-Web is HTTP/1.1 with the binary length-prefixed-message (LPM) framing carried *in the request/response body* (co-driver-confirmed; full gRPC-over-HTTP/2 is OUT OF SCOPE). So sending a frame and reading the response frame + trailer is reachable through a plain POST door. The blocker is **acquiring the message schema**.

### What's recoverable WITHOUT reflection/descriptors (opaque → honest Degraded/Unavailable)

Without a schema, the protobuf message bytes are opaque: you cannot know field names/types, cannot build a meaningful request message, and cannot decode the response body beyond raw bytes. What you CAN still do black-box:
- Detect that an endpoint speaks gRPC-Web (content-type sniff).
- Recover candidate `/package.Service/Method` paths from crawled JS bundles / observed calls.
- Send an **empty / probe** frame and read the **`grpc-status` trailer** (a numeric status is transport-level, schema-free) to discriminate reachable-method (status 0/3/12) from not-found (status 12 UNIMPLEMENTED / HTTP 404). This is honest `Degraded` — reachability without message semantics.

### Must-have (table stakes)

| Capability | Black-box observable? | Adapter method | Conf | Notes |
|---|---|---|---|---|
| Discover gRPC-Web endpoints: `Content-Type: application/grpc-web*` responses, `/package.Service/Method` paths, envoy `grpc-web` filter markers | Yes (content-type is in the default RETAINED set, `harness.rs:1271`; paths from crawled JS `discovered_endpoints.source`) | `discover` | HIGH | `content-type` is retained by default (no `retain_headers` change needed for discovery). Path recovery mirrors graphql surface recovery (`graphql.rs:130-166`). |
| Recover method paths from JS clients (grpc-web-generated `_pb.js`/`ServiceClient` stubs) | Yes (passive, from bundles in surface) | `discover`/`normalize` | MEDIUM | Generated gRPC-Web clients embed `/pkg.Svc/Method` string literals → path + service/method recovery even without descriptors. |
| Synthesize a length-prefixed gRPC-Web request frame (1 flag byte `0x00` + 4-byte big-endian length + protobuf payload) | Pure synth | `synthesize` → `ExecutableMessage{body=frame}` | HIGH | LPM framing spec-verified (grpc PROTOCOL-WEB.md). **Prefer `application/grpc-web-text+proto` (base64) mode** so the whole frame stream is ASCII → fits the owned-`String` `ExecutableMessage.body`/`ProtocolObservation.body` (RT:B1, `mod.rs:131`,`143`) with no binary-body plumbing. |
| Execute: POST the frame through the Harness | Yes (one gated POST) | `execute` | HIGH | Same gated POST path as SOAP/JSON; grpc-web-text keeps body a `String`. |
| Parse response frame + `grpc-status`/`grpc-message` trailer (trailer LPM frame, MSB flag `0x80`, in the body) | Yes (trailer is in the BODY, not HTTP trailers) | `normalize` → `RecoveredOperation`/status | HIGH | **Key honesty win:** gRPC-Web carries trailers as a final in-body LPM frame (browsers can't read HTTP trailers), so the existing capped-body capture (`harness.rs:433`) already contains `grpc-status` — **no `retain_headers` change needed**. Spec-verified. |
| Report honest status (Degraded when schema absent, Unavailable when reflection unreachable) | n/a | `report_capability` | HIGH | The family's honesty is load-bearing — see flags below. |

### Should-have (differentiator)

| Capability | Black-box observable? | Adapter method | Conf | Notes |
|---|---|---|---|---|
| Acquire schema from a supplied `FileDescriptorSet` (operator-provided `.pb`/`--descriptors`) | Doc-parse (pure) | `import` | HIGH | The reliable schema path. Given a `FileDescriptorSet`, recover services/methods/message field names+types → real message synth (`Supported`). Mirror `OpenApiAdapter::import_spec` (operator supplies the description). |
| Recover message fields + build a valid request message from descriptors | Pure synth | `synthesize` | MEDIUM | Needs a minimal pure-Rust protobuf encode of the recovered message shape; verify a musl-clean, banned-class-clean crate (or hand-roll wire encoding) — flag for StackResearch. |
| Fold reachable gRPC-Web unary methods into the crawl frontier for the v2 detect engine | Yes | surface hand-off (like `concrete_get_endpoints`) | MEDIUM | Message fields become injectable loci for injection/authvuln oracles once decodable. |
| `correlate`: request-id/resource-id EffectLinks across unary calls (DEPS-01) | Derived | `correlate` → `EffectLink` | LOW | Only meaningful once messages decode; otherwise `NotObserved`. |

### Defer (honest coverage → Degraded/Unavailable)

| Capability | Why deferred / honest status | Adapter method |
|---|---|---|
| **Server reflection (`grpc.reflection.v1` / `v1alpha` `ServerReflection`)** | `ServerReflectionInfo` is a **bidirectional-streaming** RPC (reflection `.proto`, verified). gRPC-Web binary mode is **unary-only**; client-streaming is unsupported over gRPC-Web. So reflection is **largely NOT reachable** through the light HTTP/1.1 door → honest **`Unavailable`** (attempted-and-transport-unsupported), NOT a silent gap. Attempt a single-message probe; if the server rejects the stream, report `Unavailable`. | `import` |
| Streaming methods (server/client/bidi streaming) | gRPC-Web unary-focused; streaming (esp. client/bidi) unsupported/`Degraded`. | `execute` |
| Message synth **without** descriptors OR reflection | Opaque protobuf ⇒ cannot build meaningful fields → honest **`Degraded`** (transport reachable, semantics unknown). | `synthesize` |
| Binary (`application/grpc-web+proto`) body handling | If a target rejects grpc-web-text, binary frames need a bytes body door (current doors are `String`-bodied). **Flag for ArchitectureResearch** — defer to grpc-web-text-first; binary is `Degraded` until a bytes door exists. | `execute` |
| Full gRPC over HTTP/2 | OUT OF SCOPE for v10 (reqwest HTTP/2 not compiled, `Cargo.toml:58`). Report `Unavailable` for h2-only services. | — |

### Honesty flags (gRPC-Web)

- **Reflection is the dominant honesty risk.** It's the natural schema source but is a bidi stream that gRPC-Web binary mode can't carry → most real targets will yield `Unavailable` for reflection-based schema recovery. The family's honest MVP is: `discover` (`Supported`) + trailer-status reachability (`Degraded`) + descriptor-based synth (`Supported` *iff* operator supplies a `FileDescriptorSet`). **Never claim `Supported` message recovery from a bare endpoint.**
- Prefer **grpc-web-text (base64)** end-to-end to stay within the owned-`String` message/observation model — avoids a binary-body door entirely for the MVP.

---

## Family 3 — AsyncAPI

**Reachability verdict: document fully recoverable; transport reachability splits by binding.** The AsyncAPI document is discoverable + fully parseable, but roughly half of what it describes runs over broker protocols a black-box HTTP/WS crawler cannot speak. Honest per-channel coverage is the whole game here.

### Which bindings are reachable vs out-of-reach

- **HTTP/WS-reachable (`Supported`/`Degraded`):** `ws`/`wss` channels → reuse the shipped `proto-ws` adapter (`Harness::ws_send`, `harness.rs:556`; `WsAdapter::exercise`, `ws.rs:80-92`); `http` bindings → reuse the JSON door (`Harness::inject_json`, `harness.rs:456`).
- **Out-of-reach brokers (honest `Unavailable`):** `kafka`, `mqtt`, `amqp`, `nats`, `amqp1`, `stomp`, `redis`, `googlepubsub`, etc. — these are non-HTTP broker protocols; a black-box HTTP crawler with rustls+reqwest cannot connect. Report `Unavailable` per-channel (present in the table, never omitted, never a false capability).

### Must-have (table stakes)

| Capability | Black-box observable? | Adapter method | Conf | Notes |
|---|---|---|---|---|
| Discover AsyncAPI docs: `asyncapi.json`/`asyncapi.yaml` at common paths; inline `"asyncapi": "2.x"/"3.0.0"` in crawled bodies | Yes (fetch via read-GET door + passive body sniff) | `discover` | HIGH | Mirror OpenAPI spec-URL probing + graphql surface sniff. `asyncapi` version key distinguishes 2.6 vs 3.0. |
| Import AsyncAPI 2.6 + 3.0: recover channels, operations, messages, servers (+ per-binding protocol) | Doc-parse (pure) | `import` | HIGH | 2.x and 3.0 differ structurally (3.0 splits operations from channels, spec-verified) → two parse paths. `RecoveredOperation` per channel/operation, `reachable:false` until exercised. |
| Classify each channel/server binding: `ws`/`http` (reachable) vs `kafka`/`mqtt`/`amqp`/`nats`/… (out-of-reach) | Doc-parse (pure) | `import`/`report_capability` | HIGH | The honest-coverage core: reachable → candidate for exercise; broker → `Unavailable` row. |
| Exercise WS-bound channels: reuse `proto-ws` `Harness::ws_send` | Yes (gated WS send) | `execute` (delegate to `WsAdapter::exercise`) | HIGH | **Reuse, don't fork:** the shipped WS adapter already does gated one-shot send + bounded read (`ws.rs:80-92`). AsyncAPI supplies the channel URL + message; WS adapter sends. |
| Exercise HTTP-bound channels: reuse the JSON door | Yes (gated POST) | `execute` (via `Harness::inject_json`) | HIGH | HTTP-binding channels are plain JSON POSTs. |
| Synthesize a message from the channel's message schema | Pure synth | `synthesize` → `ExecutableMessage` | HIGH | Fill the AsyncAPI message payload schema (JSON) → body; WS frame or HTTP body per binding. |
| Report honest per-channel status (Unavailable for brokers) | n/a | `report_capability` | HIGH | Broker channels MUST appear as `Unavailable`, not silently dropped (§9.3 honesty). |

### Should-have (differentiator)

| Capability | Black-box observable? | Adapter method | Conf | Notes |
|---|---|---|---|---|
| Fold reachable WS/HTTP channels + their message payload fields into the v2 detect engine surface | Yes | surface hand-off | MEDIUM | Recovered WS/HTTP channels become injectable loci for XSS/injection/authvuln oracles; message payload keys → JSON-body injection targets (`Locus::JsonBody`). |
| `correlate`: producer-channel → consumer-channel EffectLinks (DEPS-01) | Doc-derived + observed | `correlate` → `EffectLink` | MEDIUM | AsyncAPI operations are typed **send** vs **receive** (2.x `publish`/`subscribe`; 3.0 `action: send`/`receive`) — a natural producer/consumer graph even from the doc alone (message flowing between two channels). Strong DEPS-01 fit. |
| `normalize`: fold observed WS frames on a recovered channel back into channel/message facts | Yes | `normalize` (reuse `WsAdapter::normalize`, `ws.rs:65-73`) | MEDIUM | WS adapter already classifies envelope + correlation id from observed frames. |
| Reuse WS correlation-id extraction to seed AsyncAPI message correlation | Yes | `normalize`/`correlate` | MEDIUM | `WsAdapter` already extracts `id`/`correlationId` (`ws.rs:207-215`) → feeds AsyncAPI `correlationId` matching. |

### Defer (honest coverage → Unavailable)

| Capability | Why deferred / honest status | Adapter method |
|---|---|---|
| Kafka / MQTT / AMQP / NATS / STOMP / Redis / PubSub channel exercise | Non-HTTP broker transports unreachable from a black-box HTTP crawler → honest **`Unavailable`** per channel. Recover + report, never exercise. | `execute` |
| SSE / long-poll HTTP-streaming binding exercise | Streaming reads beyond the bounded one-shot window ⇒ `Degraded`. | `execute` |
| Message-mutation campaigns / subscription fuzzing | Anti-features (mirrors `WsAdapter` `mutate` = `PolicyBlocked`, `ws.rs:126-130`). | `mutate` |
| Schema-registry (Avro/Protobuf) payload resolution for broker messages | Out of reach + broker-bound ⇒ `Unavailable`. | `import` |

### Honesty flags (AsyncAPI)

- **The defining honesty property:** a recovered document usually describes mostly *unreachable* brokers. Coverage MUST be **per-channel/per-binding**, with `Unavailable` rows for every broker channel — a family-level `Supported` would be a false capability. This is exactly the `capability.rs` "absence is a status, not a gap" contract (`capability.rs:19-24`).
- Zero new send door needed: `ws` reuses `Harness::ws_send` (`proto-ws`), `http` reuses `Harness::inject_json` (`proto`). The `proto-asyncapi` feature should pull `proto` and (for WS channels) `proto-ws`.

---

## Cross-family: feeding the crawl frontier + the v2 detect engine

All three families are **surface amplifiers** — the point is to hand the shipped v2 scanner new reachable targets, exactly as `OpenApiAdapter::concrete_get_endpoints` folds recovered GETs back into the surface (`openapi.rs:6-7`):

```mermaid
flowchart LR
  crawl[crawl surface\npages/discovered_endpoints/ws_endpoints] --> disc[adapter.discover/import]
  disc --> recov[RecoveredOperation facts]
  recov --> fold[fold reachable ops into AttackSurface]
  fold --> detect[v2 detect engine\nXSS / IDOR / injection / authvuln]
  recov --> synth[adapter.synthesize]
  synth --> exec[adapter.execute -> Harness door]
  exec --> obs[ProtocolObservation]
  obs --> corr[adapter.correlate -> EffectLink DEPS-01]
```

| Family | New surface for v2 detect | New injectable loci |
|---|---|---|
| SOAP | SOAP operation endpoints + envelope params | `Locus::XmlBody` (XXE oracle overlap) + envelope element values |
| gRPC-Web | reachable unary method paths | message fields (once descriptors/reflection give schema) |
| AsyncAPI | reachable `ws`/`http` channels | WS frame payloads + `Locus::JsonBody` message keys |

**DEPS-01 `correlate` per family** (all land in `correlate` → `EffectLink`, `mod.rs:220-224`): SOAP `Create*`→`Get*` id chains; gRPC-Web request-id/resource-id links (once decodable); AsyncAPI send-channel→receive-channel message flow (the strongest fit — operations are typed producer/consumer by spec).

---

## Honesty summary — what MUST ship Degraded/Unavailable

| Family | Capability | Honest status | Reason |
|---|---|---|---|
| SOAP | SOAP endpoint with no recoverable WSDL | `DiscoveryOnly` | endpoint known, operations unknown |
| SOAP | state-changing operations auto-fire | `PolicyBlocked` | destructive gate |
| gRPC-Web | server reflection schema recovery | **`Unavailable`** | bidi-stream RPC, unreachable over unary gRPC-Web |
| gRPC-Web | message synth without descriptors/reflection | **`Degraded`** | opaque protobuf |
| gRPC-Web | streaming methods | `Degraded`/`Unavailable` | gRPC-Web unary-focused |
| gRPC-Web | full gRPC-over-HTTP/2 | `Unavailable` | HTTP/2 not compiled (`Cargo.toml:58`) |
| AsyncAPI | kafka/mqtt/amqp/nats/… channels | **`Unavailable`** (per-channel) | non-HTTP broker transports |
| AsyncAPI | HTTP-streaming/SSE channels | `Degraded` | beyond bounded one-shot read |
| all | mutation/fuzzing campaigns | `PolicyBlocked` | anti-feature (mirror `ws.rs:126-130`) |

---

## Confidence Assessment

| Area | Confidence | Notes |
|---|---|---|
| SOAP/WSDL recovery + execute shape | HIGH | Fully black-box; XXE `Locus::XmlBody` reuse code-grounded (`harness.rs:1127-1140`); content-types spec-verified. |
| gRPC-Web transport + framing + trailer-in-body | HIGH | LPM framing + in-body trailers spec-verified (grpc PROTOCOL-WEB.md); grpc-web-text keeps `String` bodies. |
| gRPC-Web reflection reachability | MEDIUM→LOW (verdict HIGH: it's unreachable) | Reflection is bidi-streaming per `.proto`; gRPC-Web unary-only — high confidence it's `Unavailable`, medium on partial single-shot workarounds. |
| gRPC-Web binary-body door / protobuf encode | MEDIUM | Needs a bytes door + musl-clean protobuf crate decision (flag StackResearch/ArchitectureResearch). |
| AsyncAPI recovery + binding classification | HIGH | Doc fully parseable; ws/http reuse of shipped doors code-grounded; broker-unreachability structural. |
| Feed-to-detect + DEPS-01 correlate | HIGH | Mirrors shipped `concrete_get_endpoints` fold + `EffectLink` model (`mod.rs:146-155`). |

**Overall: HIGH**, with the gRPC-Web schema-recovery reachability as the one place the honest answer is "mostly `Degraded`/`Unavailable`."

---

## Gaps for phase-plan / other dimensions

- **SOAP send door (ARCHITECTURE):** parameterize `Locus::XmlBody` (content-type + `SOAPAction`) or add `Locus::SoapBody` — one gated door, no new client. The single real plumbing item for SOAP.
- **gRPC-Web body model (ARCHITECTURE + STACK):** grpc-web-text (base64) fits the owned-`String` model with zero binary plumbing; binary mode needs a bytes body door — decide MVP scope.
- **Protobuf encode/descriptor parse crate (STACK):** a pure-Rust, banned-class-clean crate for `FileDescriptorSet` parse + message encode (or hand-rolled wire encoding); confirm no `*-sys`/C.
- **XML parse crate (STACK):** pure-Rust, musl-clean, non-entity-expanding XML reader for WSDL/SOAP/AsyncAPI-YAML (note `oas3` already brings a pure-Rust YAML backend, `Cargo.toml:79` — possible reuse for AsyncAPI YAML).
- **Feature wiring (ARCHITECTURE):** `proto-soap`/`proto-grpcweb`/`proto-asyncapi` each `["proto", ...]`; `proto-asyncapi` also pulls `proto-ws` for WS channels; each new crate `optional=true`.

---

## Sources

### Primary (HIGH confidence)
- **SOAP:** W3C SOAP 1.1 Note; W3C SOAP 1.2 Part 1 (Messaging Framework) + Part 2 (Adjuncts, HTTP binding) — `text/xml` + `SOAPAction` (1.1) vs `application/soap+xml` w/ `action` param (1.2), verified via IBM WAS docs + WS-I R2221 (MS Learn Messaging Protocols).
- **WSDL:** W3C WSDL 1.1 Note (`<wsdl:...>`, `<soap:binding>`/`<soap12:binding>`, `<soap:operation soapAction>`); W3C WSDL 2.0 REC.
- **gRPC-Web:** grpc/grpc `doc/PROTOCOL-WEB.md` (LPM framing: 1 flag byte + 4-byte BE length; trailers as final in-body LPM frame with MSB flag `0x80`; `application/grpc-web`/`-text`/`+proto` content-types; text mode = base64, binary = unary-only) — verified.
- **gRPC reflection:** grpc `src/proto/grpc/reflection/v1/reflection.proto` + `v1alpha/reflection.proto` (`ServerReflection.ServerReflectionInfo` is `stream`↔`stream`, i.e. bidirectional streaming) — verified.
- **AsyncAPI:** AsyncAPI 3.0.0 spec (asyncapi.com/docs/reference/specification/v3.0.0) + 2.6; asyncapi/bindings repo (ws/http/kafka/mqtt/amqp/nats/… binding list); "Adding bindings" concept doc — verified.

### Code-grounded seams (verified this session)
- `src/protocol/mod.rs:161-225` (`ProtocolAdapter` 9 methods, pure defaults), `:100-155` (`RecoveredOperation`/`ExecutableMessage`/`ProtocolObservation`/`EffectLink`).
- `src/protocol/openapi.rs:1-20` (send-monopoly + honesty H3), `graphql.rs:112-166` (surface recovery), `ws.rs:80-132` (gated exercise + honest `report_capability`).
- `src/detect/harness.rs:455-535` (`inject_json*` doors), `:556` (`ws_send`), `:1101-1140` (`Locus::JsonBody`/`Locus::XmlBody`/`Locus::Header`), `:1264-1291` (`retain_headers` — `content-type` retained by default).
- `src/capability.rs:26-45` (7-status lattice), `:19-24` (absence-is-a-status honesty contract).
- `src/report.rs:266-311` (`AttackSurface` discovery channels), `Cargo.toml:58,79,145-148` (transport reality + feature-gating precedent).

### Secondary (MEDIUM confidence)
- DeepWiki grpc-web / traefik grpc-web wire-protocol writeups (framing/content-type corroboration); node-xml-toolkit SOAP support (SOAPAction resolution); AsyncAPI 3.0 guides.

---
*Research completed: 2026-07-18 — FEATURES dimension for v10.0*
