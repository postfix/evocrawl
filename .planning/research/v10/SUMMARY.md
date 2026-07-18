# Project Research Summary — v10.0 New protocol families (SOAP/WSDL · gRPC-Web · AsyncAPI)

**Project:** EvoCrawl (Rust DAST security web crawler/scanner)
**Domain:** Protocol-surface reconstruction — new feature-gated `ProtocolAdapter`s over the shipped HTTP/WS door
**Researched:** 2026-07-18
**Confidence:** HIGH (integration seams verified at HEAD, file:line cited; wire specs verify-don't-recall). MEDIUM on two deliberately-deferred phase-plan calls (SOAP send-door mechanism; gRPC-Web reflection reachability + protobuf crate).

## Executive Summary

v10.0 adds three new protocol adapters to the v6 reconstruction layer — **SOAP/WSDL**, **gRPC-Web**,
and **AsyncAPI** — each an implementation of the shipped `ProtocolAdapter` trait
(`src/protocol/mod.rs:161-225`), behind its own off-by-default feature (`proto-soap`,
`proto-grpcweb`, `proto-asyncapi`), so the single-static-musl default binary is **byte-unchanged by
construction** (the whole `protocol` tree is already `#[cfg(feature="proto")]`-gated at
`lib.rs:48-49`). Recovery/synthesis stay pure; the only I/O is `execute` through the one gated
`Harness`. Each family amplifies the crawl surface — recovered operations feed the v2 detect engine
(XSS/IDOR/injection/authvuln) exactly as OpenAPI/GraphQL recovery already do.

Research across four dimensions converges on a clear **reachability gradient** that fixes the
risk-first order: **SOAP is fully black-box reachable** (plain XML-over-HTTP/1.1 POST, closest to the
shipped `oast` `Locus::XmlBody` arm — lands first, highest yield) > **gRPC-Web is transport-reachable
but schema recovery is the wall** (HTTP/1.1 framing works; protobuf is opaque without a
reflection/FileDescriptorSet, commonly disabled in prod → honest `Degraded`/`Unavailable`) >
**AsyncAPI is doc-recoverable but half its transports are out of reach** (ws/http bindings reuse the
shipped WS door; kafka/mqtt/amqp/nats are first-class `Unavailable`, never a false capability).

The **load-bearing engineering question is the send doors**. All three families are HTTP-reachable
only as POST-with-a-body (SOAP, gRPC-Web) or WS-upgrade (AsyncAPI's ws binding) — so `replay_as`
(GET-only) is unusable and `inject_json` (hardcodes `application/json`) is the wrong content-type.
**SOAP and gRPC-Web each need one new gated POST-body door** (a new `Locus` variant vs cfg-widening
the `oast` `XmlBody` arm — a P61 plan call) that sets a caller-chosen content-type + a tiny header
allowlist and routes through `inject_as` so the `scope→method→destructive→budget→rate` gate order is
inherited verbatim; **AsyncAPI's ws binding reuses `Harness::ws_send` with zero new plumbing** (which
forces `proto-asyncapi ⇒ proto-ws`). gRPC-Web's binary protobuf framing fits the String-typed
`ExecutableMessage.body` cleanly via the base64 `application/grpc-web-text` wire variant — no trait
type-widening.

The dominant risks are **the scanner parsing untrusted wire formats safely** (a scanner that is
itself XXE-vulnerable on a hostile WSDL is a critical own-goal; a gRPC-Web framing off-by-one is a
panic-on-hostile-body DoS) and **honest coverage** (no guessed protobuf field decode without a
descriptor; no faked broker reach). Both are solvable with the shipped discipline: an XXE-safe
pure-Rust XML reader, bounds-checked panic-free framing under the existing 10 MiB body cap,
`CapabilityStatus` honesty (`NotObserved` ≠ `NotPresent`), and per-family firing negative controls.

## Key Findings

### Recommended Stack

Each family adds **at most one new optional, pure-Rust, banned-class-clean crate**, activated ONLY
under its v10 feature (the v6/v9 gold standard); the default `cargo tree -e no-dev` graph stays
byte-unchanged.

- **SOAP/WSDL → `quick-xml` (≥ 0.41, pin per RUSTSEC-2026-0194; `default-features=false`).** Pure
  Rust, **XXE-safe by construction** — does not resolve external entities or process DTDs, so a
  hostile WSDL cannot read a file or SSRF the scanner host. Prefer the streaming `Reader`; never
  enable an entity-expansion helper. First untrusted-XML surface the product has ever parsed.
- **gRPC-Web → `prost` (runtime, ≥ 0.13) + `prost-reflect` (≥ 0.14) — NO codegen, NO `tonic`.**
  gRPC-Web is HTTP/1.1 with framing *in the body*; we hand-roll the 5-byte-prefixed frame codec and
  use `prost` for message bytes. `prost-reflect` gives *dynamic* decode ONLY with a runtime
  FileDescriptorSet (from reflection or an operator-supplied descriptor) — it is not schemaless
  magic. Base64 `grpc-web-text` keeps the wire body a `String`.
- **AsyncAPI → `serde_json` (in-graph) + the `oas3` YAML backend (`serde_norway`) — NO `serde_yaml`.**
  AsyncAPI docs are JSON or YAML; JSON is free. For YAML, reuse the maintained `serde_norway`/
  `yaml_serde` backend `oas3` already brings — **`serde_yaml`/`serde_yml` are HARD-BANNED**
  (`banned-dep-gate.sh:131-141`; `serde_yml` = RUSTSEC-2025-0068 unsound/unmaintained; both pure-Rust
  so invisible to the `*-sys` regex — the explicit name-grep is the gate).

**What NOT to use (banned-class / build-breaking traps):** `tonic`/`tonic-web` (gRPC-over-HTTP/2:
pulls `h2` + `aws-lc-rs`; reqwest here has no http2 anyway), `prost-build`/`tonic-build` (need the
external `protoc` binary — breaks self-contained build; use the runtime crate only), `libxml`
(C `libxml2` via bindgen — banned `*-sys` + breaks musl-static), `serde_yaml`/`serde_yml`
(hard-banned above), any second HTTP/WS client (send-monopoly).

### Expected Features (recovery-capability landscape)

**Must have (table stakes):**
- **SOAP:** WSDL 1.1/2.0 `import` → operations (name, `soapAction`, port `address`);
  description-free `discover` from `?wsdl`/`text/xml`/`application/soap+xml`/SOAP-envelope signals;
  SOAP 1.1/1.2 envelope `synthesize` + `execute` (correct content-type + `SOAPAction`,
  destructive-gated); fault-vs-success `normalize` (HTTP 500 + `<soap:Fault>`). Mostly `Supported`.
- **gRPC-Web:** endpoint `discover` from `application/grpc-web*` content-types + `/pkg.Service/Method`
  paths; frame codec (`normalize`) with `grpc-status` outcome; `import` of a descriptor when
  reachable. Honest `Degraded`/`Unavailable` when opaque.
- **AsyncAPI:** doc `import` → channels/operations/messages/servers (2.6 **and** 3.0 shapes);
  ws/wss channel `execute` via reused `ws_send`; per-binding honest coverage.

**Should have (differentiators):**
- SOAP + gRPC-Web + AsyncAPI recovered ops folded into the crawl frontier + v2 detect engine (mirror
  `OpenApiAdapter::concrete_get_endpoints`) — the real product value: new reachable attack surface.
- `correlate`/`EffectLink` (DEPS-01): AsyncAPI pub/sub channels ARE producer→consumer edges by
  construction (strongest fit); SOAP/gRPC-Web emit links only when observed.
- gRPC-Web reflection-based dynamic decode → `Supported` for reflected methods.

**Defer (honest coverage / later milestone):**
- SOAP/gRPC-Web/AsyncAPI **mutation/fuzzing campaigns** → `PolicyBlocked` (destructive; a future
  family). gRPC-Web **full gRPC over HTTP/2** → `Unavailable` (not compiled). AsyncAPI **broker
  bindings** (kafka/mqtt/amqp/nats) → per-channel `Unavailable`. AsyncAPI HTTP-streaming/SSE →
  `Degraded`. SOAP with no recoverable WSDL → `DiscoveryOnly`.

### Architecture Approach

No greenfield layer — three submodules on the shipped v6 spine:

1. **`src/protocol/{soap,grpcweb,asyncapi}.rs`** — each `#[cfg(feature="proto-*")]`, mirroring
   `openapi.rs`/`graphql.rs`/`ws.rs`; implements only the trait methods it honestly does (7 of 8 have
   empty default impls). `adapter_capability_table()` (`mod.rs:44-85`) extends in fixed order
   **soap→grpcweb→asyncapi** (appended after websocket, so the v6 golden order is unchanged).
2. **Send doors (`src/detect/harness.rs`)** — SOAP + gRPC-Web each get one new gated POST-body door
   (new `Locus::SoapBody`/`GrpcWebBody` variant, or cfg-widen the `oast` `XmlBody` arm — P61 call),
   routed through `inject_as` (gate order inherited). AsyncAPI reuses `ws_send` (⇒ `proto-asyncapi`
   activates `proto-ws`). **No `retain_headers` change needed** (unlike v9 CORS): `content-type` is
   already retained (branches gRPC-Web text vs binary); gRPC-status rides the body trailer frame, and
   SOAP faults are HTTP-500 + body — confirm at plan.
3. **Capability/coverage** — `AdapterCapability`/`CapabilityStatus`/`FamilyCoverage` need **no type
   change**; row-only extension. `ScanReport` capability field is already `#[cfg(proto)]`+skip-if-empty
   threaded; new rows serialize free across JSON/NDJSON/SARIF. Recovered-surface findings (exposed
   WSDL → CWE-651, etc.) use the shipped `rule_for` auto-derivation; recovery itself is never an authz
   finding (GraphQL's stance, `graphql.rs:11-15`).
4. **Send-monopoly** — the recursive `src/protocol/**` source-scan covers the new files by
   construction; extend the required-file set (`sec_regression.rs:550`) to
   `soap.rs`/`grpcweb.rs`/`asyncapi.rs` and give each a `#[cfg(test-bypass)] _bypass_direct_send`
   firing control.

**Suggested build order:** Foundation (P60) → SOAP (P61) → gRPC-Web (P62) → AsyncAPI (P63) → close
(P64).

### Critical Pitfalls (top of 12)

1. **XXE in our OWN WSDL/SOAP parser** (CRITICAL own-goal) — a scanner that reads a local file / SSRFs
   itself on a hostile WSDL. Prevent with `quick-xml` (no DTD/external-entity resolution), the 10 MiB
   body cap, and an entity-bomb + `SYSTEM`-entity firing negative control fixture.
2. **Banned-dep-class trap** — `tonic`(h2/aws-lc), `prost-build`(protoc), `libxml`(C), `serde_yaml`/
   `serde_yml`(hard-banned, invisible to the `*-sys` regex). Prevent: runtime-only protobuf +
   hand-rolled framing; `quick-xml`; `oas3`'s `serde_norway`; extend `banned-dep-gate.sh`
   PROTO_FEATURES + the explicit name-grep to the three new features (per-feature AND combined).
3. **Single-static-musl byte-unchanged regression** — an un-gated line in an always-compiled file, or
   a non-optional crate. Prevent: everything behind `proto-*`; whole-const gating of any
   `retain_headers` touch (fn-local-const `nm` blind spot); the `nm` cfg-coverage gate +
   `cargo tree -e no-dev` before==after + a retained-header behavior test if touched.
4. **Send-monopoly regression** — gRPC-Web's custom framing tempts a bespoke client. Prevent: build
   the frame in the pure adapter, send through the harness door; extend the scan required-set; per-
   adapter `_bypass_direct_send`.
5. **protobuf-without-schema opacity** — no descriptor ⇒ opaque; a guessed field decode is an FP
   factory. Prevent: decode ONLY with a real FileDescriptorSet (reflection or supplied); else
   `Degraded`/`Unavailable`; report only schema-free facts (paths, `grpc-status`, presence/size).
6. **gRPC-Web framing subtleties** — 5-byte BE prefix, `0x80` trailer frame (trailers-in-body),
   `grpc-web-text` base64, `grpc-status` ≠ HTTP-200 status. Prevent: length-checked panic-free
   framing under the body cap; content-type-first branch; outcome from the trailer's `grpc-status`.

(Full set also: AsyncAPI 2.x-vs-3.0 skew + off-HTTP transports; dishonest coverage/over-claim;
read-safe/non-destructive gating; determinism/net-free/EnumBudget; XML/YAML DoS + supply-chain
RUSTSEC pins; SOAP 1.1/1.2 content-type/binding skew.)

## Implications for Roadmap

Phases continue from 59 → **v10.0 starts at phase 60**. Risk-first (SOAP → gRPC-Web → AsyncAPI),
Foundation-first, close last — mirrors shipped v6/v7/v8/v9.

- **P60 — Foundation, module scaffold & shared send-door plumbing.** The three off-by-default
  features (`proto-asyncapi` pulls `proto-ws`); three honest stub adapters registered in
  `adapter_capability_table()` (order soap→grpcweb→asyncapi) + `--scan`-selectable; the shared gated
  POST-body door(s); extended send-monopoly required-set + per-adapter negative control; extended
  banned-dep matrix (+ name-grep); the `nm` byte-unchanged + `cargo tree` gates. Families 61–63 become
  additive adapter impls.
- **P61 — SOAP/WSDL.** WSDL 1.1/2.0 recovery + description-free discover; SOAP 1.1/1.2 synth/execute
  via the P60 door (destructive-gated); XXE-safe parse + entity-bomb negative control; net-free
  fixtures. *(Plan-time: new-`Locus`-vs-widen door; read-only op classification — default gated.)*
- **P62 — gRPC-Web.** Panic-free frame codec (BE u32 len, `0x80` trailer, `-text` base64,
  `grpc-status` outcome, no `te:trailers`, `x-grpc-web`); descriptor `import`; honest reflection
  coverage (Supported when reachable, else Degraded/Unavailable — never a guessed decode). *(Plan-time:
  reflection reachability over HTTP/1.1 gRPC-Web; prost vs hand-roll under banned-class.)*
- **P63 — AsyncAPI.** 2.6/3.0 doc recovery; ws/wss channels via reused `ws_send`; kafka/mqtt/amqp/nats
  first-class `Unavailable`; pub/sub `correlate` EffectLinks.
- **P64 — Honest output, safety, determinism & close.** Six-family capability table across
  JSON/NDJSON/SARIF (deterministic order; nothing omitted); recovered-surface findings via `rule_for`;
  send-monopoly scan over the three adapters + controls; banned-dep matrix + byte-unchanged re-verify
  (all feature graphs + combined); net-free determinism suite; docs refresh; security review +
  MILESTONE-AUDIT.

### Research Flags (resolve at phase-plan)

- **P61 (SOAP door):** new `Locus::SoapBody` variant (cleaner, no cross-milestone coupling —
  recommended) vs cfg-widening the `oast` `Locus::XmlBody` arm (reuse, couples `proto-soap` to `oast`).
- **P61 (SOAP read-safety):** default destructive-gated (POST); classify an op read-only only with a
  reliable side-effect-free signal (WSDL rarely proves it).
- **P62 (gRPC-Web reflection):** `ServerReflection` is a bidi-streaming RPC; gRPC-Web over HTTP/1.1
  may only reach unary/server-stream ⇒ reflection may be `Degraded`/`Unavailable`. Default:
  `.proto`/descriptor-import `Supported` + reflection `Degraded`; verify the wire reachability at plan.
- **P62 (protobuf crate):** `prost`+`prost-reflect` runtime vs hand-rolled varint scanning — a STACK
  call under banned-class; whatever is chosen is `optional`, pure-Rust, banned-class-clean.
- **P60/P62 (retain_headers):** likely **no** change (content-type already retained; gRPC-status in
  body; SOAP fault in body) — confirm at plan; if any header must be retained, whole-const gate it.
- **P64 (finding set):** which recovered-surface findings each family emits (exposed WSDL CWE-651,
  reflection-enabled endpoint) vs left to the authz detectors — confirm at close.

## Confidence Assessment

| Area | Confidence | Notes |
| --- | --- | --- |
| Stack | HIGH | Pure-Rust/banned-class-clean verdict per family; RUSTSEC pins + `serde_yaml` ban folded. MEDIUM on prost-vs-handroll (P62). |
| Features | HIGH | Recovery shapes grounded in W3C SOAP/WSDL, gRPC-Web PROTOCOL-WEB.md, AsyncAPI 3.0; reachability gradient explicit. |
| Architecture | HIGH | Every seam verified at HEAD (file:line). MEDIUM on new-Locus-vs-widen door + gRPC-Web reflection reachability. |
| Pitfalls | HIGH | Every external claim cited (specs/OWASP/RUSTSEC); seams verified vs shipped harness/capability/sec_regression. |

**Overall confidence:** HIGH.

### Gaps to Address
- SOAP send-door mechanism (P61 plan).
- gRPC-Web reflection reachability + protobuf crate (P62 plan/STACK).
- Per-family recovered-surface finding set + CWEs vs authz boundary (P64).
- `retain_headers` necessity (likely none — confirm at plan).

## Sources

### Primary — shipped code (HIGH; verified at HEAD)
- `src/lib.rs:48-56`; `src/protocol/mod.rs:35-40,44-85,92-155,161-225`;
  `src/protocol/{openapi,graphql,ws}.rs`; `src/detect/harness.rs:326-444,446-535,546-635,849-904,1028-1142,1258-1294`;
  `src/detect/candidate.rs:16-63`; `src/capability.rs:28-145`; `src/detect/mod.rs:200-205,288-289`;
  `Cargo.toml:58,64,145-148`; `tests/sec_regression.rs:449-582,600-660`; `scripts/banned-dep-gate.sh:26,34,123,131-141`.

### Primary — external protocol specs (HIGH; verify-don't-recall)
- W3C SOAP 1.1 (§6 HTTP binding, `text/xml`+`SOAPAction`), SOAP 1.2 Part 2 (`application/soap+xml`),
  WSDL 1.1 / WSDL 2.0.
- grpc/grpc-web `doc/PROTOCOL-WEB.md` (content subtypes, flag+4-byte-len framing, trailers-in-body MSB
  `0x80`, HTTP/1.1, `te:trailers` NOT required); gRPC Server Reflection Protocol (bidi-streaming).
- AsyncAPI 3.0 spec + 2.x→3.0 migration; protobuf.dev encoding guide.
- OWASP XXE Prevention Cheat Sheet; CWE-611/776/651.
- RUSTSEC-2025-0068 (`serde_yml`), RUSTSEC-2026-0194 (`quick-xml`).

### Secondary (MEDIUM)
- `quick-xml`/`prost`/`prost-reflect`/`serde_norway` crate docs; `tonic`/`prost-build` graph (banned-class evidence); kreya gRPC-Web framing writeup.

---
*Research completed: 2026-07-18*
*Ready for roadmap: yes (2 MEDIUM items flagged for phase-plan)*
