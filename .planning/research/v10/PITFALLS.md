# v10.0 PITFALLS — New protocol families (SOAP/WSDL · gRPC-Web · AsyncAPI)

**Domain:** Feature-gated black-box `ProtocolAdapter`s (SOAP/WSDL, gRPC-Web, AsyncAPI) over the shipped HTTP door, in a single-static-musl Rust DAST scanner
**Researched:** 2026-07-18
**Confidence:** HIGH (every external protocol/crate claim cited to the gRPC-Web spec / OWASP / AsyncAPI spec / protobuf.dev / RUSTSEC / crate docs; every integration/seam claim VERIFIED against shipped code read 2026-07-18)

_Author: PitfallsResearch (verify-don't-recall per `skill://anvil-research`). Integration/seam claims are VERIFIED against shipped code: `src/protocol/mod.rs` (the `ProtocolAdapter` §9.2 trait — 8 methods, recovery PURE, only `execute` does I/O; whole tree cfg-gated), `src/protocol/openapi.rs` + `ws.rs` (recovery-purity, `reachable:false` discovery-not-reachability, `confirm_reachable` read-only GET, mutating→`POLICY_BLOCKED`), `src/detect/harness.rs` (gate chain `scope→method→destructive→budget→rate`, `DESTRUCTIVE_METHODS`, `inject_json`/`inject_json_read`, `MAX_INJECTION_BODY_BYTES=10 MiB`, `EnumBudget`, `retain_headers` RETAINED const), `src/capability.rs` (7-status `CapabilityStatus`, no `NotPresent`), `tests/sec_regression.rs` (the `src/protocol/**` recursive send-monopoly scan + fireable `_bypass_direct_send` control), `scripts/banned-dep-gate.sh` (banned-class regex + per-feature graph matrix), `Cargo.toml` (feature-gating precedent; reqwest with NO http2 feature)._

> **Reading key.** Every pitfall is prevention-first and tied to a LOCKED v10 constraint: single-static-musl DEFAULT byte-unchanged (all v10 behind NEW off-by-default `proto-soap`/`proto-grpcweb`/`proto-asyncapi`); NO banned dep CLASS in any graph (NO C/OpenSSL/native-tls/`aws-lc*`/`*-sys`; TLS = rustls+ring); ONE gated `Harness` send chokepoint (extend, never fork — the v6 `reqwest-websocket` precedent); black-box + read-safe/non-destructive; deterministic net-free seeded tests; §9.3 honesty via `CapabilityStatus`; per-family firing negative control. **Two disciplines dominate v10 and recur below:** (a) **we now PARSE untrusted, target-supplied wire formats** (WSDL/SOAP XML, protobuf frames, AsyncAPI docs) — the scanner's own parser is a new attack surface (XXE, DoS, panics) it never had when it only *injected*; (b) **reach is mostly out of a black-box crawler's hands** — protobuf without a schema is opaque, AsyncAPI's real transports are Kafka/MQTT/AMQP — so honest `Degraded`/`Unavailable` is the norm, and a guessed decode or a false "clean" is the failure mode, not a missing feature.

---

## CRITICAL PITFALLS

### Pitfall 1 — XXE in our OWN WSDL/SOAP XML parser: a security scanner that is itself XXE-vulnerable (critical own-goal)

**What goes wrong.** The SOAP adapter fetches a target-supplied `?wsdl` document (or normalizes an observed SOAP envelope) and feeds it to an XML parser that resolves `<!DOCTYPE>`/`<!ENTITY>` declarations. A hostile target serves a WSDL containing an external-entity or parameter-entity payload (`<!ENTITY x SYSTEM "file:///etc/passwd">`, `http://169.254.169.254/…`, or a nested "billion laughs" expansion). Our scanner then reads a local file, performs SSRF *from the scanner host*, or OOMs — while *scanning* the attacker's site. This is distinct from the v8 XXE **oracle**, which *injects* XXE into a target; here **WE are the victim parsing untrusted XML** (CWE-611 external-entity, CWE-776 entity-expansion).

**Why it bites THIS project.** The product has never parsed untrusted XML before (grep confirms **no** XML crate in the graph today). SOAP/WSDL is the first time target-controlled XML enters our own process. A DAST tool that leaks its own secrets/SSRFs its own network on contact with a malicious target is a catastrophic credibility and safety failure — worse than a missed finding.

**How to avoid.**
- **Use `quick-xml` (pure-Rust) — XXE-safe by construction.** `quick-xml` does **not** resolve external entities and does **not** process DTD declarations at all: there is no code path to fetch a URL or read a file from crafted XML ([quick-xml — no DTD/external-entity resolution](https://docs.rs/quick-xml); [OWASP XXE Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)). This is the same "safe-default, don't-enable-the-dangerous-knob" posture OWASP prescribes. Prefer streaming `quick-xml::Reader` over any tree/DOM builder; keep entity handling at the default (unresolved) — never call an entity-expansion helper.
- **Ban the tempting C wrapper outright.** The `libxml` crate wraps `libxml2` via `bindgen`+`pkg-config` (a `*-sys` C-FFI dep needing `clang`/`libxml2-dev`) — a LOCKED-banned class that also breaks musl-static ([libxml crate — C bindings](https://crates.io/crates/libxml)). Do **not** reach for it "for real WSDL fidelity". Also avoid `xml-rs`/`serde-xml-rs` unless verified to never expand external entities.
- **Parse under the existing body cap.** Route the WSDL fetch through the harness read path so `MAX_INJECTION_BODY_BYTES = 10 MiB` bounds the input before allocation (VERIFIED `harness.rs:1300`, `read_capped_body` `harness.rs:1302-1319`) — a second-line defense against oversized/expanding XML even though `quick-xml` won't expand entities.
- **Ship a firing negative control.** A fixture WSDL carrying a `SYSTEM` entity + a billion-laughs body MUST parse to *no* file read / *no* egress and MUST NOT OOM; assert the entity text is treated as inert.

**Warning signs.** `libxml`/`xml-rs`/`serde-xml-rs` (or any DTD/entity-resolving API) appears in the `proto-soap` graph; a test WSDL with `<!ENTITY … SYSTEM>` produces file contents or an outbound request; parsing an entity-bomb hangs the test.

**Phase to address.** P-SOAP (XML substrate lands with the SOAP adapter; the crate choice + banned-class assertion is fixed in P-Foundation). Verify: XXE + entity-bomb fixture is inert; `proto-soap` graph is `libxml`/`*-sys`-free. _(Confidence: HIGH — quick-xml XXE-safety + libxml C-binding both source-verified.)_

---

### Pitfall 2 — Banned-dep-class trap: `tonic`/`prost-build`/`libxml`/`serde_yaml` drag C, HTTP/2, `aws-lc`, `protoc`, or an unsound crate into the graph

**What goes wrong.** Each family has an "obvious" batteries-included crate that violates the LOCKED banned-class invariant:
- **gRPC-Web → `tonic`.** `tonic` is gRPC-over-HTTP/2: it pulls `hyper` + the `h2` crate, and its TLS pulls `aws-lc-rs` by default (only optional `tls-ring`) ([tonic docs: h2 dependency, tls-aws-lc](https://docs.rs/tonic)). `aws-lc-sys` is explicitly banned (`banned-dep-gate.sh:26`), and reqwest 0.13 in this repo has **no** http2 feature compiled (`Cargo.toml:58`), so tonic's transport can't even share the one client — it would be a second, banned egress stack.
- **protobuf codegen → `prost-build`/`tonic-build`.** These require the external `protoc` C++ binary at build time (`prost` dropped bundling it in 0.11) ([prost-build needs protoc](https://github.com/tokio-rs/prost)) — breaks the self-contained/reproducible build. The `prost` **runtime** is pure-Rust and fine; codegen is the trap.
- **XML → `libxml`** (C `libxml2` via bindgen — see Pitfall 1).
- **YAML → `serde_yaml`/`serde_yml`.** Both are HARD-BANNED (`banned-dep-gate.sh:131-141`): `serde_yml` is [RUSTSEC-2025-0068](https://rustsec.org/advisories/RUSTSEC-2025-0068.html) (unsound + unmaintained) and `serde_yaml` is deprecated. They are pure-Rust so **invisible to the `*-sys` regex** — a silent bypass of the class gate. *(Cross-researcher note: v10 `STACK.md` initially listed `serde_yaml ^0.9` as "Banned-Clean: Yes" — flagged to StackResearch; being corrected to the `oas3` `yaml-spec`→`yaml_serde` precedent.)*

**Why it bites THIS project.** These are the "just use the ecosystem's gRPC/XML/YAML crate" defaults an implementer will reach for first. Any one of them byte-changes the graph, breaks musl-static, or leaks a banned class — and `serde_yaml`/`serde_yml` slip past the primary `*-sys` regex entirely.

**How to avoid.**
- **gRPC-Web needs NO gRPC framework.** gRPC-Web is HTTP/1.1 with framing *in the body* (Pitfall 6) — we only need to (a) build a 5-byte-prefixed request body and (b) parse framed response bytes. Use the pure-Rust `prost` **runtime** (or hand-roll varint/length-delimited scanning) for message bytes; obtain descriptors via `prost-reflect` **only when a FileDescriptorSet is available** (Pitfall 5). Never add `tonic`/`tonic-web`/`prost-build`/`tonic-build` to any graph.
- **XML = `quick-xml`; YAML = the shipped `oas3` `yaml-spec` backend** (`yaml_serde`/`serde_norway`, already vetted `Cargo.toml:75-79`, `banned-dep-gate.sh:131-141`) — do not introduce a second YAML crate for AsyncAPI. AsyncAPI docs are commonly JSON too, so `serde_json` (in-graph) covers a large fraction with zero new crate.
- **Extend the banned-dep matrix.** Add `proto-soap proto-grpcweb proto-asyncapi` to `PROTO_FEATURES` (`banned-dep-gate.sh:34`) and to the combined-graph assertion (`:123`), and extend the explicit `serde_yml|serde_yaml` grep (`:134`) to cover the AsyncAPI feature. Each new feature graph MUST resolve banned-class-clean, verified per-feature and combined (feature unification differs from per-feature).
- **Prefer optional `dep:` edges to crates already in `Cargo.lock`** where possible (the v9 `authvuln` gold standard): `base64` (grpc-web-text) is already optional-in-graph (`Cargo.toml:99`); `serde_json` is in-graph.

**Warning signs.** `cargo tree --features proto-grpcweb` shows `tonic`/`h2`/`aws-lc-sys`/`hyper`; the build shells out to `protoc`; `serde_yaml`/`serde_yml`/`libxml` in any proto-* graph; the class gate passes but a pure-Rust unsound crate slipped in (the regex can't see it → the explicit name-grep must).

**Phase to address.** P-Foundation (dep decisions + gate extension), enforced per family. Verify: `scripts/banned-dep-gate.sh` extended and green for all three new features + combined; explicit `serde_yaml|serde_yml|libxml` name-grep over each. _(Confidence: HIGH — tonic h2/aws-lc, prost-build protoc, libxml bindgen, RUSTSEC-2025-0068 all source-verified.)_

---

### Pitfall 3 — Single-static-musl byte-unchanged regression: un-gated lines in always-compiled files / a new crate leaking into the default graph

**What goes wrong.** A v10 crate becomes a non-optional dep, or a `#[cfg(feature="proto-*")]`-gated change to an *always-compiled* file (e.g. the `Harness`, `capability.rs`, `report.rs`/`AttackSurface`, a `Locus` match arm) leaks an **un-gated** line into the default rlib — silently byte-changing the default single-static-musl binary. The v9 `[RT:hdr]` case is the canonical trap: a **fn-local `const`** (like `retain_headers`'s RETAINED set, `harness.rs:1258-1294`) that the `nm` gate **cannot see**, so a widened const escapes the symbol-level check.

**Why it bites THIS project.** "Default binary byte-unchanged" is the headline LOCKED invariant (RT:B2 — held across v6/v7/v8/v9). SOAP/gRPC-Web/AsyncAPI all want new response headers retained (`SOAPAction`, `Content-Type: application/soap+xml` / `application/grpc-web(+text)`, `grpc-status`), which means touching the always-compiled `retain_headers` — exactly the fn-local-const blind spot.

**How to avoid.**
- **All v10 code behind NEW off-by-default features.** `proto-soap`/`proto-grpcweb`/`proto-asyncapi` mirror `proto-openapi`/`proto-ws` (`Cargo.toml:145-148`): each `= ["proto", "dep:<crate>"]`, all optional, `default = ["jstier2"]` untouched. The whole `src/protocol/**` tree is already gated (`mod.rs:3-6`); new adapter submodules add `#[cfg(feature="proto-soap")] pub mod soap;` etc.
- **Every edit to an always-compiled file is wholly cfg-gated with ZERO un-gated lines** — the v7/v8/v9 discipline. For `retain_headers`, gate the **WHOLE const** (`#[cfg(not(any(proto-*)))]` N-name vs `#[cfg(any(proto-*))]` M-name), never an element-cfg, exactly as v9 did for the CORS headers ([RT:hdr]).
- **Two local, load-bearing proofs.** (1) The **`nm` cfg-coverage gate**: the default rlib contains no `proto-soap`/`-grpcweb`/`-asyncapi`-only symbols. (2) A **behavior test** for the fn-local-const blind spot: assert the DEFAULT retained-header set is byte-identical and each `proto-*` build additionally keeps EXACTLY its family's headers, both directions (the `nm` gate can't see the const, so this test is load-bearing). Plus `cargo tree -e no-dev` default graph before==after.

**Warning signs.** `nm` shows a `proto-*` symbol in the default rlib; `cargo tree -e no-dev` (default) changed; a `retain_headers`/`AttackSurface`/`Locus` edit has any line outside a `#[cfg]`; a crate is declared without `optional = true`.

**Phase to address.** P-Foundation (feature gates + retain_headers additive + the two gates), re-checked at P-Close. Verify: `nm` gate + retain_headers behavior test both directions + cargo-tree diff empty. _(Confidence: HIGH — retain_headers const + gating precedent verified.)_

---

### Pitfall 4 — Send-monopoly regression: an adapter builds its own client (gRPC-Web's custom framing is the strongest temptation)

**What goes wrong.** gRPC-Web needs a specific request body (5-byte-prefixed protobuf) and specific headers (`content-type: application/grpc-web+proto`, `x-grpc-web: 1`, `te: trailers`). The framing feels "special enough" to justify a bespoke HTTP client or a direct `reqwest`/`tonic-web` call inside `src/protocol/grpcweb.rs` — bypassing the ONE gated `Harness` send door. AsyncAPI's WS-reachable channels similarly tempt a direct socket instead of `Harness::ws_send`.

**Why it bites THIS project.** "Every byte that leaves the process goes through `Harness`" is LOCKED. The framing specialness is *body construction*, not *transport* — it does not need a new client. The v6 WS adapter proved the pattern: reqwest's `RequestBuilder` was *upgraded* via `reqwest-websocket`, inheriting rustls+ring/cookies/auth, rather than forking the client (`Cargo.toml:60-64`; `ws.rs:11-16`).

**How to avoid.**
- **gRPC-Web sends through `Harness::inject_json`'s sibling pattern.** The gRPC-Web request is a POST with a *bytes* body + explicit headers; build the framed body in the adapter (pure), then hand it to a harness door that does the send under the full `scope→method→destructive→budget→rate` chain (`harness.rs:326-444`). If a raw-bytes body door is needed, add it in `harness.rs` (the sanctioned sender), serialized/sent in-tree via `.body(..)` + explicit content-type — never reqwest's `json` feature, mirroring `inject_json`'s "no new dep, no parallel client" note (`harness.rs:446-454`). The adapter's `execute` calls the harness; recovery/framing/synthesis stay PURE (`mod.rs:8-24`, `203-212`).
- **The recursive scan covers the new adapters BY CONSTRUCTION.** `tests/sec_regression.rs`'s `collect_rs_files` walks all of `src/protocol/**` (`:539`, recursive `:384-395`), and `scan_protocol_file` bans `reqwest` + WS-client tokens (`:498-503`). **BUT** the coverage assertion hard-lists `["mod.rs","graphql.rs","openapi.rs","ws.rs"]` (`:550`) — **extend it to `soap.rs`/`grpcweb.rs`/`asyncapi.rs`** or a renamed file silently un-covers. If gRPC-Web can reach a WS/HTTP-client token not yet in the set, add it.
- **Per-carve-out firing negative control.** Each new adapter ships a `#[cfg(feature="test-bypass")] _bypass_direct_send` (like `ws.rs:273-279`, `openapi.rs`, `graphql.rs`) that does a DIRECT send so the scan FIRES under `--features test-bypass` (`:566-576`).

**Warning signs.** `reqwest`/`tonic`/`hyper`/`.upgrade(`/socket tokens on a live line in `src/protocol/grpcweb.rs`/`soap.rs`/`asyncapi.rs`; the scan's required-file list wasn't extended; a new adapter has no `_bypass_direct_send`.

**Phase to address.** P-Foundation (extend the scan's required-file list + a harness bytes-body door if needed), per family (each carve-out control). Verify: scan covers all v10 adapter files and fires under `test-bypass`. _(Confidence: HIGH — scan structure + WS-upgrade precedent verified.)_

---

## HIGH-SEVERITY PITFALLS

### Pitfall 5 — protobuf-without-schema opacity: gRPC-Web is undecodable without reflection/FileDescriptorSet → guessed decode = FP factory

**What goes wrong.** protobuf is **non-self-describing**: the wire carries only field *numbers* + wire *types*, not names or exact types. A varint could be `int32`/`int64`/`uint*`/`sint*`/`enum`/`bool`; a length-delimited field could be a `string`, `bytes`, a nested message, or a packed repeated — indistinguishable without the `.proto`/FileDescriptorSet ([protobuf encoding](https://protobuf.dev/programming-guides/encoding/)). gRPC **server reflection**, which would supply that schema, is **commonly disabled in production** for exactly the attack-surface reason we'd exploit ([reflection disabled in prod](https://grpc.io/docs/guides/reflection/)). An adapter that "schemaless-decodes" and reports semantic findings is inventing structure that isn't there — a false-positive generator; and blindly mutating raw bytes probes an opaque endpoint with no oracle.

**Why it bites THIS project.** A black-box scanner has no `.proto` files. `prost-reflect` enables *dynamic* decoding but ONLY with a FileDescriptorSet obtained at runtime (typically via reflection) — it is not magic schemaless decoding. So on the common "reflection off, no descriptor" target, gRPC-Web is structurally opaque, and the honest answer is limited reach, not a rich decode.

**How to avoid.**
- **Decode ONLY with a real descriptor; otherwise honest `Degraded`/`Unavailable`.** If gRPC server reflection is reachable (query `grpc.reflection.v1(alpha).ServerReflection` for the FileDescriptorSet), feed it to `prost-reflect` → structured decode → `Supported` for those methods. If reflection is off and no descriptor is supplied, report `DiscoveryOnly`/`Degraded` (endpoint/method path recovered, payloads not semantically decoded) — **never a guessed field decode**. Absence of reflection is `Unavailable`, never a silent gap (`capability.rs:19-24`, no `NotPresent`).
- **Framing-level facts are honest; field-level guesses are not.** We CAN report reachable service/method paths (from URL structure `/pkg.Service/Method`), the `grpc-status` (Pitfall 6), and message *presence*/size — all schema-free and true. We CANNOT claim a field is a role/id/price without a descriptor.
- **No raw-bytes fuzzing as an "oracle".** Mutating opaque protobuf bytes has no reliable success signal (the server returns `grpc-status` codes for malformed input regardless) → FP/noise. Keep recovery to what's decidable; gate any probing behind `allow_active_probe` + the family `EnumBudget`.

**Warning signs.** A gRPC-Web finding names a protobuf field/type on a target with reflection disabled; the adapter reports `Supported` with no descriptor source; raw-byte mutations emitted with no decode oracle.

**Phase to address.** P-gRPCWeb. Verify: reflection-on fixture → decoded + `Supported`; reflection-off fixture → `Degraded`/`Unavailable`, zero field-level findings. _(Confidence: HIGH — protobuf non-self-describing + reflection-disabled-in-prod source-verified.)_

---

### Pitfall 6 — gRPC-Web framing subtleties: 5-byte prefix, trailer frame (0x80), grpc-web-text base64, `grpc-status` interpretation

**What goes wrong.** gRPC-Web response parsing is easy to get subtly wrong, producing panics on hostile bodies or wrong verdicts:
- **5-byte length-prefix per frame:** byte 0 = flags, bytes 1-4 = **big-endian** u32 payload length. A parser that reads little-endian, or trusts the length past the buffer end, misframes or panics ([gRPC-Web PROTOCOL-WEB.md](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md); [kreya gRPC-Web framing](https://kreya.app/blog/grpc-web-format/)).
- **Trailers are IN THE BODY, not HTTP trailers:** the LAST frame has flag byte **`0x80`** (MSB set; `0x81` if compressed) and its payload is an HTTP/1-style CRLF-separated key-value block — NOT application data. A parser that treats it as a message body corrupts output.
- **`grpc-status` lives in that trailer frame, and the HTTP status is almost always `200`** even on gRPC error. Reading the HTTP status as the outcome is wrong; the real status is the `grpc-status` (a **decimal ASCII integer string**) inside the trailer block.
- **`application/grpc-web-text` base64-encodes the ENTIRE body** (frames + trailers) — you must base64-decode before framing; `application/grpc-web(+proto)` is raw binary. Mixing the two garbles everything.
- **Compression flag (bit 0 of byte 0):** a set flag means the payload is compressed (negotiated via `grpc-encoding`); attempting to decode a compressed payload as plaintext fails.

**Why it bites THIS project.** All parsing is over **untrusted, possibly-hostile bytes** (see Pitfall 1's theme). A length-trust or off-by-one bug is a DoS/panic on a malicious target — the exact class v7 close fixed (char-boundary panic on hostile bodies). And a wrong `grpc-status`/HTTP-200 reading silently inverts pass/fail.

**How to avoid.**
- **Length-checked, allocation-bounded framing.** Read exactly 5 bytes, parse BE u32, and **bail if the declared length exceeds the remaining buffer** (never slice past end); keep the whole parse under `MAX_INJECTION_BODY_BYTES` (`harness.rs:1300`). Fuzz-style test with truncated/oversized/garbage frames → graceful empty, never panic.
- **Detect content-type first.** Branch on `application/grpc-web-text` (base64-decode whole body via the in-graph `base64`, `Cargo.toml:99`) vs `application/grpc-web(+proto)` (raw). This needs `content-type` retained on the response — handle via the retain_headers additive (Pitfall 3).
- **Read outcome from the `0x80` trailer frame's `grpc-status`, not HTTP status.** Parse the CRLF block, take `grpc-status` as a decimal string, `0` = OK; surface `grpc-message`. This is schema-free and honest even when Pitfall 5 blocks payload decode.
- **Honor the compression flag** — if bit 0 is set and we don't decompress, report the payload as `Degraded` (compressed, undecoded), not garbage.

**Warning signs.** Frame length read as LE; slicing without a bounds check; treating the last frame as a message; verdicts keyed off HTTP status; base64 not applied for `-text`; a hostile-body test panics.

**Phase to address.** P-gRPCWeb. Verify: net-free fixtures for binary + `-text`, a trailer-only response, a truncated/oversized frame (no panic), an error `grpc-status` under HTTP 200. _(Confidence: HIGH — every framing detail cross-checked against the gRPC-Web spec + independent writeups.)_

---

### Pitfall 7 — AsyncAPI: non-HTTP transports are out of black-box reach, and 2.x-vs-3.0 skew silently mis-recovers

**What goes wrong.** AsyncAPI describes event-driven APIs whose **real transports are overwhelmingly Kafka/MQTT/AMQP** — protocols a black-box HTTP/WS crawler **cannot speak**. An adapter that claims to have "tested" a Kafka channel is fabricating reach. Separately, AsyncAPI **3.0 restructured the document vs 2.x**: `publish`/`subscribe` on channels were **removed** and replaced by top-level `operations` with an `action: send|receive`; the channel *key* became an arbitrary id with a separate `address`; `message`→`messages`; the server `url` split into `host`/`pathname`/`protocol` ([AsyncAPI 3.0 spec](https://www.asyncapi.com/docs/reference/specification/v3.0.0); [migration 2.x→3.0](https://www.asyncapi.com/docs/tutorials/getting-started/coming-from-2)). A parser written for one shape silently recovers zero (or wrong) operations on the other.

**Why it bites THIS project.** The LOCKED constraint (per the milestone brief) is honest `Unavailable`/`Degraded` where the transport is out of reach — never a false clean. AsyncAPI is the family with the *most* out-of-reach surface, so the honesty burden is highest. And unlike OpenAPI (where `oas3` handles 3.1 and *degrades* on 3.0, `Cargo.toml:75-79`), AsyncAPI 2↔3 is a genuine structural fork the adapter must handle explicitly.

**How to avoid.**
- **Scope reach to HTTP/WS bindings ONLY; everything else is honest `Unavailable`.** Recover the full document (channels/operations/messages/servers) as *facts*, but only channels whose server `protocol` is `ws`/`wss`/`http`/`https` (or Socket.IO over WS — the shipped `ws.rs` already classifies socket.io/STOMP frames, `ws.rs:173-190`) are *reachable*. Kafka/MQTT/AMQP channels are recorded as discovered-but-`Unavailable` (transport out of black-box scope), never tested, never "clean".
- **Detect the version and branch.** Read `asyncapi:` (2.x vs 3.0.0) and parse accordingly: 2.x reads `channels.*.publish/subscribe`; 3.0 reads top-level `operations.*.action` + `channels.*.address`. On an unknown/newer version, degrade gracefully (recover what's structurally present) rather than mis-map — mirror `oas3`'s "degrade, don't lie" posture.
- **`discovered != reachable`.** Every recovered AsyncAPI operation is created `reachable:false` and only a live WS/HTTP exercise through the harness flips it true — the shipped `openapi.rs:17,110` / `ws.rs:159-169` discovery-not-reachability contract.
- **JSON or the vetted YAML backend only.** AsyncAPI docs are JSON or YAML; use in-graph `serde_json` + the `oas3` `yaml-spec` backend, never `serde_yaml`/`serde_yml` (Pitfall 2).

**Warning signs.** A Kafka/MQTT/AMQP channel reported as tested/Supported/clean; a 3.0 doc yields zero operations because the parser only knows `publish`/`subscribe`; a version field is ignored; `serde_yaml` pulled for AsyncAPI.

**Phase to address.** P-AsyncAPI. Verify: 2.x fixture + 3.0 fixture both recover operations; a Kafka-only doc → `Unavailable` (not clean); a WS-bound channel → reachable via `ws_send`. _(Confidence: HIGH — 3.0 restructure + transport reality source-verified.)_

---

### Pitfall 8 — Dishonest coverage / over-claiming reach: `discovered != reachable`, `NotObserved != NotPresent`

**What goes wrong.** All three families produce a lot of *discovered-but-unexercisable* surface — a WSDL listing 40 operations most of which are POST/state-changing, gRPC methods with no decodable schema, AsyncAPI channels on Kafka. Reporting "40 SOAP operations covered" or emitting a `Supported`/clean when the surface was merely *parsed* (not exercised) over-claims reach and turns the coverage table into marketing.

**Why it bites THIS project.** §9.3 honesty is LOCKED and `capability.rs` has **no `NotPresent` variant** by design (`capability.rs:19-24,40-42`): absence-of-evidence is `NotObserved`, a feature-disabled adapter is `Unavailable` — both *present in the table*, never omitted, never conflated with "not there". v10's surfaces are the least fully-exercisable the product has shipped, so this contract does the most work here.

**How to avoid.**
- **Map each precondition to an honest status, up front, per family** (the 7-status lattice `capability.rs:26-45`): parsed-not-exercised → `DiscoveryOnly`; transport/schema out of reach → `Degraded`/`Unavailable`; mutating op held by the gate → `PolicyBlocked`; exercised-no-hit → `NotObserved`; genuinely confirmed → `Supported`. A feature-disabled adapter contributes an `Unavailable` row, never a silent omission — the `adapter_capability_table()` pattern (`mod.rs:44-85`).
- **`reachable:false` until a live exercise proves otherwise** (`openapi.rs:17,110`; `ws.rs:159-169`) — a parsed WSDL/AsyncAPI/gRPC method is discovery, not reachability.
- **State the ceiling in the docstring + coverage note** (the v7 `Degraded` cmdi/header-host precedent): SOAP-without-exercise, gRPC-Web-without-descriptor, AsyncAPI-on-Kafka are structurally `Degraded`/`Unavailable`-capable families; a family that can ever return a confirmed finding documents the exact witness that earns it.

**Warning signs.** A coverage table with `Supported` on a parsed-but-unexercised surface; a family omitted when its feature is off; "clean" emitted for an out-of-reach transport; a discovered count presented as a tested count.

**Phase to address.** P-Honesty/Output + each family. Verify: golden coverage-table test per family × unmet-precondition renders an honest non-omitted status. _(Confidence: HIGH — capability lattice + discovery-not-reachability verified.)_

---

### Pitfall 9 — Read-safe / non-destructive: SOAP & gRPC ops are frequently state-changing; recovery/synthesis must stay read-safe and sends must honor the gate

**What goes wrong.** SOAP operations (`Create*`/`Update*`/`Delete*`/`Process*`) and gRPC methods are often state-changing, but the transport hides the verb: **SOAP is almost always POST**, and **gRPC-Web is always POST**. A naive "exercise every recovered operation" fires destructive calls; worse, an implementer copies `inject_json_read`'s method-gate *bypass* (`harness.rs:487-507`, which skips gate 2 for GraphQL *queries*) to "make gRPC/SOAP work over POST" — opening a hole for state-changing sends.

**Why it bites THIS project.** Read-safe/non-destructive is LOCKED. The harness gate order is `scope→method→destructive→budget→rate` (`harness.rs:326-444`) with `DESTRUCTIVE_METHODS=[POST,PUT,PATCH,DELETE]` (`harness.rs:317`). SOAP/gRPC-Web being POST means the destructive-METHOD gate blocks them by default — which is *correct*, but tempts a bypass.

**How to avoid.**
- **Recovery/synthesis/mutation stay PURE and read-safe** — the trait's non-`execute` methods do no I/O (`mod.rs:8-24`, default empty impls `172-224`). Building a SOAP envelope or a gRPC-Web frame is pure; only `execute` sends.
- **Mutating ops → `PolicyBlocked`, never auto-fired** — the shipped OpenAPI contract (`openapi.rs:19-20`: POST/PUT/PATCH/DELETE are `mutating:true`, reported `POLICY_BLOCKED`, never synthesized for auto-firing; `confirm_reachable` uses read-only GET only). SOAP/gRPC-Web adapters classify state-changing operations `mutating` and hold them behind `allow_destructive`.
- **Do NOT add a read-classified bypass for SOAP/gRPC POSTs** unless the operation is provably a read. `inject_json_read` skips ONLY gate 2 and ONLY for a caller-*guaranteed* read (a GraphQL query), keeping scope/destructive-URL/budget/rate + the sole send (`harness.rs:362-372,487-507`). A SOAP `GetFoo`/gRPC unary *query* MAY use the same read-classified door — but a `Create*`/`Delete*` MUST NOT; when in doubt, method-gate it. The anti-pattern (v8 C4) is a blanket read-bypass for a whole POST family.
- **Even GET-ish reads honor the destructive-URL gate** (gate 3, `harness.rs:401-404`) — `?wsdl` fetch and reflection queries are reads but still pass scope + destructive-URL.

**Warning signs.** A `Create*`/`Delete*`/`Process*` SOAP op or a mutating gRPC method fires without `--allow-destructive`; a new read-classified door is added for a whole SOAP/gRPC family; `redirect`/gate config diverges from the shipped chain.

**Phase to address.** P-SOAP + P-gRPCWeb (+ P-AsyncAPI for WS sends). Verify: mutating-op fixture → `PolicyBlocked` (no send); read op → exercised through the gate; source-scan shows no blanket read-bypass. _(Confidence: HIGH — gate chain + `inject_json_read` semantics + OpenAPI mutating→PolicyBlocked verified.)_

---

## MEDIUM-SEVERITY PITFALLS

### Pitfall 10 — Determinism & net-in-tests: fixtures for WSDL/gRPC-Web/AsyncAPI must be in-process; recovery must not starve shipped oracles

**What goes wrong.** Tests reach a real SOAP/gRPC endpoint or a public AsyncAPI doc URL (flaky, non-deterministic, net-dependent), or a bounded-enumeration recovery pass (WSDL op enumeration, gRPC method probing) draws from the *shared* detect budget and starves XSS/IDOR/injection oracles; or a probe uses unseeded RNG for labels, breaking reproducible runs.

**Why it bites THIS project.** Net-free + seeded + bounded is LOCKED (test baseline is deterministic). The shipped precedent: in-process raw-tokio HTTP/1.1 fixtures (`sec_regression.rs:9,57-79`), an in-process WS fixture (`tokio-tungstenite` dev-dep, `Cargo.toml:198-202`), seeded ChaCha RNG, and the **reserved `EnumBudget` partition** so a recovery pass can never decrement the shared budget (`harness.rs:263-297`; the GraphQL fallback-probe precedent).

**How to avoid.**
- **In-process fixtures for all three:** a raw-tokio HTTP/1.1 server serving a fixed WSDL + SOAP response; a server emitting fixed gRPC-Web framed bytes (binary + `-text`, incl. a trailer-only and a malformed frame); a static AsyncAPI 2.x + 3.0 doc. Dev-deps only (never in the release/`-e no-dev` graph — the `tokio-tungstenite` precedent `Cargo.toml:198-202`).
- **Per-family `EnumBudget` partition** for any bounded WSDL/gRPC method enumeration (`harness.rs:263-297`, `DiscoveryPolicy.enum_budget` `mod.rs:87-98`) — recovery reads draw from their OWN counter; a neutral `BudgetExhausted` → `Unassessed`, never an error, never a starved shipped oracle.
- **Seed every stochastic path** (probe labels, enumeration order) with the run's ChaCha seed; assert repeated runs are byte-identical.

**Warning signs.** A v10 test binds to a real hostname; a recovery pass decrements `config.budget`; an unseeded `rand::random` in a probe; a dev-fixture crate in the `-e no-dev` graph.

**Phase to address.** P-Foundation (budget partitions + fixture harness) + each family + P-Close (net-free suite). Verify: full v10 suite net-free + deterministic; recovery uses a reserved partition. _(Confidence: HIGH — EnumBudget + in-process fixture precedents verified.)_

---

### Pitfall 11 — XML/YAML denial-of-service and supply-chain (billion-laughs, quadratic parse, unsound crate)

**What goes wrong.** Even an XXE-safe parser can be DoS'd or drag an advisory: a "billion laughs" internal-entity bomb (CWE-776) blows memory *if* entities were expanded; a quadratic-time parse path hangs on a crafted document; or an unmaintained/unsound crate carries a live RUSTSEC advisory invisible to the `*-sys` gate.

**Why it bites THIS project.** We parse untrusted XML/YAML for the first time. Two concrete advisories are in scope: `quick-xml` had a **quadratic-runtime DoS on duplicate-attribute checking, fixed ≥ 0.41** ([RUSTSEC-2026-0194](https://rustsec.org/advisories/RUSTSEC-2026-0194.html)); `serde_yml` is unsound ([RUSTSEC-2025-0068](https://rustsec.org/advisories/RUSTSEC-2025-0068.html), already banned `banned-dep-gate.sh:131-141`).

**How to avoid.**
- **Pin `quick-xml ≥ 0.41`** to clear RUSTSEC-2026-0194 (StackResearch's table lists `^0.36` — bump the floor). `quick-xml` not expanding entities already defuses billion-laughs at the parser level (Pitfall 1); the `MAX_INJECTION_BODY_BYTES` cap (`harness.rs:1300`) bounds input size regardless.
- **YAML = the vetted `oas3` `yaml-spec` backend**, never `serde_yaml`/`serde_yml` (Pitfall 2); prefer JSON (in-graph `serde_json`) where the doc allows.
- **Add a `cargo audit`/RUSTSEC check to the close gate** for the new-feature graphs (the banned-class gate catches classes, not advisories on pure-Rust crates) — the same reasoning that added the explicit `serde_yml|serde_yaml` name-grep.

**Warning signs.** `quick-xml < 0.41` pinned; an entity-bomb/quadratic fixture hangs; a RUSTSEC advisory on a pure-Rust proto-* crate; `serde_yaml`/`serde_yml` reappears.

**Phase to address.** P-Foundation (pins + audit gate). Verify: entity-bomb/oversized fixtures bounded; `quick-xml ≥ 0.41`; RUSTSEC clean on new graphs. _(Confidence: HIGH — both advisories source-verified; MEDIUM that RUSTSEC-2026-0194 is the only relevant quick-xml advisory at build time.)_

---

### Pitfall 12 — SOAP/WSDL surface discovery brittleness: version/binding skew and content-type handling

**What goes wrong.** WSDL/SOAP discovery has several silent-miss traps: WSDL is usually at `?wsdl`/`.wsdl` (must be discovered, not assumed); SOAP **1.1 vs 1.2** differ in content-type (`text/xml` + `SOAPAction` header vs `application/soap+xml` with `action` as a content-type parameter); WSDL 1.1 vs 2.0 differ structurally; and a request without the right `SOAPAction`/content-type is rejected, yielding a false `NotObserved`. Also WSDL binds operations to concrete endpoints via `<soap:address location=…>` which the adapter must extract (not assume same-origin).

**Why it bites THIS project.** Mis-detecting the SOAP version means synthesized envelopes are rejected → the adapter reports `NotObserved`/clean when the surface is actually live but mis-addressed — a dishonest-coverage failure (Pitfall 8) dressed as a discovery bug. And `SOAPAction`/content-type response headers need retaining (Pitfall 3's retain_headers additive).

**How to avoid.**
- **Detect SOAP version from the WSDL/binding + response content-type** and synthesize the matching envelope (SOAP 1.1: `text/xml; charset`, `SOAPAction: "…"` header; SOAP 1.2: `application/soap+xml; action="…"`). Recover the concrete endpoint from `<soap:address location>` — reachability is per-endpoint, `reachable:false` until exercised (`openapi.rs:17`).
- **Discovery, not assumption:** probe `?wsdl` on observed service URLs under the harness read path (scope + destructive-URL gated), and normalize observed SOAP envelopes (`normalize`, pure) — but a discovered WSDL is `DiscoveryOnly` until an operation is actually exercised.
- **Retain `SOAPAction`/`content-type` via the cfg-gated retain_headers additive** (Pitfall 3), so version/fault detection has the signals — without byte-changing the default set.
- **SOAP faults are the outcome signal, not HTTP status:** a SOAP `<Fault>` in the body (often HTTP 500) is a structured result, not a transport error — parse it (via quick-xml) rather than reading HTTP status.

**Warning signs.** SOAP 1.2 endpoints reported `NotObserved` because a 1.1 content-type was sent; a hardcoded `?wsdl` assumption; `<soap:address>` ignored (wrong endpoint); a SOAP fault read as a transport failure.

**Phase to address.** P-SOAP. Verify: SOAP 1.1 + 1.2 fixtures both recover + exercise; a WSDL with an off-path `<soap:address>` targets the right endpoint; a fault body is parsed. _(Confidence: MEDIUM — SOAP version/binding facts are well-established but not re-verified against a specific RFC this turn; integration seams verified.)_

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
| --- | --- | --- | --- |
| Use `tonic`/`tonic-web` for gRPC-Web | Fast, "real" gRPC | Pulls h2/hyper/aws-lc + protoc; breaks musl-static + banned-class | **Never** — frame the body in-tree, send through the harness |
| Use `libxml` for "real" WSDL fidelity | Full XPath/schema | C `libxml2` via bindgen (`*-sys`) + XXE-capable | **Never** — `quick-xml`, XXE-safe by construction |
| Enable DTD/external-entity resolution in the XML parser | "Handle any WSDL" | XXE own-goal (file read / SSRF from scanner) | **Never** — keep entities inert |
| Schemaless-decode protobuf and report fields | More "findings" | FP factory (wire types ambiguous) | **Never** — decode only with a FileDescriptorSet; else `Degraded` |
| Add a read-classified bypass for a whole SOAP/gRPC POST family | "Makes it work over POST" | State-changing sends slip the method gate | **Never** — only a provably-read op; else `PolicyBlocked` |
| Report a Kafka/MQTT AsyncAPI channel as tested/clean | Louder coverage | False reach; dishonest coverage | **Never** — `Unavailable` (transport out of scope) |
| Pin `quick-xml < 0.41` / use `serde_yaml` | Familiar version/crate | RUSTSEC-2026-0194 DoS / RUSTSEC-2025-0068 unsound | **Never** — `quick-xml ≥ 0.41`; `oas3` yaml backend |
| Parse only AsyncAPI 2.x (ignore 3.0) | Simpler parser | Silent zero-recovery on 3.0 docs | **Never** — version-branch |

## Security Mistakes

| Mistake | Risk | Prevention |
| --- | --- | --- |
| XML parser that resolves external entities/DTD on target WSDL/SOAP | Scanner reads local files / SSRFs its own network (CWE-611) | `quick-xml` (no entity/DTD resolution); XXE+entity-bomb negative control |
| Unbounded/length-trusting protobuf or XML frame parse | DoS/panic on hostile body (repeat of v7 char-boundary panic) | Bounds-check the 5-byte length; parse under `MAX_INJECTION_BODY_BYTES`; fuzz truncated/oversized fixtures |
| Auto-firing mutating SOAP/gRPC operations | Target state mutation from a "read-safe" scanner | Classify `mutating`→`PolicyBlocked`; only provably-read ops exercised, method-gated |
| A bespoke gRPC-Web/AsyncAPI client bypassing the harness | Ungated egress; send-monopoly break | Send through `Harness`; recursive scan + per-adapter `_bypass_direct_send` control |
| Guessed protobuf field decode without a schema | False positives that erode report trust | Decode only with reflection/FileDescriptorSet; else honest `Degraded`/`Unavailable` |
| Reading gRPC/SOAP outcome from HTTP status (usually 200/500) | Inverted pass/fail | Read `grpc-status` from the 0x80 trailer frame; parse SOAP `<Fault>` from the body |

## "Looks Done But Isn't" Checklist

- [ ] **SOAP/XML parser:** verify `quick-xml` (not `libxml`/`xml-rs`), entities inert, XXE + billion-laughs fixture reads nothing / no egress / no OOM, `quick-xml ≥ 0.41`.
- [ ] **gRPC-Web framing:** verify BE 5-byte length with a bounds check, `0x80` trailer frame parsed as key-values, `grpc-web-text` base64-decoded, `grpc-status` (not HTTP status) drives the outcome, truncated/oversized frame → no panic.
- [ ] **gRPC-Web schema:** verify a reflection-off target → `Degraded`/`Unavailable`, zero field-level findings; a descriptor-available target → decoded + `Supported`.
- [ ] **AsyncAPI:** verify 2.x AND 3.0 fixtures both recover operations; Kafka/MQTT/AMQP channels → `Unavailable` (not clean); WS-bound channel reachable via `ws_send`; no `serde_yaml`.
- [ ] **Read-safe:** verify no mutating SOAP/gRPC op auto-fires; no blanket read-classified POST bypass; mutating → `PolicyBlocked`.
- [ ] **Send-monopoly:** verify the `src/protocol/**` scan's required-file list includes `soap.rs`/`grpcweb.rs`/`asyncapi.rs`, each carries `_bypass_direct_send`, and the scan FIRES under `--features test-bypass`.
- [ ] **Byte-unchanged default:** verify `nm` cfg-coverage gate (no `proto-*` symbols in default rlib), `retain_headers` behavior test both directions, `cargo tree -e no-dev` default diff empty.
- [ ] **Banned classes:** verify `banned-dep-gate.sh` extended for all three features + combined; no `tonic`/`h2`/`aws-lc`/`*-sys`/`libxml`/`serde_yaml`/`serde_yml`/`protoc`.
- [ ] **Coverage table:** every family × unmet-precondition renders an honest status (`DiscoveryOnly`/`Degraded`/`Unavailable`/`PolicyBlocked`/`NotObserved`), never omitted, never `NotPresent`/"clean".
- [ ] **Determinism:** whole v10 suite net-free (in-process fixtures); recovery uses a reserved `EnumBudget` partition; every stochastic path seeded.
- [ ] **Every family:** has a firing negative control (net-free, seeded) that MUST NOT fire on the safe fixture and MUST fire on the vulnerable/reachable one.

## Honesty & Coverage Pitfalls (cross-cutting)

The v10 families are, black-box, the **least fully-reachable** the product has shipped — gRPC-Web is opaque without a schema, AsyncAPI's real transports are off-HTTP, and SOAP operations are mostly mutating. The honesty contract therefore carries more weight than in any prior milestone:

- **State the ceiling per family, up front** (the v7 `Degraded` precedent): SOAP-without-exercise → `DiscoveryOnly`; gRPC-Web-without-descriptor → `Degraded`; AsyncAPI-on-Kafka/MQTT/AMQP → `Unavailable`. A family that can ever return a confirmed finding documents the exact witness that earns it.
- **`NotObserved`/`Unavailable` ≠ `NotPresent`** (LOCKED, `capability.rs` has no `NotPresent`, `:40-42`): a gRPC endpoint with reflection off, an AsyncAPI Kafka channel, a WSDL parsed-but-unexercised all render an honest non-omitted status — never a silent "clean".
- **`discovered != reachable`** (`openapi.rs:17,110`; `ws.rs:159-169`): parsing a WSDL/AsyncAPI doc / recovering a gRPC method path is discovery; only a live harness exercise flips `reachable` true.
- **Negative controls are the anti-self-deception mechanism:** each family ships a safe/out-of-reach fixture (XXE-inert WSDL, reflection-off gRPC, Kafka-only AsyncAPI) that MUST NOT produce a finding — catching an adapter that "confirms" everything.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
| --- | --- | --- |
| XXE-capable XML parser shipped | HIGH (disclosure/SSRF) | Swap to `quick-xml`; drop `libxml`; add XXE+bomb regression; audit for any file/URL read path |
| Banned crate leaked (tonic/h2/aws-lc/libxml/serde_yaml/protoc) | MEDIUM | Replace with in-tree framing/`quick-xml`/`oas3` yaml; restore `cargo tree` baseline; extend + re-run banned-dep gate |
| Default binary byte-changed | LOW–MEDIUM | Gate the leaked lines (esp. the fn-local const); restore baseline; re-run `nm` gate + retain_headers behavior test |
| Guessed protobuf decode → FP flood | MEDIUM | Gate decode on descriptor availability; downgrade prior findings to `Degraded`; add reflection-off fixture |
| gRPC-Web framing bug (panic / wrong verdict) | MEDIUM | Add bounds check + content-type branch + trailer parse; fuzz fixtures; re-verify `grpc-status` reading |
| Dishonest "clean" for out-of-reach transport | HIGH (false safety) | Wire precondition→status map; render `Unavailable`/`Degraded`; golden coverage-table test |
| Destructive SOAP/gRPC op fired | HIGH | Classify `mutating`→`PolicyBlocked`; remove any blanket read-bypass; verify send-monopoly control fires |

## Pitfall-to-Phase Mapping

Proposed v10 phase tokens (risk-first per the milestone brief: SOAP/WSDL → gRPC-Web → AsyncAPI; reconcile numbering with the ROADMAP — v9 closed at phase 59, so v10 continues from 60): **P-Foundation** (the three feature gates + capability wiring + `EnumBudget` partitions + XML/protobuf/YAML substrate + retain_headers additive + send-monopoly & banned-dep gate extensions), **P-SOAP**, **P-gRPCWeb**, **P-AsyncAPI**, **P-Honesty/Output**, **P-Close** (determinism, safety, RUSTSEC audit, release).

| Pitfall | Severity | Prevention Phase | Verification |
| --- | --- | --- | --- |
| 1 XXE in our own WSDL/SOAP parser | CRITICAL | P-SOAP (crate in P-Foundation) | XXE + entity-bomb fixture inert; `proto-soap` graph libxml/`*-sys`-free |
| 2 Banned-dep-class trap (tonic/prost-build/libxml/serde_yaml) | CRITICAL | P-Foundation | banned-dep gate extended + green for 3 features + combined; name-grep clean |
| 3 Single-static-musl byte-unchanged regression | CRITICAL | P-Foundation | `nm` cfg-coverage + retain_headers behavior test both ways + cargo-tree diff empty |
| 4 Send-monopoly regression (bespoke client) | CRITICAL | P-Foundation + families | scan covers all v10 adapter files; fires under `test-bypass`; per-adapter control |
| 5 protobuf-without-schema opacity | HIGH | P-gRPCWeb | reflection-off → `Degraded`, zero field findings; descriptor → decoded |
| 6 gRPC-Web framing subtleties | HIGH | P-gRPCWeb | binary/`-text`/trailer/truncated fixtures; `grpc-status` under HTTP 200; no panic |
| 7 AsyncAPI off-HTTP transports + 2/3 skew | HIGH | P-AsyncAPI | 2.x + 3.0 recover; Kafka-only → `Unavailable`; WS channel reachable |
| 8 Dishonest coverage / over-claiming | HIGH | P-Honesty + families | golden coverage-table test per family × unmet precondition |
| 9 Read-safe (mutating SOAP/gRPC) | HIGH | P-SOAP + P-gRPCWeb (+AsyncAPI WS) | mutating → `PolicyBlocked`; no blanket read-bypass (source-scan) |
| 10 Determinism / net-in-tests / starvation | MEDIUM | P-Foundation + families + P-Close | net-free suite; reserved `EnumBudget`; seeded paths |
| 11 XML/YAML DoS + supply-chain | MEDIUM | P-Foundation | `quick-xml ≥ 0.41`; entity-bomb bounded; RUSTSEC clean on new graphs |
| 12 SOAP version/binding/content-type skew | MEDIUM | P-SOAP | SOAP 1.1 + 1.2 fixtures recover+exercise; `<soap:address>` honored; fault parsed |

## Confidence Assessment

| Area | Confidence | Notes |
| --- | --- | --- |
| XXE / XML-parser safety | HIGH | `quick-xml` no-entity/DTD + `libxml` C-binding both source-verified; OWASP XXE cheat sheet |
| Banned-dep traps | HIGH | tonic→h2/aws-lc, prost-build→protoc, libxml→bindgen, RUSTSEC-2025-0068/2026-0194 all verified |
| Byte-unchanged / send-monopoly / gate seams | HIGH | Verified against harness.rs / sec_regression.rs / capability.rs / Cargo.toml (file:line) |
| gRPC-Web framing + protobuf opacity | HIGH | Cross-checked vs gRPC-Web spec + protobuf.dev + reflection-in-prod guidance |
| AsyncAPI 2↔3 + transport reach | HIGH | 3.0 restructure + Kafka/MQTT/AMQP-via-bindings source-verified |
| SOAP version/binding specifics | MEDIUM | Well-established but not re-verified against a specific WS-I/SOAP RFC this turn |

**Overall confidence:** HIGH.

## Gaps to Address (at plan time)

- **Harness bytes-body door for gRPC-Web:** confirm whether `inject_json` can carry a non-JSON bytes body + custom headers, or a small sanctioned `inject_bytes` door is needed in `harness.rs` (still the sole sender) — decide at P-Foundation/P-gRPCWeb plan.
- **gRPC-Web send-monopoly token set:** if the gRPC-Web adapter can reach an HTTP-client token the current scan doesn't ban (`sec_regression.rs:498-503`), extend the token set alongside the required-file list.
- **AsyncAPI Rust model crate:** whether a maintained pure-Rust AsyncAPI parser exists or we hand-roll serde structs over `serde_json`/the `oas3` yaml backend — StackResearch's lane; ensure banned-class-clean.
- **`prost-reflect` descriptor sourcing:** confirm the runtime path from a reflection-obtained FileDescriptorSet to a `prost-reflect` `DescriptorPool` decode is pure-Rust + banned-class-clean at the pinned version.

## Sources

- **gRPC-Web framing / trailers / grpc-web-text / grpc-status:** [gRPC-Web PROTOCOL-WEB.md (grpc/grpc)](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md), [grpc.io reflection guide](https://grpc.io/docs/guides/reflection/), [Kreya — gRPC-Web wire format](https://kreya.app/blog/grpc-web-format/)
- **protobuf non-self-describing / schemaless ambiguity:** [Protocol Buffers encoding](https://protobuf.dev/programming-guides/encoding/), [protobuf.com wire format](https://protobuf.com/docs/language-spec)
- **XXE prevention / entity expansion:** [OWASP XXE Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html), [CWE-611 (XXE)](https://cwe.mitre.org/data/definitions/611.html), [CWE-776 (entity expansion / billion laughs)](https://cwe.mitre.org/data/definitions/776.html)
- **Rust crate/banned-class facts:** [quick-xml docs (no DTD/external-entity resolution)](https://docs.rs/quick-xml), [libxml crate (C libxml2 bindings)](https://crates.io/crates/libxml), [tonic docs (h2 dep, tls-aws-lc default)](https://docs.rs/tonic), [prost / prost-build (protoc requirement)](https://github.com/tokio-rs/prost), [prost-reflect (dynamic decode via FileDescriptorSet)](https://docs.rs/prost-reflect)
- **RUSTSEC advisories:** [RUSTSEC-2026-0194 (quick-xml quadratic DoS, fixed ≥ 0.41)](https://rustsec.org/advisories/RUSTSEC-2026-0194.html), [RUSTSEC-2025-0068 (serde_yml unsound/unmaintained)](https://rustsec.org/advisories/RUSTSEC-2025-0068.html)
- **AsyncAPI 2.x vs 3.0 + transports:** [AsyncAPI 3.0.0 spec](https://www.asyncapi.com/docs/reference/specification/v3.0.0), [Migration 2.x → 3.0](https://www.asyncapi.com/docs/tutorials/getting-started/coming-from-2), [AsyncAPI protocol bindings (kafka/mqtt/amqp)](https://github.com/asyncapi/bindings)
- **Shipped code (read 2026-07-18, file:line cited inline):** `src/protocol/mod.rs`, `src/protocol/openapi.rs`, `src/protocol/ws.rs`, `src/detect/harness.rs`, `src/capability.rs`, `tests/sec_regression.rs`, `scripts/banned-dep-gate.sh`, `Cargo.toml`; `.planning/PROJECT.md`, `.planning/ROADMAP.md`, `.planning/research/v9/*`, `.planning/research/v10/STACK.md`

---
*Pitfalls research for: new protocol families (SOAP/WSDL · gRPC-Web · AsyncAPI) — EvoCrawl v10.0*
*Researched: 2026-07-18*
