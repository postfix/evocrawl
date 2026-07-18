# ROADMAP Red-Team — v10.0 New protocol families (SOAP/WSDL · gRPC-Web · AsyncAPI)

**Independent adversarial pre-mortem of `.planning/ROADMAP.md` (phases 60–64).** Every claim below was
re-verified against the SHIPPED code at HEAD (file:line). Reviewer did not author the roadmap.

---

## VERDICT: **SHIP-WITH-CHANGES**

The architecture is sound and the roadmap's HEAD citations verify (trait `mod.rs:161-225` ✓, `ws_send`
`harness.rs:556-635` ✓, `replay_as` GET-only `harness.rs:849-904` ✓, `XmlBody` arm `harness.rs:1127-1140`
✓, `retain_headers` default set `harness.rs:1271` ✓, send-monopoly scan `sec_regression.rs:471-582` ✓,
banned-dep gate `banned-dep-gate.sh:34,123,134` ✓). But there is **1 BLOCKER** (AsyncAPI YAML has no
parser in its own feature graph), **6 MAJORs**, and **4 MINORs** that must be folded before the phases are
plan-ready. Do NOT ship P63 as written; do NOT ship P60's door as a SOAP-only variant.

## Coverage verdict: **13/13 mapped — PASS (mapping)**

All 13 v10.0 reqs map to exactly one authoritative phase; no orphan, no double-map (ADAPTER-03/04+BUILD-19→P60;
SOAP-01/02+SEC-11→P61; GRPCWEB-01/02→P62; ASYNCAPI-01/02→P63; OUT-13+SEC-12+BUILD-20→P64). BUILD-19/SEC-12
"established-in-P60, re-verified-in-P64" is a single-owner split, not a double-map. **Caveat:** ASYNCAPI-01's
success criterion is *not achievable as written* (BLOCKER-1) — the mapping is clean but the verification is
compromised until the dep is fixed.

Counts: **BLOCKER 1 · MAJOR 6 · MINOR 4.**

---

## BLOCKER

### B1 — [RT:asyncapi-yaml] AsyncAPI YAML has NO parser in the `proto-asyncapi` graph
**Claim (roadmap):** ASYNCAPI-01 / P63 SC1 — "AsyncAPI YAML parsing reuses the maintained in-graph
`serde_norway` backend (via `oas3`) or `serde_json`"; `proto-asyncapi = ["proto", "proto-ws"]` (P60 SC1,
adds no crate).
**Evidence (HEAD):** `serde_norway` is a *transitive* dep of `oas3` only, and `oas3` is pulled **exclusively**
by `proto-openapi` (`Cargo.toml:79` `oas3 = { …, optional = true }`; `Cargo.toml:147`
`proto-openapi = ["proto", "dep:oas3"]`). `proto-asyncapi = ["proto", "proto-ws"]` (`Cargo.toml:148` for
proto-ws; roadmap's proposed asyncapi def) pulls **neither `oas3` nor `serde_norway`**. Worse, even under
`proto-openapi`, `serde_norway` is not a *direct* dep — adapter code cannot `use serde_norway`; and `oas3`
parses **OpenAPI** documents, not arbitrary AsyncAPI YAML into serde structs. So "via `oas3`" is doubly
wrong: the crate is absent from this graph AND `oas3` cannot deserialize an AsyncAPI doc. `serde_json`
(`Cargo.toml:82`, in-graph) covers `.json` only — ASYNCAPI-01 explicitly requires `.yaml` discovery+parse.
As written, `cargo build --features proto-asyncapi` gives the adapter no YAML deserializer → ASYNCAPI-01
YAML path is unbuildable.
**FOLD [RT:asyncapi-yaml]:** Make `serde_norway` AsyncAPI's *one* new optional crate. In `Cargo.toml` add
`serde_norway = { version = "0.9", optional = true }` and redefine
`proto-asyncapi = ["proto", "proto-ws", "dep:serde_norway"]`. Correct ASYNCAPI-01 / P63 SC1 wording: drop
"via `oas3`" (oas3 is not in this graph and does not parse AsyncAPI) — the adapter deserializes AsyncAPI
YAML *directly* with `serde_norway` and JSON with `serde_json`. Extend `banned-dep-gate.sh` so the
`proto-asyncapi` graph asserts `serde_norway` present (allowed) AND `serde_yaml`/`serde_yml` absent (the
`:134-141` name-grep, currently `proto-openapi`-only, must also run over `--features proto-asyncapi`).
Update the "≤1 new crate per family / adds no crate" claim: AsyncAPI adds exactly one crate (`serde_norway`),
which is honest and within the constraint — the current "adds no crate" text is false.

---

## MAJOR

### M1 — [RT:door] The P60 door must be a GENERIC POST-body door, not a SOAP-only `Locus::SoapBody`
**Claim (roadmap):** [FORK:soap-door] recommends a new `Locus::SoapBody { base, content_type, soap_action }`
variant; yet P60 SC3 and the Overview say the *same* "shared gated POST-body door plumbing" serves **both**
SOAP (`text/xml`|`application/soap+xml` + `SOAPAction`) **and** gRPC-Web (`application/grpc-web-text` +
`x-grpc-web`), and P62 SC2 executes "via the P60 door".
**Evidence (HEAD):** the shipped pattern is one Locus arm per family in `build_request`
(`harness.rs:1101-1140`: `JsonBody` hardcodes `application/json`, `XmlBody` hardcodes `application/xml`,
neither carries a caller header). A `SoapBody { …, soap_action }` variant **cannot** carry `x-grpc-web`,
so gRPC-Web would need its own variant/arm — but that arm is gRPC-Web-specific work landing in **P62**,
while P62 SC2 assumes the door already exists from P60. That is a hidden inter-phase dependency: P62 needs
a door P60 (as forked) did not scaffold.
**FOLD [RT:door]:** Resolve [FORK:soap-door] toward a **single generic** `#[cfg(any(feature="proto-soap",
feature="proto-grpcweb"))] Locus::ProtoBody { base, content_type: String, headers: Vec<(String,String)> }`
(bounded allowlist enforced at construction: only `SOAPAction`/`x-grpc-web`), with one `build_request` arm
routed through `inject_as` (gate order inherited — verified: `inject_as`→`inject_as_gated`
`harness.rs:352-444`, gates 1-7). P60 SC3 must land BOTH the SOAP content-types AND the gRPC-Web
content-type+`x-grpc-web` path in this one door (protobuf *decode* stays P62; the door needs no protobuf
knowledge — the base64 `-text` body is just a `String`). Reject the SOAP-only `SoapBody` option in the
plan or P62 inherits un-scaffolded door work.

### M2 — [RT:grpcweb-status] `grpc-status` is NOT always body-only; retain_headers likely DOES need it
**Claim (roadmap):** [FLAG:retain-headers] "likely NO `retain_headers` change … gRPC-`status` rides the
body trailer frame"; GRPCWEB-02 reads outcome "from the trailer's `grpc-status` … not the HTTP status".
**Evidence (HEAD + spec):** for **trailers-only** gRPC-Web responses (an error produced before any message
— auth failure, unknown method), the server emits `grpc-status`/`grpc-message` as **HTTP response headers**
under HTTP 200, with no body trailer frame (gRPC "trailers-only" case; grpc-web JS reads them from headers).
`retain_headers` (`harness.rs:1264-1294`) keeps ONLY `location`/`set-cookie`/`content-type`/`content-length`
by default (`:1271`) — it **drops** `grpc-status`. The adapter would then see HTTP 200 + no trailer →
misread the outcome (NotObserved/garbage) on exactly the error responses it most needs to classify. So the
"body-only" premise is unsound and [FLAG:retain-headers]'s "no change" default is wrong for gRPC-Web.
**FOLD [RT:grpcweb-status]:** Under `proto-grpcweb`, extend the RETAINED set with `grpc-status`+`grpc-message`.
Because RETAINED is a **fn-local const** invisible to the `nm` gate (the v9 blind spot the roadmap itself
recalls, `harness.rs:1265-1269`) AND is currently a *mutually-exclusive* whole-const pair
(`#[cfg(not(authvuln))]` / `#[cfg(authvuln)]`, `:1270-1281`) that does **not** compose with a third
orthogonal feature: refactor RETAINED to a base const + cfg-gated extension slices (so `authvuln` ×
`proto-grpcweb` compose), and extend the load-bearing behavior test (`harness.rs:1357-1391`) to assert the
retained set for all relevant cfg combinations. Add a P62 fixture: a trailers-only response with
`grpc-status` in HTTP headers → outcome read correctly. Rewrite [FLAG:retain-headers] to state gRPC-Web
DOES require a whole-const retain change (contrast the roadmap's current "likely none").

### M3 — [RT:grpcweb-binary] The shipped lossy body read forces `-text`-only and can corrupt frames
**Claim (roadmap):** the base64 `application/grpc-web-text` String body is a "simplification … no trait
type-widening"; P62 fixtures cover "binary + `-text` variants".
**Evidence (HEAD):** every response body is read via `read_capped_body` → `String::from_utf8_lossy(&b)`
(`harness.rs:1308-1319`). A **binary** `application/grpc-web` response body is UTF-8-lossily mangled
(invalid bytes → U+FFFD) **before the adapter ever sees it** — the original protobuf frame bytes are
unrecoverable, so bounds-checked framing on a binary response parses garbage. `read_capped_body` is an
always-compiled, un-gated fn; changing it to return bytes risks the byte-unchanged default. So `-text`-only
is **load-bearing (forced by the harness), not a convenience**, and it only round-trips cleanly if the
server mirrors `-text` in its response.
**FOLD [RT:grpcweb-binary]:** State in P62 that `synthesize`/`execute` MUST request `application/grpc-web-text`
and that `normalize` MUST treat any response body that fails base64-decode (a server that answered binary,
or U+FFFD contamination) as `Degraded` — never parse it as a frame. Add a fixture: server responds
`application/grpc-web` (binary) to a `-text` request → adapter reports `Degraded`, no panic, no garbage
decode. Discover-only observation of binary gRPC-Web endpoints reports paths + `Degraded`, never decodes the
(corrupted) observed body. Drop or reframe the "binary variant" fixture claim — the adapter cannot reliably
parse a binary response through this harness.

### M4 — [RT:wsdl-fetch] The WSDL / AsyncAPI-doc FETCH path is unspecified and architecturally impossible in `discover`/`import`
**Claim (roadmap):** P61 SC1 "`import`s a **fetched** WSDL"; SOAP-01/ASYNCAPI-01 "discovers … `?wsdl` URLs
… `asyncapi.json`/`.yaml` docs"; parse "bounded by the shipped `MAX_INJECTION_BODY_BYTES` (10 MiB) cap".
**Evidence (HEAD):** `discover(&AttackSurface, &DiscoveryPolicy)` and `import(&str)` are **pure** — the trait
gives them **no `Harness` handle** (`mod.rs:172-185`); only `execute` receives `&Harness` (`mod.rs:206-212`).
The shipped OpenAPI adapter fetches via a *separate inherent orchestration* method `enrich_surface(&mut
surface, &Harness, allow_active_probe)` that GETs through `replay_as`/`confirm_reachable` and folds results
(`openapi.rs:317-367`). No such method is planned for SOAP/AsyncAPI, and the generic crawler does not probe
conventional `?wsdl`/`asyncapi.json` paths — so unless the doc is already in the crawled surface, the
adapter cannot obtain it without violating send-monopoly. Also the cited cap is wrong-by-path: a
crawl-fetched doc is bounded by `crawl.rs::MAX_BODY_BYTES` (`crawl.rs:55`, 10 MiB), NOT
`MAX_INJECTION_BODY_BYTES` (`harness.rs:1300`); the latter applies only if fetched through a harness read
door (`observe`/`replay_as`, `harness.rs:981-1025`/`849-904`).
**FOLD [RT:wsdl-fetch]:** Add to P61 (SOAP) and P63 (AsyncAPI) an explicit `enrich_surface`-style
orchestration method (mirroring `openapi.rs:317-367`) that fetches the WSDL / AsyncAPI doc through the
harness **`observe`** read door (send-monopoly-clean, capped by `MAX_INJECTION_BODY_BYTES`) and optionally
issues an active `?wsdl` / `asyncapi.json`|`.yaml` probe gated by `DiscoveryPolicy.allow_active_probe`
(`mod.rs:95`). Correct the parse-safety invariant to cite the cap for the actual fetch path. Name this
method as a P61/P63 deliverable — today it is an unstated prerequisite for SOAP-01/ASYNCAPI-01.

### M5 — [RT:detect-fold] "feeds the v2 detect engine exactly as OpenAPI/GraphQL" over-claims for POST-body families
**Claim (roadmap):** Overview + SOAP-01 — recovered ops "feed the crawl frontier + the v2 detect engine
(XSS/IDOR/injection/authvuln) exactly as OpenAPI/GraphQL recovery already do."
**Evidence (HEAD):** the shipped fold only injects **concrete reachable GET endpoints** into `surface.pages`
+ `discovered_endpoints` (`openapi.rs:348-366`), which the `CandidateExtractor` turns into
`QueryParam`/`PathSegment`/`FormField` loci (`candidate.rs:84-93`). SOAP and gRPC-Web operations are
**POST-with-body**; the v2 candidate extractor has **no XML/protobuf-body locus** (the only body loci are
`JsonBody` gated on `proto` and `XmlBody` gated on `oast` — `candidate.rs:31-46`, neither produced by
`proto-soap`/`proto-grpcweb`), so body-level XSS/SQLi/IDOR into a SOAP envelope or protobuf field is NOT
wired into detection in v10. What actually "feeds the engine" is the recovered *endpoint* (probed as a URL)
plus adapter-level `execute`; `mutate` is `PolicyBlocked`. The "exactly as OpenAPI/GraphQL" phrasing implies
body injection the milestone does not deliver.
**FOLD [RT:detect-fold]:** Rewrite the Overview + SOAP-01/GRPCWEB-01 fold sentences: recovered SOAP/gRPC-Web
operations fold into the surface as **endpoints + adapter-execute targets**; body-level parameter injection
into SOAP/protobuf payloads is explicitly a future family (`mutate` → `PolicyBlocked` in v10). Reserve the
"exactly as OpenAPI" claim for the GET/query loci that genuinely fold. State the honest v10 value: new
reachable *surface* + honest coverage, not new deep-injection loci.

### M6 — [RT:dep] `proto-grpcweb` feature def is incomplete (`dep:base64`) and the protobuf crate graph is unverified at HEAD
**Claim (roadmap):** `proto-grpcweb = ["proto", "dep:<protobuf>"]` (P60 SC1); base64 `-text` "keeps the body
a String"; [FORK:grpcweb-crate] prost/prost-reflect are "optional/pure-Rust/banned-class-clean".
**Evidence (HEAD):** `base64` is `optional = true` (`Cargo.toml:99`) and NOT enabled by any `proto-*`
feature — so under `proto-grpcweb` the adapter cannot `use base64::…`. It IS already in the graph
transitively via reqwest's `multipart` feature (`Cargo.toml:58`; on the banned-dep allowlist,
`banned-dep-gate.sh:28`), so activating `dep:base64` adds **no new crate** (the `authvuln` precedent,
`Cargo.toml:174`) — but the feature list must name it. Separately, `prost`/`prost-reflect`'s transitive
graph could not be resolved here (no cargo/network in this review); the roadmap defers pinning to the P62
plan (P62 SC4) which is acceptable, but the "banned-class-clean" verdict is currently **[UNVERIFIED at HEAD]**
(`prost-reflect` historically pulls `prost-types`+`base64`+`serde`; confirm no `*-sys`).
**FOLD [RT:dep]:** Correct P60 SC1 to `proto-grpcweb = ["proto", "dep:<protobuf>", "dep:base64"]` and note
base64 adds no new crate (already in `Cargo.lock` via reqwest-multipart) so the "≤1 new crate" budget is
spent only on the protobuf crate. Add a P62 gate: run `banned-dep-gate.sh` over the real `--features
proto-grpcweb` graph and assert no `*-sys`/`aws-lc*`/`h2` **before** the crate pin lands — do not treat the
pure-Rust verdict as established until the actual graph is resolved.

---

## MINOR

### m1 — [RT:unassessed] Canonical status mapping omits the 7th status (`Unassessed`)
The roadmap calls it a "7-status lattice" but enumerates only **six** (Overview `:23-24`; Standing invariant
`:112-118`; REQUIREMENTS constraint 5): `Unavailable`/`DiscoveryOnly`/`Degraded`/`PolicyBlocked`/`NotObserved`/
`Supported`. The shipped enum has a 7th — `CapabilityStatus::Unassessed` ("Budget or reachability prevented
assessment", `capability.rs:44`) — and the shipped GraphQL door maps budget-exhaustion to it
(`harness.rs:509-513`). v10 uses per-family `EnumBudget` partitions (Determinism invariant), so exhaustion
is reachable. **FOLD [RT:unassessed]:** add `Unassessed` to the canonical mapping (budget/reachability
prevented assessment ⇒ `Unassessed`) and to P64 SC1's "never silently omitted" row list; fix the "7-status
(…six…)" enumeration.

### m2 — [RT:scan-token] Send-monopoly scan misses a bespoke `hyper`/`h2`/raw-`TcpStream` client
`scan_protocol_file` bans only `reqwest`/`.upgrade(`/`into_websocket`/`connect_async`/`tokio_tungstenite`/
`tungstenite` tokens (`sec_regression.rs:498-503`). gRPC-Web is precisely the family tempted to hand-roll a
raw HTTP/2 or socket client (PITFALLS #4). A `hyper::Client`/`h2`/`std::net::TcpStream` bypass in
`grpcweb.rs` would **not** fire the scan. The roadmap's "required-file-set extension is the only scan edit
needed" is true for the reqwest path but leaves this hole. **FOLD [RT:scan-token]:** when `grpcweb.rs`
lands (P62), add `hyper`, ` h2`, `TcpStream`, `std::net` to the scan token set; keep the per-adapter
`_bypass_direct_send` control (`openapi.rs:562-565` pattern) so the extended scan stays fireable.

### m3 — [RT:body-type] `ExecutableMessage.body` is `Option<String>`, not `String`
Overview `:43-45` and GRPCWEB-02 say the base64 body "fits the String-typed `ExecutableMessage.body`". The
field is actually `Option<String>` (`mod.rs:132`). Cosmetic, but the "no trait type-widening" argument
should cite the real type. **FOLD [RT:body-type]:** say "the `Option<String>` body" — the point (base64 is
ASCII, so no `Vec<u8>` widening) stands.

### m4 — P60 risk-peak concentration (acknowledged, but pin the split)
The roadmap flags P60 as the risk peak and says "plan as multiple sub-plans", but leaves the cut implicit.
P60 carries: 3 features + 3 stub adapters + registry order + the generic door (M1) + scan extension +
banned-dep matrix + `nm` gate + resolving two FORKs enough to scaffold. **FOLD:** commit the split in the
roadmap: (a) features+registry+`nm`/banned-dep gates; (b) the generic POST-body door (M1) + send-monopoly
scan extension + per-adapter negative controls. The door (M1) is the load-bearing item both P61 and P62
depend on — it must be a named, independently-verifiable sub-plan, not folded into scaffolding.

---

## Verified sound at HEAD (no change needed)
- `inject_as` carries the full gate chain; the new door inheriting `scope→method→destructive→budget→rate`
  via `inject_as` is correct (`harness.rs:352-444`).
- `replay_as` is GET-only (`harness.rs:849-868`) — correctly "unusable" for POST-body families.
- `inject_json` hardcodes `application/json` (`harness.rs:1101-1113`) — correctly "wrong content-type".
- `proto-asyncapi ⇒ proto-ws` is genuinely forced: `ws_send` is `#[cfg(feature="proto-ws")]`
  (`harness.rs:556`).
- The recursive `src/protocol/**` scan covers new files **by construction** (`collect_rs_files`,
  `sec_regression.rs:538-539`); the required-file-set (`:550`) is only a coverage tripwire — extending it to
  `soap.rs`/`grpcweb.rs`/`asyncapi.rs` is correct. **No new *reqwest* token is required** (v10 introduces no
  new HTTP/WS *client* type) — but see m2 for the bespoke-client hole.
- `content-type` IS in the default RETAINED set (`harness.rs:1271`) — the gRPC-Web text/binary content-type
  branch works without a retain change (contrast the `grpc-status` half, M2).
- banned-dep gate structure is correct: extend `PROTO_FEATURES` (`:34`) + combined-graph assertion (`:123`)
  + the `serde_yml|serde_yaml` name-grep (`:134`, currently proto-openapi-only) to the new graphs, and ADD
  `libxml` to that grep for `proto-soap` (not present today — a genuine, correctly-identified addition).
- `quick-xml` XXE-safe-by-construction + entity-bomb-inert is the right SEC-11 posture (no DTD/external-entity
  resolution; bounded by the 10 MiB cap) — strong, keep the firing control.
- `ScanReport.adapter_capabilities` is `#[cfg(proto)]`+skip-if-empty threaded and the NDJSON
  `adapter_capability` kind is emitted (`detect/mod.rs:204-206,283-293`) — new rows serialize free across
  JSON/NDJSON as claimed (SARIF path not independently re-checked here).
- SOAP-first risk-first order is right (plain XML-over-HTTP/1.1 POST, closest to the shipped `XmlBody` arm).
- All roadmap file:line citations spot-checked resolve correctly at HEAD.

## Could not verify at HEAD (flagged for the named plan)
- `prost`/`prost-reflect` banned-class-clean transitive graph (no cargo/network in review) → P62 gate (M6).
- gRPC-Web `te:trailers` NOT required — accepted from research's PROTOCOL-WEB.md citation, not re-fetched here.
- `RUSTSEC-2026-0194` (`quick-xml`) / `RUSTSEC-2025-0068` (`serde_yml`) advisory contents — accepted from
  research; verify the exact fixed-version pin at the P61/P63 plan.
