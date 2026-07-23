# v18.0 Subsystem Map — gRPC-Web reflection + harness proto-door + feature graph

Read-only survey grounding v18.0's three legs in real symbols. Every claim cites `file:line`
(confirmed by direct read/grep unless flagged `[INFERENCE]`). All line numbers are from the
working-tree state read 2026-07-23.

Legs (from the v17 backlog):
- **Leg 1** native-h2 gRPC server-reflection (bidi `ServerReflectionInfo` needs real HTTP/2).
- **Leg 2** `.proto` / FileDescriptorSet file import → lift STATIC `import` row `Degraded`→`Supported`.
- **Leg 3** destructive-gated protobuf-body mutation/fuzzing (today `mutate = PolicyBlocked`).

---

## 1. `src/protocol/grpcweb.rs` — the adapter (931 lines)

### Types
- `struct GrpcFrame { flag: u8, data: Vec<u8> }` — `grpcweb.rs:56`; `is_trailer()` (flag MSB `0x80`) at `:62`.
- `struct GrpcWebOutcome { grpc_status: Option<i64>, degraded: bool }` — `:73`.
- `struct GrpcWebAdapter` — `:87`. Carries `#[cfg(all(proto-grpcweb-reflect, discover))] reflect_pools: Vec<ReflectedService>` (`:89`). **Byte-identical unit struct in the default/non-reflect build** — the field is `#[cfg]`-absent (doc `:80-86`).
- `const CAPABILITY_ID = "grpcweb"` — `:92`.
- `enum ReflectOutcome { Files(Vec<Vec<u8>>), Unimplemented, None }` — `#[cfg(proto-grpcweb-reflect)]`, `:283`. The honest reflection-recon outcome; `None` is the fail-safe negative (never fabricated).

### Pure codec / discovery (always-on under `proto-grpcweb`)
- `encode_text_frame(payload) -> String` — `:100`. Hand-rolled `-text` frame: `[0x00][BE u32 len][payload]`, base64. **This is the single frame encoder reused by the reflect codec** (`grpcweb_reflect::encode_server_reflection_request` calls it).
- `parse_frames(raw) -> (Vec<GrpcFrame>, bool)` — `:112`. Bounds-checked, panic-free; declared-length-past-buffer ⇒ `(frames, truncated=true)`, never slices past end.
- `grpc_status_from_trailer(data) -> Option<i64>` — `:136`.
- `normalize_response(body_text, headers) -> GrpcWebOutcome` — `:158`. Header-status fallback (trailers-only), base64-decode-fail ⇒ `degraded=true` (never parsed as frame — `[RT:grpcweb-binary]`).
- `discover_from_surface(surface) -> Vec<GrpcWebEndpoint>` — `:202`. Schema-free `/pkg.Service/Method` recovery; every endpoint stamped `schema_coverage = Degraded.as_str()` (`:222`).
- `exercise(endpoint, harness) -> Vec<ProtocolObservation>` — `:231`. Sends an EMPTY frame via `harness.inject_proto(...)` (`:239`), `x-grpc-web:1` header. **The destructive execute door.**
- `enrich_surface(surface)` — `:260`. Folds discovered endpoints into `discovered_endpoints` as POST (recovery only, no exercise).

### Reflection recon (`#[cfg(proto-grpcweb-reflect)]`)
- `with_reflect_pools(pools) -> Self` — `#[cfg(discover)]`, `:298`.
- `reflect_service(&self, harness, base_url, service) -> Option<DescriptorPool>` — `:316`. v1→v1alpha fallback loop; calls `grpcweb_reflect::descriptor_pool_from_files` on `ReflectOutcome::Files`. **Only egress is the gated read door.**
- `reflection_url(base_url, version) -> String` — `:~346`. Builds `<authority>/grpc.reflection.<ver>.ServerReflection/ServerReflectionInfo`.
- `reflect_query(&self, harness, url, service) -> ReflectOutcome` — `:352`. One round-trip via **`harness.inject_proto_read(...)`** (`:361`, the READ door), decodes DATA frame via `grpcweb_reflect::decode_server_reflection_response`.
- `enrich_surface_reflect(surface, harness) -> Self` — `:409`. Per-endpoint lift of RUNTIME `schema_coverage` `degraded`→`supported`. **Doc `:407-408` explicitly: STATIC `report_capability` `import` row stays `Degraded`.** ← Leg 2 target.
- `schema_for(service, method) -> Option<String>` — `#[cfg(discover)]`, `:~448`.
- `proto_body_read_field(base64_frame, field_num) -> Option<String>` — `pub(crate)`, `:459`. **Descriptor-FREE raw-wire read** of a top-level protobuf field (makes `Locus::ProtoBody` ID-bearing).
- `proto_body_set_field(base64_frame, field_num, new_value) -> Option<String>` — `pub(crate)`, `:483`. **Descriptor-FREE raw-wire substitute + re-frame.** ← Leg 3 already has a raw-wire mutation primitive here.
- `input_descriptor` / `output_descriptor(service, method) -> Option<MessageDescriptor>` — `#[cfg(discover)]`, `:526` / `:537`.
- `synthesize_frame(&self, service, method, bindings) -> Option<String>` — `#[cfg(discover)]`, `:551`. **The ONE typed message-body builder**; reused by trait `synthesize` AND the BOLA oracle (doc `:548-549`).

### `impl ProtocolAdapter for GrpcWebAdapter` (`:574`)
- `report_capability() -> Vec<AdapterCapability>` — `:575`. **The §9.3 capability rows (`:579-605`):**
  | capability | status | note |
  |---|---|---|
  | `discover` | `Supported` | schema-free endpoint recovery |
  | `import`   | **`Degraded`** | "no protobuf descriptor decode in v10 (no guessed fields); paths + grpc-status only" |
  | `execute`  | `Supported` | gated grpc-web-text POST via `Harness::inject_proto` (destructive-gated) |
  | `mutate`   | **`PolicyBlocked`** | "protobuf message-field fuzzing is a destructive future family (never sent)" |
  These four rows are the STATIC axis. **Leg 2 must flip `import`; Leg 3 must flip `mutate`.**
- `discover(surface, policy)` — `:607`.
- `normalize(observation)` — `#[cfg(discover)]`, `:640`. Non-reflect ⇒ `grpcweb_normalize`; reflect ⇒ enriches `inferred_schema` via `schema_for`.
- `correlate(observations)` — `#[cfg(discover)]`, `:663`. Non-reflect ⇒ empty (`grpcweb_correlate`); reflect ⇒ NAMES-only links (`grpcweb_correlate_with_pools`).
- `synthesize(operation, bindings) -> Option<ExecutableMessage>` — `#[cfg(all(reflect, discover))]`, `:683`.
- `execute(message, harness)` — `#[cfg(all(reflect, discover))]`, `:705`. **Destructive send via `harness.inject_proto(...)`** (`:715`) — NOT the read door.

### Free fns
- `grpcweb_path_parts(url) -> Option<(String,String)>` — `:~730`. Proto-convention path recognizer.
- `grpcweb_op_parts` / `value_for_kind` / `starts_upper` — `#[cfg(all(reflect,discover))]` / plain, after `:730`.
- `_bypass_direct_send(url)` — `#[cfg(test-bypass)]`, `:802`. **Negative control** proving the `src/protocol/**` send-monopoly source-scan fires on a direct egress.
- `grpcweb_normalize` / `grpcweb_correlate` / `grpcweb_correlate_with_pools` / `decoded_present_output_names` — observe-only + reflect correlate impls (end of file). `decoded_present_output_names` reads decoded VALUES only for presence, emits NAMES only (SEC-02).

### The v17 Scan-path BOLA/IDOR oracle — `src/detect/grpcweb_oracle.rs` (444 lines)
- **Lives in `Command::Scan` detect path**, NOT the evo op-loop (doc `:3-10`): needs the recovered `DescriptorPool`s + operator 2nd identity `trialB` + gated `inject_proto` door.
- `enum OracleStatus { PolicyBlocked, NotObserved, Degraded, Supported }` — `:34` (§9.3 GRPCWEB-12 **RUNTIME** axis, orthogonal to the STATIC `report_capability`).
- `const ID_WINDOW: &[u64] = &[1, 2]` — `:47`. Bounded deterministic (RNG-free) ID probe window.
- `struct Probe { .. }` — `:52`. Every VALUE-bearing field TRANSIENT (SEC-02 — never into a Finding).
- `run(adapter, surface, relations, harness) -> (Vec<Finding>, Vec<(String,OracleStatus)>)` — `:70`.
- `scan_endpoint(...) -> OracleStatus` — `:95`. Reuses v5 `RelationTrials.cross_tenant` (`trialB` + `ctrlB2` noise-subtraction) methodology. Sends via `Harness::inject_proto` (destructive). Status mapping: uncovered/undecodable ⇒ `Degraded` (`:100/:103/:123/:126`), no 2nd identity ⇒ `NotObserved` (`:107`), fired witness ⇒ `Supported` (`:154`), gate-denied ⇒ `PolicyBlocked` (`:158`).

### `Locus::ProtoBody` handling
- Defined `src/detect/candidate.rs:60` — `#[cfg(any(proto-soap, proto-grpcweb))]`: `{ base, content_type, headers: Vec<(String,String)>, field_path }`.
- Built at all three harness proto doors (`harness.rs:647/686/731`) via `allowlist_proto_headers`.
- Rendered in `build_request` — `harness.rs:1691`: POST with `content-type` + allowlisted headers, body = payload.
- Exhaustive-match arms (each must be updated if the enum grows): `idor.rs:332`, `idor.rs:1382`+`:1444` (ID read/substitute via `proto_body_{read,set}_field`), `xss.rs:102`, `test_detector.rs:79`, `inject/mod.rs:40`.

---

## 2. gRPC reflection wire codec — `src/protocol/grpcweb_reflect.rs` (412 lines, `#[cfg(proto-grpcweb-reflect)]`)

**Hand-rolled** protobuf codec (module doc `:1-45`). The `pub mod` in `protocol/mod.rs` is feature-gated ⇒ every symbol absent from the default rlib.

- Wire tag consts — `:50-72` (`ServerReflectionRequest`/`Response` field tags, proto3).
- `enum ReflectionQuery<'a> { ListServices, FileContainingSymbol(&'a str) }` — `:75`.
- `struct ServerReflectionResponse { file_descriptor_protos: Vec<Vec<u8>>, services: Vec<String>, error: Option<(i32,String)> }` — `:87`; `is_empty()` `:100`.
- **Encode** (all panic-free): `put_varint` `:110` (`pub(crate)`), `put_len_field` `:122`, `encode_server_reflection_request_bytes(query)` `:129`, `encode_server_reflection_request(query) -> String` `:143` (wraps in `GrpcWebAdapter::encode_text_frame` — reuses the ONE frame codec).
- **Decode** (bounds-checked, panic-free, skip-unknown; all `pub(crate)`): `read_varint` `:155`, `read_len_payload` `:170`, `skip_field` `:183`, `read_tag` `:210`. `decode_server_reflection_response(bytes) -> Option<..>` `:225`; sub-decoders `decode_file_descriptor_response` `:~255`, `decode_list_service_response`, `decode_service_name`, `decode_error_response` `:301`.
- **Runtime decode via prost-reflect (NO codegen):**
  - `descriptor_pool_from_files(&[Vec<u8>]) -> Option<DescriptorPool>` — `:326`. **Re-frames the per-file `FileDescriptorProto` bytes into a `FileDescriptorSet` wire (`put_len_field(&mut set, 0x0A, fdp)`) then `DescriptorPool::decode(set)`** (`:330-335`). ← **Leg 2's exact reuse point: a local `.proto`-compiled FileDescriptorSet file is already the input shape `DescriptorPool::decode` expects.**
  - `resolve_message(pool, name)` `:~342`, `decode_message(desc, body)` `:~350`.
- **Schema (NAMES + TYPES only, SEC-02):** `struct ReflectedService { service, pool }` `:~360`; `method_io_schema(pool, service, method) -> Option<String>` `:~375`; `kind_label(kind)` `:~400`.

Codec shape: hand-rolled protobuf field walk for the reflection envelope; `prost-reflect`'s
`DescriptorPool`/`DynamicMessage` for the recovered message schemas. `prost`/`prost-reflect` enter
ONLY the reflect graph.

---

## 3. `src/detect/harness.rs` proto doors + 5-gate chain (2030 lines)

### The gate chain — `inject_as_gated(identity, candidate, payload, enforce_method_gate, metered)` (`:456`)
The ONE shared implementation. Sequence (`:471-517`):
1. **Gate 1 Scope** — `config.scope.in_scope` `:472` ⇒ `OutOfScope`.
2. **Gate 2 Method** — `:475-483`, `enforce_method_gate && !allow_destructive && DESTRUCTIVE_METHODS.contains(..)` ⇒ `MethodDenied`. `DESTRUCTIVE_METHODS = ["POST","PUT","PATCH","DELETE"]` (`:401`). **This gate is toggled off for reads.**
3. **Gate 3 Destructive-URL** — `is_destructive(...)` `:491` ⇒ `DestructiveUrl` (applies even to GET).
4. **Gate 4 Budget** — `:499`, `metered` draws a RESERVED `EnumBudget` partition, else shared detect budget ⇒ `BudgetExhausted` (neutral, no send).
5. **Gate 5 Rate** — per-host GCRA `rate_limiter.wait` `:508`.
6. Build request `:512` (`build_request`), **Gate 7 the SOLE `send()`: `identity.auth_ctx.send(rb, &injected_url)`** `:515`. This is the single chokepoint.

`inject` `:422` → `inject_as` `:437` → `inject_as_gated(.., true, None)`. `owner() -> &Identity` at `:1114`.

### The three proto doors (all build `Locus::ProtoBody` + `allowlist_proto_headers`, route through `inject_as_gated`)
| door | line | cfg | gate 2 (method)? | budget |
|---|---|---|---|---|
| `inject_proto(identity, url, content_type, headers, body)` | `:636` | `any(proto-soap, proto-grpcweb)` | **ENFORCED** (destructive) — via `inject_as` | shared |
| `inject_proto_read(identity, url, content_type, headers, body)` | `:669` | `proto-grpcweb-reflect` | **SKIPPED** (`inject_as_gated(.., false, None)` `:695`) — reflection is a read | shared |
| `inject_proto_metered(identity, url, content_type, headers, body, enum_budget)` | `:713` | `discover` | ENFORCED (`inject_as_gated(.., true, Some)` `:748`) | **reserved partition** |

- Header allowlist: `PROTO_ALLOWED_HEADERS = ["soapaction","x-grpc-web"]` `:1759`; `allowlist_proto_headers()` `:1765` — **`te:trailers` deliberately excluded** (`:1757`). Enforced at door construction.
- `inject_proto_read` / `inject_proto_metered` carry an in-body `#[cfg(test-bypass)] let _..bypass = reqwest::Client::new();` negative control (`:681`/`:721`) so the door-body-scoped `sec_regression` scan fires (harness.rs is EXEMPT from the recursive scan).
- Sibling JSON doors: `inject_json` `:557` (`proto`), `inject_json_read` `:585` (skips gate 2 — GraphQL query), `inject_json_read_metered` `:611`.
- Related result fields: `HarnessResult { status, body, request, headers, final_url, #[cfg(h2probe)] version }` (`:~250`). `headers` retains lowercased `location`/`set-cookie`/`content-type`/`content-length` (RT:BLOCKER-1) — reflect trailers-only `grpc-status` read relies on this retention.

---

## 4. Cargo feature graph — `Cargo.toml`

Default = `["jstier2"]` (`:~205`). Everything below is OFF by default.

| feature | line | pulls | new crates over default |
|---|---|---|---|
| `proto` | `:~248` | umbrella, empty | none |
| `proto-grpcweb` | `:~262` | `["proto", "dep:base64"]` | **zero** (base64 already in lock via reqwest-multipart) |
| `proto-grpcweb-reflect` | `:~270` | `["proto-grpcweb", "dep:prost", "dep:prost-reflect"]` | **prost, prost-reflect, prost-types, prost-derive, itertools, either** — ONLY in this graph |
| `proto-soap` | `:~258` | `["proto", "dep:quick-xml"]` | quick-xml |
| `discover` | `:~290` | `["proto-openapi","proto-graphql","proto-ws","proto-soap","proto-asyncapi","proto-grpcweb"]` | quick-xml, base64, serde_norway, reqwest-websocket, oas3 (all pre-existing v10 optionals) — **NO prost** |
| `h2probe` | `:~300` | `["inject", "reqwest/http2"]` | **h2, fnv, tokio-util** — ONLY in this graph |
| `inject` | `:~272` | dep-free umbrella | zero |

Vendored, reuse — do NOT re-add:
- `prost 0.14` + `prost-reflect 0.16` — `Cargo.toml:~70` (`optional=true`, reflect graph only).
- `h2 0.4` via `reqwest/http2` — h2probe graph only (v16).
- `base64 0.22` (`:~?` optional), `tokio`, `futures = "0.3"` (direct+default), `rand_chacha` (ChaCha seed RNG).

BANNED (declared nowhere; gate-enforced): `tonic`, `prost-build`, `protoc`, `libxml`,
`serde_yaml`/`serde_yml`, `aws-lc*`, any `*-sys`/C-linked. TLS = `ring` + `rustls` only
(`rustls` `:~?` `default-features=false, features=["ring","std","tls12","logging"]`;
reqwest `rustls-no-provider`).

Profile: `opt-level="z"`, `lto="fat"`, `codegen-units=1`, `panic="abort"`, `strip="symbols"`.

---

## 5. Invariant / gate tests — what each asserts (extend, never bypass)

### `tests/h2desync_no_smuggle.rs` — **the Leg-1 landmine**
- Static scan over `src/detect/**`. `const RAW_H2_FRAMING = ["SendStream","send_data(","send_trailers(","h2::client","h2::server"]` (`:~30`) banned **across ALL of `src/detect/**`**. `const CRLF_WIRE = "\\r\\n"` banned inside `src/detect/h2desync/**` only.
- `no_smuggling_prefix_in_detect()` (`:~120`): any REAL (non-`#[cfg(test-bypass)]`) occurrence FAILS the build. Runs on **every** `cargo test` (not feature-gated). Negative control `_h2desync_smuggle_prefix_control` proves it's fireable.
- **Consequence for Leg 1:** a native-h2 bidi client for `ServerReflectionInfo` uses exactly `h2::client` + `SendStream` + `send_data(`/`send_trailers(`. If placed anywhere under `src/detect/**` it **fails this gate**. The reflect recon currently lives in `src/protocol/grpcweb.rs` + `src/protocol/grpcweb_reflect.rs`, and the BOLA oracle in `src/detect/grpcweb_oracle.rs`. Any Leg-1 native-h2 code must live OUTSIDE `src/detect/**` (e.g. under `src/protocol/**` / a new `src/transport/**`) **and** route through the ONE send chokepoint — but the chokepoint is `identity.auth_ctx.send()` (reqwest→hyper→h2), which does NOT expose raw `SendStream`. A raw h2 client is a structurally new second egress that both this gate and the send-monopoly (§6 below) forbid.

### `tests/sec_regression.rs` — send-monopoly (send-monopoly scan `:~200-300`)
- `review03_send_monopoly_no_direct_reqwest_in_detect()`: no file under `src/detect/**` (except `harness.rs`) may contain `reqwest` / `.send(` / `.execute(`. PATH-AWARE (relative-path) coverage assertion with a required-file list. `#[cfg(test-bypass)]` `_bypass_direct_send` in harness.rs is the fireable control.
- Also carries door-body-scoped no-new-egress assertions guarding the harness-exempt doors (`inject_proto_read`/`inject_proto_metered`).
- **Consequence:** every Leg 1/2/3 network path MUST still funnel through a `Harness::inject_*` door. Leg 3's destructive mutation send reuses `inject_proto` (already destructive-gated) — clean. Leg 1's raw-h2 egress cannot satisfy this without a new harness door that itself uses the sanctioned `send()`.

### `tests/banned_dep_gate.rs` + `scripts/banned-dep-gate.sh`
- `banned_hits()` (`:~50`): flags `redb`, browser crates, `openssl-sys`/`native-tls`/`hyper-tls`/`aws-lc-sys`, grammar-codegen crates, and **any `*-sys`**. Grounded on `cargo tree -p evocrawl -e no-dev --target x86_64-unknown-linux-musl`.
- `build07_default_graph_carries_no_banned_dependency_class` + `..negative_control..redb_via_persist` — the redb-via-persist firing control.
- `build19_v10_family_graphs...` (`:~290`): asserts `proto-grpcweb`/`proto-soap`/`proto-asyncapi` graphs carry **no** `protobuf|protobuf-codegen|prost|prost-build|prost-types|protoc|tonic|tonic-build` (`:373-375`) — i.e. `PROTOBUF_BANNED` keeps prost OUT of `proto-grpcweb`/`discover`.
- `build31_grpcweb_reflect_graph_permits_prost_bans_class_and_pins_membership` (`:526`): the reflect graph **PERMITS** the pure-Rust prost family but bans `prost-build`/`protoc`/`tonic`/`tonic-build`/`aws-lc`/`native-tls`, and **pins EXACT membership** = `{either, itertools, prost, prost-derive, prost-reflect, prost-types}` added over default. A silent extra crate FAILS.
- Script `PROTOBUF_BANNED` regex `:165`; per-family loop `:183`; reflect membership pin mirrored in shell.
- **Consequence:** Leg 1 may NOT pull `tonic`/`prost-build`/`protoc`. A native-h2 reflection client must reuse the ALREADY-vendored `h2 0.4` (h2probe graph) — but adding `h2` to a `proto-grpcweb-reflect`/`grpcweb`-family graph would **break the exact-membership pin** at `banned_dep_gate.rs:526` and the reflect cargo-tree sha at `grpcweb_reflect_cfg_coverage.rs`. Any Leg-1 feature graph change forces updating these two pins deliberately (never silently). Leg 2 adds **no new crate** (reuses vendored prost-reflect). Leg 3 adds no new crate.

### cfg-coverage gates (nm-based) — `tests/grpcweb_reflect_cfg_coverage.rs`
- `REFLECT_MARKERS` (`:~28`): `decode_server_reflection_response`, `encode_server_reflection_request_bytes`, `descriptor_pool_from_files`, `inject_proto_read`, `reflect_service`, `enrich_surface_reflect`, `method_io_schema`, `proto_body_read_field`, `proto_body_set_field`.
- `default_rlib_has_no_reflect_only_symbols` — none of the markers in the DEFAULT rlib. `negative_control_reflect_rlib_contains_reflect_symbols` — all present under `--features proto-grpcweb-reflect`. `discover_only_build_has_no_reflect_lift_symbols` — none under `--features discover` alone.
- `HEAD_CARGO_TREE_SHA256 = "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34"` (`:~40`) — the pinned default `cargo tree -e no-dev` sha (constraint 1).
- `no_always_compiled_source_diff_under_reflect_cfg` — strips `#[cfg]` regions (`NON_DEFAULT_CFGS` `:~250`: reflect, `any(proto-soap,proto-grpcweb)`, `discover`, `all(reflect,discover)`) from `ALWAYS_COMPILED_EDITED = ["src/detect/harness.rs","src/protocol/mod.rs"]` and asserts the residual == HEAD residual.
- **Consequence:** every new v18 symbol in an always-compiled file (`harness.rs`, `protocol/mod.rs`, any exhaustive-match file) MUST be `#[cfg(feature=...)]`-gated behind an off-by-default `proto-*` feature, and each new nm-visible reflect/import/mutate symbol must be added to `REFLECT_MARKERS` (or a new marker set). The sha256 pin must be re-derived ONLY if the default graph legitimately changes — it must NOT for any of the three legs (all off-by-default).
- Sibling gates: `tests/v10_cfg_coverage.rs`, `tests/discover_cfg_coverage.rs`, `tests/h2probe_cfg_coverage.rs` (h2 membership `{fnv,h2,tokio-util}`).

---

## 6. Capability statuses — `src/capability.rs` (`#[cfg(any(proto, inject))]`)

- `enum CapabilityStatus` (`:26`): `Supported`, `DiscoveryOnly`, `Degraded`, `PolicyBlocked`, `Unavailable`, `NotObserved`, `Unassessed`.
- `as_str()` (`:49`) wire labels: `supported` / `discovery_only` / `degraded` / `policy_blocked` / `unavailable` / `not_observed` / `unassessed`. `from_wire()` `:66` round-trips.
- **Honesty contract (`:19-24`):** no `NotPresent` variant — absence is `NotObserved` (a first-class table row); a feature-off adapter reports `Unavailable`, never omitted. CWE mapping never CWE-840.
- `struct AdapterCapability { adapter, capability, status, note }` (`:88`), `new()` `:106`; manual `Serialize`/`Deserialize` (`:126`/`:145`) with stable snake_case labels.
- `honest_status(precondition_absent, destructive_gated_off, observational, fired_hit) -> CapabilityStatus` (`:~185`): the ONE shared decision — precedence `Unavailable → PolicyBlocked → Degraded → Supported → NotObserved`. Reused by authvuln + bizlogic. **Leg 3's mutate family should render its status through this fn** (destructive-gated-off ⇒ `PolicyBlocked` today; fired-hit ⇒ `Supported`).
- §9.3 table assembly: `protocol/mod.rs:65-120` — `caps.extend(GrpcWebAdapter::new().report_capability())` under `#[cfg(proto-grpcweb)]` (`:106`), else a single `Unavailable` row (`:108`). Deterministic order: openapi, graphql, websocket, soap, grpcweb, asyncapi.

---

## 7. Extension points + landmines per leg

### Leg 1 — native-h2 `ServerReflectionInfo` (bidi)
- **Where reflection lives today:** `grpcweb.rs:316 reflect_service` / `:352 reflect_query` → `inject_proto_read` (`harness.rs:669`) → grpc-web-text over HTTP/1.1. Spec-compliant grpc-web (Envoy/grpcwebproxy/traefik) can't carry bidi `ServerReflectionInfo` (module doc `grpcweb_reflect.rs:37-45`) — the current ceiling.
- **Extension point:** a native-HTTP/2 client capable of a single-frame client stream + half-close on `ServerReflectionInfo`. Vendored `h2 0.4` exists (h2probe graph) but exposes raw `h2::client`/`SendStream`.
- **LANDMINES (all HARD):**
  1. `h2desync_no_smuggle.rs` bans `SendStream`/`send_data(`/`send_trailers(`/`h2::client`/`h2::server` across ALL `src/detect/**` — a raw-h2 client there fails the build. Native-h2 code must live outside `src/detect/**`.
  2. `sec_regression.rs` send-monopoly: every egress must ride a `Harness::inject_*` door whose only send is `identity.auth_ctx.send()` (reqwest→hyper). A raw h2 client is a structurally new second egress. **This is the invariant-cost the feasibility spike must price** — reqwest/hyper does not expose the manual bidi framing `ServerReflectionInfo` needs.
  3. Adding `h2` to the reflect/grpcweb feature graph breaks the exact-membership pin (`banned_dep_gate.rs:526`) + the reflect cargo-tree sha (`grpcweb_reflect_cfg_coverage.rs`) — both must be updated deliberately.
- **Honest ceiling:** if the send-monopoly/no-smuggle invariant cost is unacceptable, Leg 1 ships **Degraded** (proven infeasible via a typed `gate_result: infeasible`, mirroring the P91 h2desync Branch-B precedent that `h2desync_no_smuggle.rs` itself documents) — NOT faked. Recommended path: feasibility-spike a `Harness`-owned native-h2 read door under `src/transport/**` or `src/detect/harness.rs` itself (harness.rs is the ONLY send-monopoly-exempt file — but it's ALSO scanned by `h2desync_no_smuggle` which has NO harness exemption; verify before committing). `[INFERENCE]` harness.rs is under `src/detect/` so `h2desync_no_smuggle`'s `RAW_H2_FRAMING` scan **would fire even in harness.rs** — confirm the exemption list; as written `collect_rs_files(&detect_dir)` includes harness.rs with no skip.

### Leg 2 — `.proto` / FileDescriptorSet file import (`import` `Degraded`→`Supported`)
- **Extension point (clean):** `grpcweb_reflect::descriptor_pool_from_files` (`grpcweb_reflect.rs:326`) already does `DescriptorPool::decode(FileDescriptorSet-wire)`. A local `protoc --descriptor_set_out` file IS a `FileDescriptorSet` — feed its bytes straight to `DescriptorPool::decode` (a sibling `descriptor_pool_from_set(bytes)` fn, or reuse directly since a FileDescriptorSet's `file` field is already the repeated-`FileDescriptorProto` shape the fn rebuilds).
- **Wire the pool in:** `GrpcWebAdapter::with_reflect_pools` (`grpcweb.rs:298`) already accepts `Vec<ReflectedService>` from ANY source — an imported file can populate `reflect_pools` for reflection-OFF targets, then `normalize`/`synthesize`/BOLA all light up.
- **Flip the row:** `report_capability` `import` row `grpcweb.rs:583` → `Supported` **conditionally when a descriptor file was imported**. Note `enrich_surface_reflect` doc `:407-408` explicitly kept STATIC `import` = Degraded for the runtime lift; Leg 2 is the sanctioned place to lift it.
- **LANDMINES:**
  1. `report_capability` is on the ALWAYS-COMPILED trait path in a `proto-grpcweb`-gated file — a status change is inside the `#[cfg(proto-grpcweb)]` block already, fine, but if the flip is conditional on runtime import state, the adapter needs to CARRY that state (like `reflect_pools`) and `report_capability(&self)` reads it. Keep the field `#[cfg]`-gated behind the new `proto-*` import feature to preserve the byte-identical default struct (`grpcweb.rs:89` precedent).
  2. `prost-reflect` is only in the reflect graph — Leg 2's import feature must compose `proto-grpcweb-reflect` (or a new `proto-grpcweb-import` that pulls `dep:prost-reflect`), and the banned-dep exact-membership pin + reflect cfg-coverage marker set must gain the new import symbols.
  3. Path/file read is new I/O — must be read-safe (local file, no network), NOT through a send door. No send-monopoly concern (it's a file read, not egress).
- **Honest ceiling:** import lifts `import` to `Supported` for reflection-OFF targets that provide a descriptor file; targets with neither reflection nor a supplied file stay `Degraded`. Fully achievable — the decode pipeline already exists.

### Leg 3 — destructive-gated protobuf-body mutation/fuzzing (`mutate` `PolicyBlocked`→real family)
- **Extension points (mostly present):**
  - Raw-wire mutation primitive: `proto_body_set_field` (`grpcweb.rs:483`, descriptor-free) + typed `synthesize_frame` (`:551`, descriptor-driven).
  - Destructive send door: `Harness::inject_proto` (`harness.rs:636`) — already gate-2 destructive-gated (`PolicyBlocked` without `--allow-destructive`).
  - Runtime status vocab: `OracleStatus` (`grpcweb_oracle.rs:34`) + `honest_status` (`capability.rs:~185`).
- **Flip the row:** `report_capability` `mutate` row (`grpcweb.rs:597`) `PolicyBlocked` → real status. With `--allow-destructive` and a fired mutation-oracle hit ⇒ `Supported`; without ⇒ stays `PolicyBlocked` (via `honest_status(destructive_gated_off=true)`).
- **LANDMINES:**
  1. A mutation family under `src/detect/**` (new module beside `grpcweb_oracle.rs`) is covered by the send-monopoly scan — it MUST route ALL sends through `inject_proto`, never a direct client. Add its `#[cfg(test-bypass)]` `_bypass` control so the scan stays fireable (precedent: `grpcweb.rs:802`, harness door controls).
  2. Cleanup requirement (constraint): destructive mutation needs `--allow-destructive` + a cleanup path — the family must be honest that without cleanup capability it stays gated.
  3. New nm-visible symbols in `grpcweb.rs`/oracle need cfg-coverage marker registration; new feature (e.g. `proto-grpcweb-mutate`) must be off-by-default composing `proto-grpcweb-reflect` + `discover`, banned-dep pins updated.
  4. `Locus::ProtoBody` exhaustive-match arms (`idor.rs:332/1382/1444`, `xss.rs:102`, `inject/mod.rs:40`, `candidate.rs:82`, `test_detector.rs:79`) already handle ProtoBody — a new mutation locus reuses ProtoBody, so no new enum arm needed (avoids the exhaustive-match widening landmine).
- **Honest ceiling:** without `--allow-destructive`, `mutate` stays `PolicyBlocked` (correct). With it + cleanup + a fired oracle, `mutate`→`Supported`; applicable-but-no-hit ⇒ `NotObserved`. Fully achievable within existing gates.

---

## Cross-cutting invariants v18 must respect
- **Default binary byte-unchanged** (sha `a7753795…`): everything new behind an off-by-default `proto-*` cargo feature; zero new default-graph crates. Proven by `grpcweb_reflect_cfg_coverage.rs` (nm + cargo-tree sha + source-diff).
- **ONE send chokepoint:** `inject_as_gated` gate 7 `identity.auth_ctx.send()` (`harness.rs:515`); all doors funnel here. `no_smuggle` bans raw h2 framing in `src/detect/**`.
- **Honest statuses only** (`capability.rs`): never a false-clean; Leg 1 may need proven-Degraded.
- **BANNED crates:** `tonic`/`prost-build`/`protoc` (any proto codegen/build.rs), `libxml`, `serde_yaml`/`serde_yml`, `aws-lc`, any `*-sys`. Reuse vendored `prost-reflect 0.16` / `prost 0.14` (reflect graph) + `h2 0.4` (h2probe graph) only.
