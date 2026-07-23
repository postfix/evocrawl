# Requirements: EvoCrawl (Rust) — v17.0 gRPC-Web descriptor lift

> **STATUS: DRAFT — kickoff 2026-07-23.** Scope LOCKED by the co-driver: **"Push for
> detection/Supported."** Reshaped at intake by a 4-agent pass (2 external feasibility researchers + an
> internal transport/gate map + an adversarial requirements-interrogation) — see "Reshape".
> **Roadmap-red-team ran (code-verified against HEAD `e26779e`) + folded before lock** — verdict
> GO-WITH-FOLDS; 7 MAJOR + 5 MINOR folded (see the ✎ notes inline + the ROADMAP footer).

Milestone type: **brownfield build** on the shipped v1.0–v16.0 foundation.

## Reshape (4-agent intake + red-team — HIGH-grounded, source-verified, co-driver-ratified)

The backlog premise was: **"the gRPC-Web `Degraded` ceiling is pure descriptor-opacity; fetch a
`FileDescriptorSet` via gRPC server-reflection and dynamic-decode it ⇒ lift methods to `Supported`."**
The DECODER is feasible, but the premise as written is **false against the code** and the transport path
is **constrained by a load-bearing security invariant** — and, per the red-team, **likely infeasible over
grpc-web-text**:

- **✅ Decoder — FEASIBLE (HIGH).** `prost-reflect 0.16.5` + `prost 0.14.4` — pure-Rust, no
  `build.rs`/protoc, zero banned-class hits; runtime `DescriptorPool::decode` → `DynamicMessage` with NO
  codegen. Adds {prost-reflect, prost, prost-types, prost-derive, itertools}, all feature-gateable.
- **✅ Reflection protocol — CHARACTERIZED (HIGH).** `ServerReflection.ServerReflectionInfo` (v1, fall
  back to v1alpha; shapes byte-identical), read-safe (list/describe recon), tiny frozen envelope read by
  a ~50–100-line hand-rolled wire decoder (fail-safe); extracted repeated bytes ARE `FileDescriptorProto`s.
- **🛑 Transport — LIKELY INFEASIBLE over grpc-web-text (red-team MAJOR, HIGH protocol facts).**
  `ServerReflectionInfo` is **bidi-streaming with NO unary variant**, and gRPC-Web **structurally cannot
  invoke client/bidi-streaming methods**. So grpc-web-text reflection is spec-illegal against compliant
  grpc-web endpoints and MAY work ONLY against grpc-go's permissive grpc-web wrapper (single-frame client
  stream + half-close). Meanwhile a native-h2 raw client is BANNED (`tests/h2desync_no_smuggle.rs` bans
  `SendStream`/`send_data`/`send_trailers`/`h2::client` from `src/detect/**`). **FORK 1 (ratify a
  native-h2 invariant revision) is therefore the PROBABLE path, not a mere fallback** — the P96 spike
  tests grpc-web-text against ≥3 server surfaces and forces the co-driver ruling AT P96-CLOSE.
- **🛑 Premise failure (interrogator F1, BLOCKER).** gRPC-Web is DELIBERATELY observe-only
  (`tests/discover_grpcweb.rs` GRPCWEB-04 text-asserts NO `fn synthesize`/`fn execute`/`.inject_proto(`/
  `.exercise(`/`encode_text_frame(` in the adapter impl; no `synthesize` ⇒ op-loop short-circuits; POST
  destructive-gated). A descriptor decode changes NOTHING observable by default, and §9.3 `Supported`
  means a *fired oracle*, not passive parsing. A real `Supported` requires a destructive-gated exercise
  path + a real oracle + firing control + a **rewrite** (not a carve-out) of the GRPCWEB-04 test.

**Co-driver ruling (kickoff, 2026-07-23, FORK 0): "Push for detection/Supported."** v17 ships the full
path: read-safe reflection recon → runtime schema decode → schema-aware discovery enrichment → a
schema-aware detection oracle behind `--allow-destructive`, with GRPCWEB-04 rewritten. **Transport
resolved conservatively (architect call) to grpc-web-text through a new READ-classified gated door** (no
native-h2 raw client, no `no_smuggle` weakening); **Phase 96 gates the milestone** and, if the transport
leg fails across the tested server surfaces, forces the native-h2 invariant-revision fork [FORK 1] back to
the co-driver **at P96-close, before Phase 97 begins** (P97's recon client structurally assumes the
transport works).

## Scope ceilings (intake+red-team-locked — the milestone's defining honesty constraints)

- **No native-h2 raw client; no 2nd egress.** All egress through the ONE gated `Harness` door over
  grpc-web-text. `no_smuggle` stays intact; the *real* send-monopoly guarantee is the `sec_regression.rs`
  `src/protocol/**` scan (bans `reqwest`/`hyper`/` h2`/`TcpStream`/`std::net`, NOT `inject_proto`), which
  covers `grpcweb.rs` with a `test-bypass` firing control. ✎ GRPCWEB-04's observe-only text-scan is
  REWRITTEN (not carved) — its direct-client prohibition delegates to the `sec_regression` scan.
- **FORK 1 is probable — enforced at P96-close.** P97 does not begin until the P96 transport
  `gate_result` is "viable" for ≥1 real server class; otherwise the co-driver ruling (accept the
  grpc-web-text `Degraded` ceiling vs ratify a native-h2 client) precedes any recon-client code.
- **Reflection-off / undecodable / transport-unreachable stays `Degraded`.** The value is contingent on a
  server config we do not control; honest degradation is first-class. NO `Supported` on a target whose
  schema we could not recover.
- **No `Supported` without a fired oracle + firing negative control.** Schema recovery is recon, not
  detection. `import`/`schema_coverage` lift `Degraded`→`Supported` (runtime per-endpoint) only for
  descriptor-covered endpoints; the detection `Supported` requires the oracle to fire on a confirmed
  decode witness, with a control that FIRES on a non-vulnerable endpoint.
- **Static capability rows stay `Degraded`; runtime per-endpoint status is a separate axis.** ✎ The
  static `report_capability` table keeps the honest default ceiling (`Degraded`) + its "never Supported"
  golden negative control; the runtime per-endpoint `Supported`/`PolicyBlocked`/`NotObserved` renders on a
  separate axis (v15 precedent), so the golden test stays coherent.
- **Decoded field VALUES never enter evidence (SEC-02).** ✎ A cross-tenant BOLA witness IS the peer's PII;
  decoded `DynamicMessage` values bypass the v14 snippet-scrubber. Evidence cites field NAMES + types +
  `grpc-status` + a boolean cross-tenant verdict ONLY (mirrors the v15 `EffectLink` name-only precedent).
- **Destructive exercise is `PolicyBlocked` without `--allow-destructive`.** The reflection fetch is a
  READ-classified door (gates 1/3/4/5 kept, destructive gate 2 skipped — mirrors `inject_json_read`);
  message-probing exercise stays destructive-gated.
- **Default binary byte-unchanged.** prost/prost-reflect land ONLY in a new `proto-grpcweb-reflect` graph
  — NOT `default`, NOT `proto-grpcweb`, NOT `discover`. ✎ Banned-class-clean ≠ graph-neutral: the DEFAULT
  `cargo tree -e no-dev` + `Cargo.lock` diff must be EMPTY after declaring the optional deps (pin any
  unified shared-crate bump via `--precise`); the schema lift activates only under the combo
  `discover,proto-grpcweb-reflect`.

## v17.0 Requirements

### gRPC-Web reflection & schema recovery

- [ ] **GRPCWEB-05**: gRPC server-reflection client — issue `ServerReflectionRequest` (`list_services`
  "*" and `file_containing_symbol <pkg.Service>`) to
  `/grpc.reflection.v1.ServerReflection/ServerReflectionInfo` (fall back to `…v1alpha…` on UNIMPLEMENTED),
  framed as base64 grpc-web-text, sent through a NEW **read-classified** gated door **`inject_proto_read`**
  (gate 2 skipped, gates 1/3/4/5 kept; ✎ named so it does NOT substring-collide with the `.inject_proto(`
  source-scan token), reading the `grpc-status` trailer + retained-header fallback. No native-h2 raw
  client; no 2nd egress. Ships a **recon firing control** (✎): reflection-ON yields a real
  `FileDescriptorSet`; reflection-OFF / v1-UNIMPLEMENTED-without-v1alpha / gate-denied yields `None` —
  proving recon never fabricates a descriptor.
- [ ] **GRPCWEB-06**: Hand-rolled, bounds-checked, panic-free protobuf wire codec for
  `ServerReflectionRequest` (encode) + `ServerReflectionResponse`/`FileDescriptorResponse`/
  `ListServiceResponse`/`ErrorResponse` (decode) — no `protoc`, no `prost-build`, no `tonic`, no vendored
  blob. Forward-compatible (skip-unknown); fail-safe (decode miss → `Degraded`). ✎ The P96 fixture-proven
  codec is carried forward as the SEED of this production codec (or a parity test asserts identical decode
  of the P96 captured fixture) — no throwaway divergence.
- [ ] **GRPCWEB-07**: Runtime descriptor decode — feed extracted `FileDescriptorProto` bytes to
  `prost-reflect`'s `DescriptorPool` (no codegen), resolve services/methods/message `MessageDescriptor`s,
  decode observed grpc-web-text response bodies to `DynamicMessage` and read fields. Panic-free; all under
  `#[cfg(feature = "proto-grpcweb-reflect")]`.
- [ ] **GRPCWEB-08**: Schema-aware discovery output — lift a gRPC-Web endpoint's
  `import`/`schema_coverage` from `Degraded` to `Supported` ONLY when a `DescriptorPool` covers its
  service (runtime per-endpoint axis; the STATIC `report_capability` rows stay `Degraded`); populate
  `RecoveredOperation`'s inferred schema from the decode. ✎ The op-loop enrichment is
  `#[cfg(feature = "proto-grpcweb-reflect")]`-gated and activates ONLY under the combo
  `discover,proto-grpcweb-reflect`; a plain `--features discover` build compiles prost out and gets no
  lift (stays `Degraded`). Undecodable endpoints stay `Degraded`.

### Schema-aware detection (the honest `Supported`)

- [ ] **GRPCWEB-09**: Schema-aware message synthesis + destructive exercise path — add a `synthesize`
  override that builds a well-typed request message from the recovered `MessageDescriptor` (decode → set
  field → re-encode), and wire a production exercise path that sends via the EXISTING gated `inject_proto`
  door, **destructive-gated** (`PolicyBlocked` without `--allow-destructive`). ✎ **REWRITE** GRPCWEB-04's
  observe-only source-scan (`tests/discover_grpcweb.rs`): delete the `fn synthesize`/`fn execute`/
  `.inject_proto(`/`.exercise(` prohibitions; delegate the direct-client prohibition to the
  `sec_regression.rs` send-monopoly scan (which already covers `grpcweb.rs` and bans `reqwest`/`hyper`/
  ` h2`/`TcpStream`, not `inject_proto`); keep the `synthesize`-returns-None assertion ONLY for the
  non-reflect build so it stays honest.
- [ ] **GRPCWEB-10**: A NEW schema-aware detection oracle — schema-aware BOLA/IDOR cross-identity replay
  reusing ONLY the v5 relational identity fixtures + the cross-identity methodology (✎ NOT the v2 GET-URL
  `locus_value`/`rebuild_sibling_url` machinery, which returns `None` for `ProtoBody`): via GRPCWEB-09
  synthesize a peer-identity message → gated `inject_proto` → decode-compare. Fires ONLY on a decoded
  cross-tenant witness keyed on a stable schema-typed ID-field match + distinct-tenant data. `Supported`
  requires the fired hit; ships a **firing negative control** (`grpc-status: PERMISSION_DENIED` /
  identical-data endpoint the control proves the oracle does NOT fire on). Budget the "make `ProtoBody` an
  ID-bearing/injectable locus" work explicitly.
- [ ] **GRPCWEB-11**: Non-empty `correlate` — emit producer-consumer `EffectLink`s (a response field of
  op A matching a request field of op B) from decoded fields; feed the v13/v15 discovery op-reveal loop.
  Honest provenance/evidence (closed `DiscoveryProvenance`/`DiscoveryEvidence`, NO `TraceInferred`); a
  single observation is never `Confirmed`. ✎ Only field NAMES (never values) enter the `EffectLink`.

### Honesty, safety & output

- [ ] **GRPCWEB-12**: Honest §9.3 statuses across the family — reflection-off / undecodable /
  transport-unreachable = `Degraded`; destructive-without-`--allow-destructive` = `PolicyBlocked`;
  applicable+fired+no-hit = `NotObserved`; covered+decoded+fired oracle = `Supported` (runtime axis).
  Every status renders across JSON/NDJSON/SARIF; ✎ the static-axis golden test keeps `Degraded` + its
  "never Supported" control, distinguished from the runtime per-endpoint axis. No fake `Supported`, no
  false-clean.
- [ ] **SEC-18**: Send monopoly preserved + extended — reflection (`inject_proto_read`, read-classified)
  and exercise (`inject_proto`, destructive-gated) are the ONLY new egress, both through the ONE gated
  `Harness`; the `sec_regression.rs` `src/protocol/**` scan and the `no_smuggle` scan both hold, each with
  a `test-bypass` firing control that FIRES on a planted direct send. ✎ **Decoded field VALUES never
  enter evidence/logs** (SEC-02): evidence cites field NAMES + types + `grpc-status` + a boolean verdict;
  ship a **firing PII control** — a decoded response carrying a planted secret/email survives into NONE of
  JSON/NDJSON/SARIF, with a leaky-oracle control proving non-vacuity.
- [ ] **OUT-19**: Recovered schemas (services/methods/field types) + findings serialize honestly across
  JSON/NDJSON/SARIF; the §9.3 capability table renders the static ceiling + the runtime per-endpoint
  statuses on their separate axes.

### Build & invariants

- [ ] **BUILD-31**: New off-by-default `proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost",
  "dep:prost-reflect"]`. {prost, prost-reflect, prost-types, prost-derive, itertools} land ONLY in that
  graph — NOT `default`, NOT `proto-grpcweb`, NOT `discover`. ✎ **DEFAULT `cargo tree -e no-dev` sha256 ==
  `a7753795…` AND the DEFAULT `Cargo.lock` diff is EMPTY** after declaring the optional deps (if Cargo
  unification bumps a shared transitive crate — bytes/itertools/once_cell/etc. — pin it via
  `--precise`/`=exact`); `nm` cfg-coverage (reflect-only marker symbols ABSENT from the default rlib +
  PRESENT under the feature; negative control); cargo-tree banned-dep-class clean (no `prost-build`/
  `protoc`/`tonic`/`aws-lc`/`*-sys`) + **positive membership** (prost PRESENT in the reflect graph AND in
  `discover,proto-grpcweb-reflect`, ABSENT from `discover`); the existing `PROTOBUF_BANNED` gate on
  `proto-grpcweb`/`discover` keeps passing. ✎ MSRV: verify prost/prost-reflect against `rust-version =
  "1.90"` at P96; if higher, document that the reflect feature raises MSRV (default binary MSRV stays
  1.90), and reconcile the stale `STACK.md` prost pins to 0.14.4/0.16.5.
- [ ] **BUILD-32**: musl static-PIE release builds for `default` + `--features proto-grpcweb-reflect`,
  ldd-clean (CI-only leg); `cargo clippy` 0 new across both graphs; ✎ a **determinism leg** (v14/v15
  precedent): net-free, sorted method/field/`EffectLink` output — repeated decode+serialize is
  byte-identical.

## Traceability

REQ-ID → phase in ROADMAP.md (§ Traceability). All 12 requirements mapped to phases 96–100.

## Future / deferred (post-v17)

- **Native-h2 gRPC reflection transport** — the [FORK 1] path (probable). A harness-owned native-h2 gRPC
  client requires the co-driver to ratify a `no_smuggle`-invariant revision; taken at P96-close if the
  grpc-web-text leg fails across the tested server surfaces.
- **`.proto` / FileDescriptorSet file IMPORT** — user-supplied descriptor for reflection-off targets;
  candidate follow-up.
- **protobuf-body mutation / fuzzing** (behind `--allow-destructive` + cleanup) — deferred family.

## Out of scope for v17.0

- **Native gRPC (non-Web) as a general transport** — only the reflection round-trip is at issue; a general
  native-gRPC client is banned (`no_smuggle`) and out of scope unless FORK 1 is ratified.
- **protobuf-body mutation / fuzzing** — deferred (see Future).
- **Compression / non-identity gRPC codecs** — `-text` (base64, uncompressed frame flag `0x00`) only.
- **gRPC over non-HTTP transports** — black-box HTTP/WS crawler only.
