# Requirements: EvoCrawl (Rust) — v18.0 gRPC completion

> **STATUS: LOCKED — 2026-07-23.** Scope LOCKED by the co-driver: **"gRPC completion — all three
> legs"** (native-h2 gRPC reflection + `.proto`/FileDescriptorSet import + destructive-gated protobuf-body
> mutation). The load-bearing fork (native-h2 revises the `no_smuggle` / one-chokepoint invariant) is
> resolved by co-driver ruling to **feasibility-spike-gated, fallback to honest Degraded** (the v16 h2desync
> Branch-B discipline). Reshaped at intake by a 4-agent research pass (3 external feasibility + 1 internal
> subsystem map — `.planning/research/v18-*.md`). **Requirements-interrogator gate RAN + folded**
> (GO-WITH-FOLDS; 1 BLOCKER + 4 MAJOR + 6 MINOR — see ✎ notes inline). **Roadmap-red-team RAN + folded**
> (RESHAPE-NEEDED, narrow: 1 BLOCKER + 4 MAJOR + 4 MINOR — the STATIC-row-lift mechanism + P101 gate-spine;
> ✎RT notes inline). Leg decomposition / sequencing / spike→Branch-B / walled-transport shape verified SOUND.

Milestone type: **brownfield build** on the shipped v1.0–v17.0 foundation.

## Reshape (4-agent intake research — source-verified; see `.planning/research/v18-*.md`)

The backlog premise (v17 "Deferred beyond v17.0"): three items complete the gRPC story —
**native-h2 gRPC reflection** (reach spec-compliant grpc-web v17's grpc-web-text could not),
**`.proto`/FileDescriptorSet file import** (schema for reflection-off targets), and
**destructive-gated protobuf-body mutation/fuzzing**. Research verdicts:

- **🟡 Leg 1 native-h2 reflection — FEASIBLE-BUT-COSTLY (HIGH protocol facts; INFERENCE at deployment).**
  `grpc.reflection.v1.ServerReflection/ServerReflectionInfo` is declared bidi-streaming but DAST recon
  needs only **single-request-then-half-close** (HTTP/2 half-closed-local is legal; every conformant
  server answers one request then closes with trailers-only `grpc-status`) — the exact half-close a
  browser fetch (grpc-web) cannot express, which is v17's ceiling. v17's hand-rolled reflection codec
  (`grpcweb_reflect.rs`) reuses **byte-for-byte**; only the transport wrapper changes (5-byte gRPC prefix
  instead of grpc-web-text base64). Crate recipe is **tonic-free**: vendored `h2 0.4` (currently a
  DEV-dep) + rustls(ring) ALPN-`h2` (already proven `src/fetch.rs:37`, `tests/h2probe_transport.rs:245`)
  + prost-reflect decode. **Reach is PARTIAL:** native-h2 adds real reach only where the public endpoint
  speaks native `application/grpc` over h2 — Envoy grpc_web filter (content-type-gated bridge; native
  grpc passes through to the same upstream) and traefik pass-through and directly-exposed h2 origins;
  a **dedicated grpc-web-only proxy (grpcwebproxy)** hides the origin ⇒ **no reach**, stays honest
  Degraded. Deployment reachability is `INFERENCE` and MUST be spike-validated against a real Envoy
  grpc_web fixture before any status lifts.
- **🛑 Leg 1 invariant cost — STRUCTURAL (HIGH).** `tests/h2desync_no_smuggle.rs` bans
  `SendStream`/`send_data(`/`send_trailers(`/`h2::client`/`h2::server` across **ALL of `src/detect/**`**
  (no harness exemption; the chokepoint `harness.rs` is inside that tree). A native-h2 client structurally
  needs those tokens ⇒ **it cannot live under `src/detect/**` at all.** Both external researchers converge
  on the only sound shape: a transport module **outside** `src/detect/**` (`src/transport/h2grpc.rs`) that
  the harness delegates to via a **new gated read door** — banned tokens live outside the scanned tree, so
  `no_smuggle` stays literally green; `harness.rs` holds only a function call. Honesty delta: this is a
  **second physical egress socket** (gate authority stays single; physical door count becomes two) — a
  locked-constraint disclosure, not something to hide (same honesty class as v15's "zero-new-crate-in-any-
  graph no longer holds"). Recon scoped to **anonymous reads** sidesteps re-plumbing SEC-02 auth on the
  raw socket.
- **✅ Leg 2 descriptor import — FEASIBLE, near-zero cost (HIGH).** FDS/`.pb` import is a
  **read-from-disk shim over an already-proven decode**: `prost-reflect` `DescriptorPool::decode` (used by
  v17 `grpcweb_reflect::descriptor_pool_from_files:326`) takes exactly the wire shape `protoc
  --descriptor_set_out` / `buf build -o` emit — **zero new crate, zero codegen.** A clean pure-Rust
  runtime `.proto`-TEXT parser DOES exist (`protox 0.9.1`, same author as prost-reflect, version-aligned,
  banned-class-clean — `prost-build` DEV-only; MSRV 1.74) but adds **+4 pure-Rust crates** (protox,
  protox-parse, miette, logos) to a gated graph. `.proto`-text is therefore a **design fork** (ship behind
  an opt-in sub-feature vs FDS-only) — never mislabel it "no clean parser exists"; one exists, the cost is
  +4 crates.
- **✅ Leg 3 protobuf mutation — FEASIBLE, zero new crate (HIGH).** `prost-reflect 0.16.5`
  `DynamicMessage` is a full decode→`try_set_field`(non-panicking, type-checked; does NOT range-check
  enums)→`encode_to_vec` substrate; `Value` covers all scalars/string/bytes/enum/nested/repeated/map;
  enum-out-of-range is encodable. Reuses the shipped `encode_text_frame` codec + the **existing destructive
  `inject_proto` door** (gate-2 enforced ⇒ `PolicyBlocked` without `--allow-destructive`). Feature
  `proto-grpcweb-mutate = ["proto-grpcweb-reflect"]` adds **zero new crate**; never touches native h2 ⇒
  `no_smuggle` untouched. Ships a real firing oracle set (schema-aware injection / mass-assignment /
  robustness) with discriminating negative controls.

**Co-driver ruling (kickoff, 2026-07-23, FORK 0): "gRPC completion — all three legs; native-h2 is
feasibility-spike-gated with an honest-Degraded fallback."** All three legs are in scope; native-h2
(Leg 1) begins with a P0 feasibility spike that, if the invariant cost or reach is unacceptable, records a
typed `gate_result: infeasible/too-costly` and ships proven-`Degraded` (Branch-B) — legs 2 and 3 land
regardless (they need no native egress).

## Scope ceilings (the milestone's defining honesty constraints — intake-locked)

- **Default binary byte-unchanged (sha `a7753795…`).** Every new capability behind an off-by-default
  `proto-*` cargo feature; **zero new crates in the default `-e no-dev` graph.** Proven by the nm
  cfg-coverage + cargo-tree-sha + source-diff gates. `h2` is promoted from DEV-dep to an `optional` direct
  dep under a NEW `proto-h2-reflect` feature — a **direct-dep declaration change, zero new compiled crate
  in the DEFAULT `-e no-dev` graph** (default off; sha `a7753795…` unchanged). ✎ MAJOR-3: the
  `proto-h2-reflect` graph itself DOES gain `h2` as a newly-compiled crate (already vendored transitively
  via `reqwest/http2` under h2probe) — the exact delta is pinned by BUILD-33 (expected `{fnv, h2,
  tokio-util}`, the h2probe set). "Zero new compiled crate" is a DEFAULT-graph claim, NEVER an "any graph"
  claim. Disclosed, not hidden.
- **ONE gated send AUTHORITY; a SECOND physical egress door is the disclosed cost of Leg 1.** All egress is
  gate-authorized in one place (the harness gate chain). Leg 1's native-h2 reflection adds a second
  *physical* socket (raw `h2` client, outside the reqwest→hyper→h2 path) reached ONLY through a new gated
  harness read door that runs the same gate chain. `no_smuggle` stays green (banned tokens live outside
  `src/detect/**`) and gains a **companion clause** asserting the new transport module is reflection-only +
  read-only (only `:path=…/ServerReflectionInfo`, only `application/grpc`, single `send_data(end=true)`,
  no arbitrary path/body) with a `test-bypass` firing negative control. Legs 2 & 3 add no egress.
- **Native-h2 reach is contingent + runtime-observed (never spike-asserted).** ✎RT-MINOR-H: the P0 spike
  proves PROTOCOL mechanics against a **net-free loopback native-h2 fixture** ONLY (never a live Envoy —
  that conflicts with the net-free discipline). Whether a real origin answers native `application/grpc` is
  a RUNTIME per-target observation (H2GRPC-04): native-h2 reflection lifts status ONLY for origins that
  actually answer native grpc AND reflect; grpc-web-only proxies / reflection-off / reflection-behind-auth
  / transport-unreachable stay **Degraded** by construction. If the spike finds the invariant/reach cost
  unacceptable ⇒ proven-`Degraded` Branch-B (a legitimate outcome, not a gap).
- **Capability lift is on the RUNTIME axis; the STATIC §9.3 rows stay honest (✎RT-BLOCKER-A — v17
  GRPCWEB-12 precedent).** `report_capability` is STATELESS (hardcoded rows) and a golden control
  (`discover_grpcweb.rs:289-309`) asserts `import != Supported` + the static rows unchanged — the RUNTIME
  axis is where import/mutate earn `Supported`, per-endpoint / per-family. Import lifts the per-endpoint
  runtime `schema_coverage` `degraded`→`supported` ONLY for descriptor-covered services (uncovered /
  no-descriptor stays `Degraded`; local file read only, NO egress). Moving the STATIC row is a SEPARATE,
  deliberate build decision (state-thread `adapter_capability_table` under the source-diff guard + REWRITE
  the golden control conditionally) — never an assumed flip; absent that, the static row stays its honest
  ceiling and the runtime axis carries the truth.
- **No `Supported` (detection) without a fired oracle + firing negative control.** Schema recovery
  (reflection/import) is recon, not detection. Mutation earns `Supported` on the RUNTIME per-family axis
  (a `honest_status`/`OracleStatus`-style verdict — ✎RT-BLOCKER-A, NOT the stateless STATIC `mutate` row)
  only on a fired mutation-oracle hit under `--allow-destructive`; applicable-but-no-hit ⇒ `NotObserved`;
  reflection/import-off ⇒ `Degraded`; without `--allow-destructive` ⇒ `PolicyBlocked` by construction.
  Every family ships a discriminating negative control that fires.
- **Decoded field VALUES never enter evidence (SEC-02, v17 discipline inherited).** Findings cite field
  NAMES + types + `grpc-status` + boolean verdict + our own authored payload/computed product ONLY; decoded
  `DynamicMessage` response values are read transiently and dropped — never stored/logged/output (may carry
  PII / cross-tenant data).
- **Destructive mutation gated + bounded + cleanup-honest.** Mutation is `PolicyBlocked` without
  `--allow-destructive`; realized probes spend a reserved `EnumBudget` partition (never starve detect
  budget); seeded (ChaCha) deterministic + replayable; bounded payloads (capped, no amplification);
  read-safe-first strategy ordering; the family is honest that without a cleanup path destructive scope
  stays operator-gated.
- **Black-box / read-safe default; no target instrumentation. CWE mapping never CWE-840.** BANNED (gate-
  enforced): `tonic`, `prost-build`, `protoc` (any proto codegen/build.rs), `libxml`, `serde_yaml`/
  `serde_yml`, `aws-lc`, any `*-sys`/C-linked. TLS = `ring`+`rustls` only.

## v18.0 Requirements

### Leg 1 — Native-h2 gRPC server-reflection (transport reach beyond grpc-web-text)

- [ ] **H2GRPC-01** (P0 feasibility spike — GATES the leg; ✎ MAJOR-1 split verdict): a net-free fixture
  proves the PROTOCOL mechanics — our tonic-free h2 client performs a single-request-then-half-close
  `ServerReflectionInfo` round-trip over native `application/grpc` and decodes a `FileDescriptorProto`
  set, where the grpc-web-text path returns UNIMPLEMENTED/bidi-blocked. Record a typed `gate_result` with
  TWO SEPARATE fields: `protocol_viable` (net-free-provable here) and `reachability` (**NEVER established
  by the spike** — a self-authored fixture cannot settle whether a REAL Envoy grpc_web listener passes
  native `application/grpc` through to the reflection upstream; reachability is a per-target RUNTIME
  observation, H2GRPC-04). "viable" means "protocol works; reach is runtime-contingent," NEVER "Envoy
  fronts are reachable." On `protocol_viable = false`/too-costly → Branch-B: proven-`Degraded`, no
  transport code, legs 2+3 proceed.
- [ ] **H2GRPC-02** (Depends-on: H2GRPC-01 `protocol_viable`; ✎ MAJOR-2 — on infeasible this REQ is
  satisfied-as-N/A, Branch-B): a tonic-free native-h2 reflection client in a NEW module **outside
  `src/detect/**`** (`src/transport/h2grpc.rs`), behind an off-by-default `proto-h2-reflect` feature: reuse
  the vendored `h2 0.4` client (`handshake`/`send_request`/`SendStream::send_data(end=true)`/
  `body.trailers()`), rustls(ring) ALPN-`h2` (extend the cfg-gated `rustls_config()`), the v17 hand-rolled
  reflection codec (`encode_server_reflection_request_bytes`/`decode_server_reflection_response`), and
  `prost-reflect` `DescriptorPool` decode. v1→v1alpha fallback on `grpc-status 12`. ✎ BLOCKER-1 +
  ✎RT-MAJOR-E: the transport entry point is reachable ONLY through the harness door — the CONCRETE
  mechanism (a harness-owned witness type in the signature vs a scan banning the bare identifier `h2grpc`
  across `src/**` except {`harness.rs`, `src/transport/**`}) is finalized in P105 where the door API is
  designed, and the harness door MUST return a NON-transport type so `grpcweb.rs` never names
  `transport::h2grpc`. ✎RT-MINOR-F: `h2` is ADDED as `optional=true` under `[dependencies]` while the
  existing `[dev-dependencies]` h2 entry is KEPT (h2probe dev fixtures use `h2::server` directly). Zero new
  compiled crate in the DEFAULT graph; the `proto-h2-reflect` graph adds the EXACT set pinned by BUILD-33.
  No `tonic`/`prost-build`/`protoc`.
- [ ] **H2GRPC-03** (Depends-on: H2GRPC-01 `protocol_viable`; N/A on infeasible): a new gated read door
  `Harness::inject_h2_reflect` that runs the same gate chain as `inject_proto_read` (scope → skip-method
  [reflection is a read] → destructive-URL → budget → rate) and **delegates** to `transport::h2grpc` —
  `harness.rs` holds only the call, no banned token. Recon is anonymous read-only; ✎ MINOR-6: the transport
  derives its connect target SOLELY from the gate-1-approved authority (NO redirect / alt-svc following) so
  the module body: (a) a `no_smuggle` companion clause shaped as a NEGATIVE assertion (✎RT-MINOR-I) — it
  BANS arbitrary-path / arbitrary-body / second-RPC tokens in `src/transport/h2grpc.rs` (so it passes
  trivially at the P101 stub and under Branch-B), NOT a positive "must contain ServerReflectionInfo";
  (b) `src/transport/**` ADDED to the `sec_regression` send-monopoly coverage set with its own required-file
  list; (c) the caller-scope control (✎RT-MAJOR-E) bans the bare identifier `h2grpc` across `src/**` except
  {`harness.rs`, `src/transport/**`} (catches `use …h2grpc;` / `h2grpc::` call sites, not just
  `transport::h2grpc`) — exact form finalized in P105 with the door API — each with a `test-bypass` firing
  negative control mirroring the per-module controls at `sec_regression.rs:1117-1132`.
- [ ] **H2GRPC-04** (honest reach ceiling; Depends-on: H2GRPC-01 `protocol_viable`; N/A on infeasible):
  native-h2 reflection lifts the per-endpoint runtime `schema_coverage`/reflection status
  `degraded`→`supported` ONLY for origins that actually answer native `application/grpc` over h2 AND
  reflect (a RUNTIME per-target probe — H2GRPC-01 never asserts this). grpc-web-only-proxy / reflection-off
  / transport-unreachable / ✎ MINOR-6 reflection-behind-auth (the anonymous client fails auth-gated
  reflection) stay `Degraded` by construction (never faked). ✎ MINOR-5: native-h2 and the v17
  grpc-web-text lift are the same per-endpoint axis merged by OR (supported if EITHER transport recovered
  the schema); the runtime status/evidence MUST record WHICH transport achieved the lift, so the "second
  physical egress socket" honesty delta is auditable. That delta is a locked constraint in the artifacts +
  §9.3 notes.

### Leg 2 — `.proto` / FileDescriptorSet file import (`import` Degraded→Supported for reflection-off)

- [ ] **IMPORT-01** (feature `proto-grpcweb-import = ["proto-grpcweb-reflect", "discover"]` — ✎ MINOR-3:
  reflect for `prost-reflect` + `descriptor_pool_from_files`, discover for `with_reflect_pools`/`normalize`/
  `synthesize`; zero new crate): FDS/`.pb` import — a repeatable `--grpc-descriptor <PATH.pb>` (clap
  `Vec<PathBuf>`) on the Scan subcommand reads local FileDescriptorSet file(s) and builds a cached
  `DescriptorPool` via `DescriptorPool::decode` / `add_file_descriptor_set` (reuse the proven
  `grpcweb_reflect` decode path). Zero new crate, zero codegen, zero network egress (local file read only).
- [ ] **IMPORT-02**: imported descriptors feed the adapter (populate the reflect-pool carrier via
  `with_reflect_pools` from the import source) so `normalize`/`synthesize`/the v17 BOLA oracle/the v18
  mutation family light up for **reflection-off** targets; per-endpoint `schema_coverage` lifts
  `degraded`→`supported` ONLY for services the imported pool covers; uncovered stays `degraded`.
- [ ] **IMPORT-03** (✎RT-BLOCKER-A — runtime axis primary, static row a guarded decision): the PRIMARY
  honest lift is the RUNTIME per-endpoint `schema_coverage` `degraded`→`supported` for descriptor-covered
  services (uncovered / no-descriptor stays `Degraded`) — the v17 GRPCWEB-12 axis, which `report_capability`
  (stateless) + the golden `discover_grpcweb.rs:289-309` never touch. The STATIC `import` `AdapterCapability`
  row (by name, not line — ✎MINOR-4) moves `Degraded`→`Supported` ONLY via a DELIBERATE build step:
  state-thread the imported-descriptor presence into `adapter_capability_table` (a source-diff-guarded
  `protocol/mod.rs` + `main.rs` change) AND REWRITE the golden never-Supported control to be conditional on
  descriptor presence; the new adapter state field is `#[cfg]`-gated (grpcweb.rs:89 precedent). Absent that
  rewrite the static row honestly STAYS `Degraded` and the runtime axis is authoritative. A firing control
  proves an uncovered-only import does NOT lift.
- [ ] **IMPORT-04** (✎ MINOR-2 — a FORK DECISION, not a build checkbox; the floor IMPORT-01/02/03 does NOT
  depend on it): resolve whether to ship `.proto` SOURCE-TEXT import via `protox` behind a SEPARATE
  off-by-default sub-feature (`proto-grpcweb-import-text`, +4 pure-Rust banned-clean crates — protox,
  protox-parse, miette, logos; `--grpc-proto <PATH.proto>` + `--grpc-proto-include <DIR>` →
  `protox::compile` → same pool + same lift) **OR** defer it. Two-outcome acceptance: RESOLVED = either
  shipped-and-proven, OR recorded-as-deferred with the honest cost-choice doc ("compile with `protoc`/`buf`
  first" — NEVER "no clean parser exists"; one exists, the cost is +4 crates).

### Leg 3 — Destructive-gated protobuf-body mutation/fuzzing

- [ ] **MUTATE-01** (substrate): off-by-default `proto-grpcweb-mutate = ["proto-grpcweb-reflect", "discover"]`
  (✎RT-MAJOR-C — the family reuses the discover-gated `OracleStatus` / `synthesize_frame` / `input`+
  `output_descriptor`, so reflect-only would not link; "zero new crate" holds over the reflect+discover
  baseline) with TWO realization paths (✎ MAJOR-4 — `try_set_field` REJECTS a wrong-variant Value, so it
  cannot alone produce type-confusion/truncation): (a) TYPED — `decode → try_set_field(strategy) →
  encode_to_vec → encode_text_frame → Harness::inject_proto` for strategies 1–6 (string-injection corpus,
  boundary scalars, enum-out-of-range, required-field omission, oversized[capped], mass-assignment); uses
  `try_set_field` + handles `SetFieldError` (never `.unwrap`). (b) RAW-WIRE — `proto_body_set_field`
  (`grpcweb.rs`) / hand-built frame + post-encode byte truncation for type-confusion & truncated (their
  robustness verdict lands in MUTATE-04). All sends ride the EXISTING destructive `inject_proto` door
  (gate-2 enforced ⇒ `PolicyBlocked` without `--allow-destructive`); reserved `EnumBudget` partition via
  the metered pattern; ChaCha-seeded deterministic + bounded/replayable. `no_smuggle` untouched.
- [ ] **MUTATE-02** (Oracle A — PRIMARY): schema-aware injection into typed `String`/`Bytes` fields —
  SQLi (CWE-89) via `sqli.rs` differential (error/decode-differential vs benign control AND
  reflection-excluded) and SSTI (CWE-1336/94) via `ssti.rs` arithmetic-product oracle (product in a
  decoded field, never the literal expression). ✎ MINOR-1: NoSQLi (CWE-943) is included ONLY if it ships
  its own differential oracle + discriminating benign control (operator-differential + bracket-key
  round-trip, mirroring v7 `nosqli`); otherwise CWE-943 is CUT from Oracle A (no undefined-control class).
  **Firm** only on product/differential AND reflection-exclusion AND a benign-value control that does NOT
  fire; **Tentative** on status/500 differential only; **Degraded** when reflection-off/undecodable.
- [ ] **MUTATE-03** (Oracle B — mass-assignment / field-level authz): *set* a privileged field the client
  omits (`is_admin`/`role`/`owner_id`/`tenant_id`) and witness elevated state in the decoded response vs a
  control without the field. CWE-915 / CWE-639. **Firm** iff a decoded schema-typed field proves the
  mutation took effect AND the control does not; else **Tentative**. Requires `--allow-destructive`.
- [ ] **MUTATE-04** (Oracle C — robustness/500-differential fuzz): boundary/enum/omission/oversized
  strategies vs a valid-baseline control; a `grpc-status 13`/HTTP 500 where the baseline returns `0/OK` is
  a finding. CWE-20 (CWE-248 where a stack/500 leaks). **Tentative** ceiling (a 500 is a symptom, never
  Firm from a status code alone); **Degraded** if the baseline itself errors. Discriminating control ships.
- [ ] **MUTATE-05** (honest verdict + safety; ✎RT-BLOCKER-A): mutation earns `Supported` on a RUNTIME
  per-family axis (a v17-`OracleStatus`-style verdict via `honest_status`, rendered SEPARATELY from the
  stateless STATIC `mutate` row) for descriptor-covered targets under `--allow-destructive` + a fired hit;
  applicable-but-no-hit ⇒ `NotObserved`; reflection/import-off ⇒ `Degraded`; without `--allow-destructive`
  ⇒ `PolicyBlocked` by construction. The STATIC `mutate` `AdapterCapability` row moves off `PolicyBlocked`
  ONLY via the same deliberate, golden-rewritten, state-threaded change as IMPORT-03 (else stays its honest
  ceiling; the golden `discover_grpcweb.rs:301` asserts static `mutate == PolicyBlocked`). SEC-02 redaction
  inherited (names + grpc-status + verdict + own payload/computed product only, never a decoded response
  value). Cleanup/idempotency: seeded replay, read-safe-first ordering, bounded blast radius, capped
  payloads, one-shot probe.

### Cross-cutting — Output, safety, build

- [ ] **OUT-20**: honest output — the four gRPC-Web §9.3 rows (discover/import/execute/mutate) with the
  lifted `import`/`mutate` statuses + the native-h2 reflection runtime axis + the v18 mutation finding
  classes + CWEs render across JSON/NDJSON/SARIF 2.1.0; every §9.3 status renders (never silently omitted,
  no false clean); CWE never 840; deterministic field order.
- [ ] **SEC-19**: safety spine — all three legs' network paths ride a `Harness` door (Leg 1 native-h2 via
  `inject_h2_reflect` delegating to the walled transport module; Leg 3 mutation via `inject_proto`); ✎
  BLOCKER-1 + ✎RT-MAJOR-E — the send-monopoly coverage set is EXTENDED to include `src/transport/**` (today
  it scans detect/evo/protocol only), and a caller-scope control bans the bare identifier `h2grpc` across
  `src/**` except {`harness.rs`, `src/transport/**`} (the harness door returns a NON-transport type), so the
  second physical socket is machine-enforced through the gate chain — not code-review discipline. The
  `no_smuggle` NEGATIVE companion clause + the `src/transport/**` send-monopoly extension +
  per-new-door/family `test-bypass` firing negative controls all fire; SEC-02 credential/value redaction
  (dedicated hygiene test); destructive-gate discipline; a net-free deterministic suite over every new
  stochastic path (seeded mutation, reflection recon).
- [ ] **BUILD-33**: default binary byte-unchanged — `cargo tree -e no-dev` sha `a7753795…` unchanged;
  Cargo.lock default-graph diff empty; ✎RT-MINOR-F `h2` ADDED as `optional=true` in `[dependencies]` while
  the `[dev-dependencies]` h2 entry is KEPT (default `-e no-dev` sha must still hold). ✎RT-MAJOR-D — the
  source-diff cfg-coverage guard SUITE is extended, not just nm markers: every `NON_DEFAULT_CFGS` list gains
  the EXACT normalized v18 cfg forms (incl. compound `all(...)` cfgs), `ALWAYS_COMPILED_EDITED` gains any
  always-compiled file v18 edits (harness.rs, protocol/mod.rs, detect/mod.rs, main.rs as touched), and each
  new feature gets a SEPARATE nm marker set built WITH that feature (h2-reflect/import/mutate symbols CANNOT
  go in `REFLECT_MARKERS` — its negative control builds `--features proto-grpcweb-reflect` only + asserts
  ALL present). Banned-dep membership pins (delta-over-DEFAULT convention): ✎RT-MAJOR-B `proto-h2-reflect`
  = the 9-crate union `{either, fnv, h2, itertools, prost, prost-derive, prost-reflect, prost-types,
  tokio-util}` (composes reflect + adds h2), re-derived + pinned EXACTLY — NOT the `{fnv,h2,tokio-util}`
  h2-increment; ✎RT-MAJOR-C `proto-grpcweb-mutate` adds zero over the reflect+discover baseline;
  `proto-grpcweb-import` (FDS) adds zero; `proto-grpcweb-import-text` adds `{protox, protox-parse, miette,
  logos, …}` IF the IMPORT-04 fork ships it; `PROTOBUF_BANNED` intact for non-reflect graphs; clippy 0 new.
- [ ] **BUILD-34**: musl static-PIE release builds (default + each new feature) ldd-clean; reproducible-
  hash leg CI-only (carried v4–v17 caveat); README + docs/ARCHITECTURE refreshed with the three legs +
  the native-h2 second-socket disclosure + scope/consent/RoE.

## Future Requirements (deferred beyond v18.0)

- Native-h2 for the **execute/mutation** path (v18 native-h2 is reflection-recon-only; mutation still rides
  grpc-web-text through `inject_proto`).
- Reaching a **dedicated grpc-web-only proxy** (grpcwebproxy) origin — structurally not externally
  reachable; stays `Degraded`.
- Full gRPC **client/bidi-streaming exercise** (not recon); protobuf **cleanup automation** for destructive
  mutation (v18 is operator-gated + seeded-replayable, no auto-rollback).
- `.proto`-text import (IMPORT-04) if the roadmap defers it as a cost choice.

## Out of Scope (explicit exclusions with reasoning)

- **`tonic` / `prost-build` / `protoc` / codegen** — banned second stack (hyper+aws-lc) / C toolchain;
  everything runtime-decoded via `prost-reflect`, framing hand-rolled.
- **Weakening `no_smuggle` by carving a `src/detect/**` exemption for raw h2** — rejected (Option B);
  the transport module lives outside the scanned tree instead.
- **gRPC over non-HTTP transports** / broker transports — black-box HTTP crawler only; first-class
  `Unavailable`.
- **Grey-box target instrumentation; non-Linux release engineering** — unchanged standing exclusions.

## Traceability

| REQ-ID | Phase |
|---|---|
| BUILD-33 (baseline), SEC-19 (spine) | 101 Foundation & honesty spine |
| IMPORT-01, IMPORT-02, IMPORT-03, IMPORT-04 | 102 Leg 2 import |
| MUTATE-01, MUTATE-02, MUTATE-03, MUTATE-04, MUTATE-05 | 103 Leg 3 mutation |
| H2GRPC-01 | 104 Leg 1 feasibility spike |
| H2GRPC-02, H2GRPC-03, H2GRPC-04 | 105 Leg 1 build / Branch-B |
| OUT-20, SEC-19 (final), BUILD-33 (final), BUILD-34 | 106 Output, safety, release & close |

All 17 requirements mapped to exactly one owning phase; SEC-19 + BUILD-33 span P101 (spine) → P106
(finalize) per the established spine-then-finalize pattern.
