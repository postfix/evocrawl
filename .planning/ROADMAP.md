# Roadmap: EvoCrawl (Rust) — v17.0 gRPC-Web descriptor lift

## Overview

**Lift the gRPC-Web adapter above its observe-only `Degraded` ceiling by recovering the protobuf message
SCHEMA and driving a real detection oracle to an honest `Supported` — nothing it cannot honestly earn.**
The real ceiling is DESCRIPTOR-OPACITY (a v10 FORK); v16's HTTP/2 transport unblocked the revisit. A
4-agent intake (2 external feasibility researchers + an internal transport/gate map + an adversarial
requirements-interrogation, HIGH-grounded, source-verified) reshaped the naive premise; a
**roadmap-red-team then ran on this drafted roadmap (code-verified at HEAD `e26779e`) and its 12 findings
(7 MAJOR + 5 MINOR) are folded below (✎)** — verdict GO-WITH-FOLDS.

- **✅ Decoder is feasible:** `prost-reflect 0.16` + `prost 0.14` — pure-Rust, no protoc/prost-build, zero
  banned-class hits, runtime `DescriptorPool::decode` → `DynamicMessage`, no codegen.
- **✅ Reflection is read-safe + hand-decodable:** `ServerReflection.ServerReflectionInfo` (v1→v1alpha),
  used half-duplex; a ~50–100-line hand-rolled fail-safe wire decoder reads its frozen envelope; extracted
  bytes ARE `FileDescriptorProto`s prost-reflect ingests.
- **🛑 Transport is LIKELY INFEASIBLE over grpc-web-text (red-team MAJOR):** `ServerReflectionInfo` is
  **bidi-streaming with no unary variant** and gRPC-Web **cannot invoke client/bidi-streaming methods** —
  spec-illegal against compliant grpc-web, working ONLY against grpc-go's permissive wrapper. A native-h2
  raw client is BANNED (`no_smuggle` scan). **FORK 1 (ratify a native-h2 client) is the PROBABLE outcome,
  decided AT P96-CLOSE.**
- **🛑 Premise failure (interrogator F1, BLOCKER):** gRPC-Web is DELIBERATELY observe-only (GRPCWEB-04
  text-asserts no adapter `synthesize`/`execute`/`inject_proto`; no `synthesize` ⇒ op-loop short-circuits;
  grpc-web POST destructive-gated) — a decode changes NOTHING observable by default, and §9.3 `Supported`
  means a *fired oracle*, not passive parsing.

**Co-driver scope LOCK (kickoff, 2026-07-23, FORK 0): "Push for detection/Supported."** v17 delivers the
FULL path to an honest `Supported`: (1) a read-safe reflection client; (2) hand-rolled reflection codec +
prost-reflect runtime decode; (3) schema-aware discovery enrichment; (4) a schema-aware detection oracle
(BOLA/IDOR over decoded fields) behind `--allow-destructive` with a firing control; (5) GRPCWEB-04
**rewritten**. **Transport resolved conservatively (architect call) to grpc-web-text through a new
read-classified gated door** (`inject_proto_read`); no native-h2 raw client, no `no_smuggle` weakening.

**Per-family ceilings (intake+red-team-locked; in REQUIREMENTS.md):** reflection-off / undecodable /
transport-unreachable stays `Degraded` **by construction** (the value is contingent on a server config we
don't control — honest degradation is first-class); the detection `Supported` requires a fired oracle + a
firing negative control (runtime per-endpoint axis; the STATIC capability rows stay `Degraded`); the
exercise path is `PolicyBlocked` without `--allow-destructive`; **decoded field VALUES never enter
evidence** (SEC-02); all egress stays through the ONE gated door (no 2nd egress, no native-h2 client).

**Off-by-default `proto-grpcweb-reflect` extends `proto-grpcweb`** — adds {prost, prost-reflect,
prost-types, prost-derive, itertools} ONLY to that graph; NOT `default`, NOT `proto-grpcweb`, NOT
`discover`. ✎ Banned-class-clean ≠ graph-neutral: the DEFAULT `cargo tree -e no-dev` sha (`a7753795…`)
**AND `Cargo.lock` diff** must stay empty after declaring the optional deps (pin any unified shared-crate
bump via `--precise`). The schema lift activates ONLY under the combo `discover,proto-grpcweb-reflect`.
**Honesty distinction (stated, not hidden):** v17 DOES add crates (prost family), but ONLY in the reflect
graph; the default binary is byte-unchanged.

**Why this is tractable — the seams are shipped; the wall is understood.**
- **The send door is extended, never forked into an UNGATED egress.** Reflection uses a new
  read-classified variant (`inject_proto_read`) of the EXISTING `inject_proto` chain (mirrors
  `inject_json_read`, verified to exist); exercise uses `inject_proto` destructive-gated as-is. No new
  client, no `te:trailers`, no native-h2 frame control. ✎ The real send-monopoly guarantee is the
  `sec_regression.rs` `src/protocol/**` scan (bans `reqwest`/`hyper`/` h2`/`TcpStream`, not
  `inject_proto`); GRPCWEB-04's observe-only text-scan is REWRITTEN, delegating direct-client prohibition
  there.
- **The oracle pattern is proven** — v2 IDOR/BOLA cross-identity + v5 relational identities; ✎ but the v2
  machinery is GET-URL-only (`ProtoBody => None`), so the grpc-web oracle is a NEW synthesize-driven one
  reusing only the v5 identity fixtures + methodology.
- **The §9.3 honesty machinery is shipped** — the 7-status `CapabilityStatus` + `honest_status` render
  verbatim; the static/runtime axis split follows the v15 precedent.
- **The decoder is proven-feasible (intake, HIGH) and fail-safe** — a decode miss can only stay
  `Degraded`, never fabricate a witness.

**Risk-first sequencing:** Phase 96 is a **feasibility spike that gates the milestone** (v16-P91
precedent), broadened per the red-team to test grpc-web-text reflection against ≥3 server surfaces + to
diff the default `Cargo.lock`. Its `gate_result` matrix forces the **FORK 1 co-driver ruling at P96-CLOSE,
before Phase 97 begins** (P97's recon client structurally assumes the transport works).

**Independence gates:** intake reshaped the milestone (FORK 0, co-driver-ratified); the roadmap-red-team
ran on this drafted roadmap (HEAD `e26779e`) and its 12 findings are folded (✎ + footer).

---

## Phase details

### Phase 96 — Feasibility spike + substrate (gates the milestone; forces FORK 1 at close)

**Goal:** Prove, net-controlled and end-to-end, the three unproven legs BEFORE any production/detection
code — and resolve `grpc-web-text-reflection-viable` vs the [FORK 1] native-h2 path with a recorded
`gate_result` matrix **at phase close**.

**Requirements (proof legs):** BUILD-31 (dep-graph + byte-unchanged + Cargo.lock + MSRV legs), GRPCWEB-06
(codec proof), GRPCWEB-07 (decode proof), GRPCWEB-05 (transport proof).

**Success criteria:**
1. `proto-grpcweb-reflect` declared; live `cargo tree --features proto-grpcweb-reflect -e no-dev` shows
   {prost, prost-reflect, prost-types, prost-derive, itertools} + NO `prost-build`/`protoc`/`tonic`/
   `aws-lc`/`*-sys`. ✎ **DEFAULT `cargo tree -e no-dev` sha256 == `a7753795…` AND the DEFAULT `Cargo.lock`
   diff is EMPTY** (before/after declaring the deps); any unified shared-crate bump is pinned via
   `--precise`. The existing `PROTOBUF_BANNED` gate on `proto-grpcweb`/`discover` still passes. ✎ MSRV of
   prost/prost-reflect checked against `rust-version = "1.90"`; if higher, documented (reflect feature
   raises MSRV; default stays 1.90) + stale `STACK.md` pins reconciled.
2. Hand-rolled `ServerReflectionResponse` decode + prost-reflect `DescriptorPool` build + `DynamicMessage`
   field read succeed end-to-end on a captured/synthesized fixture. ✎ This codec is the SEED carried into
   P97 (GRPCWEB-06), not throwaway.
3. ✎ A grpc-web-text `ServerReflectionRequest` round-trips through the new read-classified door against
   **≥3 server surfaces** {grpc-go native grpc-web reflection, Envoy grpc-web filter, grpcwebproxy/traefik}
   — explicitly testing single-frame-client-stream acceptance — yielding a real `FileDescriptorSet` per
   surface, recorded as a **per-server-type `gate_result` matrix** (not one boolean).
4. ✎ **At P96-CLOSE:** if the transport is not "viable" for ≥1 real server class, the [FORK 1] ruling
   (accept the grpc-web-text `Degraded` ceiling vs ratify a native-h2 client that revises `no_smuggle`)
   goes to the co-driver BEFORE Phase 97 starts. A typed `gate_result` records the verdict.

**Constraints:** net-free unit legs + net-controlled integration fixtures for leg 3; NO native-h2 raw
client; the co-driver is pre-briefed that FORK 1 is the probable outcome.

### Phase 97 — Reflection client + schema recovery (read-safe recon) — *gated on the P96 transport verdict*

**Goal:** Ship the production read-safe reflection recon path: fetch descriptors through the new
read-classified door, decode them, and lift discovery honesty for descriptor-covered endpoints. **Does not
begin until the P96 transport `gate_result` is "viable" for ≥1 server class (else FORK 1 precedes it).**

**Requirements:** GRPCWEB-05, GRPCWEB-06, GRPCWEB-07, GRPCWEB-08 (+ SEC-18 read-door leg).

**Success criteria:**
1. `GrpcWebAdapter::reflect_service` fetches a `FileDescriptorSet` (v1→v1alpha) through the new
   `inject_proto_read` door (gate 2 skipped, gates 1/3/4/5 kept); a gate-denied / non-reflecting / error
   response yields `None`. ✎ Ships a **recon firing control** (reflection-ON → real FDS positive;
   reflection-OFF / v1-UNIMPLEMENTED-without-v1alpha / gate-denied → `None`), separate from the P98 oracle
   control.
2. The hand-rolled reflection codec (P96 seed) + prost-reflect populate a `DescriptorPool`; `normalize`
   enriches `RecoveredOperation` with decoded method I/O field names/types for covered ops.
3. `import`/`schema_coverage` lift `Degraded`→`Supported` ONLY for descriptor-covered endpoints (runtime
   per-endpoint axis; STATIC rows stay `Degraded`); undecodable / reflection-off stay `Degraded`.
4. The read-safe reflection call works in DEFAULT read-only mode (not `PolicyBlocked`); no
   `--allow-destructive` needed for recon. ✎ Enrichment is `#[cfg(feature="proto-grpcweb-reflect")]`-gated
   and activates only under `discover,proto-grpcweb-reflect`; plain `--features discover` compiles prost
   out.

**Constraints:** read-classified door only (no state change); fail-safe decode; default byte-unchanged held.

### Phase 98 — Schema-aware exercise + detection oracle (the honest `Supported`)

**Goal:** Turn recovered schema into a real detection `Supported` via a destructive-gated exercise path +
a NEW schema-aware BOLA/IDOR oracle, and **rewrite** GRPCWEB-04 to the refined send-monopoly scope.

**Requirements:** GRPCWEB-09, GRPCWEB-10, GRPCWEB-12 (detection leg), SEC-18 (exercise + GRPCWEB-04 rewrite + decoded-PII redaction).

**Success criteria:**
1. A `synthesize` override builds a well-typed request from the recovered `MessageDescriptor` (decode → set
   field → re-encode); a production exercise path sends via the EXISTING gated `inject_proto` door,
   `PolicyBlocked` without `--allow-destructive`.
2. ✎ **REWRITE** GRPCWEB-04's observe-only source-scan: delete the `fn synthesize`/`fn execute`/
   `.inject_proto(`/`.exercise(` prohibitions; delegate direct-client prohibition to the
   `sec_regression.rs` send-monopoly scan (already covers `grpcweb.rs`, bans `reqwest`/`hyper`/` h2`/
   `TcpStream`, not `inject_proto`); keep `synthesize`-returns-None ONLY for the non-reflect build; the
   `test-bypass` firing control still FIRES on a planted direct send.
3. ✎ A NEW schema-aware BOLA/IDOR cross-identity oracle (reuses only v5 identity fixtures + methodology,
   driven through GRPCWEB-09 synthesize — NOT the GET-URL `locus_value`/`rebuild_sibling_url` machinery)
   fires ONLY on a decoded cross-tenant witness (stable schema-typed ID-field match + distinct-tenant
   data); ships a FIRING negative control (`grpc-status: PERMISSION_DENIED` / identical-data). `Supported`
   only on the fired hit. The "make `ProtoBody` an ID-bearing locus" work is budgeted.
4. ✎ **Decoded field VALUES never enter evidence** (SEC-02): evidence cites field NAMES + types +
   `grpc-status` + a boolean cross-tenant verdict; a **firing PII control** proves a planted
   secret/email in a decoded field reaches NONE of JSON/NDJSON/SARIF (leaky-oracle control = non-vacuity).
5. Honest §9.3: `PolicyBlocked` / `NotObserved` / `Degraded` / `Supported` discriminated + rendered on the
   runtime axis.

**Constraints:** destructive-gated; reuse v2 detect engine + v5 identities; no new egress; SEC-02
redaction of decoded values; no `Supported` without a fired oracle.

### Phase 99 — Correlate + discovery-loop integration + honesty hardening

**Goal:** Make `correlate` non-empty from decoded field bindings, feed the v13/v15 discovery op-loop, and
harden the full §9.3 honesty matrix (static vs runtime axis).

**Requirements:** GRPCWEB-11, GRPCWEB-12 (full matrix).

**Success criteria:**
1. `grpcweb_correlate` emits producer-consumer `EffectLink`s from decoded field bindings (response field
   of op A ↔ request field of op B); fed into the op-reveal loop (`observe_links` → `ObservedOpRevealMap`
   → `Engine::run` op-pass). ✎ Only field NAMES (never values) enter the `EffectLink`.
2. Honest provenance/evidence (closed `DiscoveryProvenance`/`DiscoveryEvidence`, NO `TraceInferred`); a
   single observation is never `Confirmed`.
3. ✎ The static-axis golden test keeps `Degraded` + its "never Supported" negative control; a separate
   runtime per-endpoint status-matrix test asserts each of `Supported`/`PolicyBlocked`/`NotObserved`/
   `Degraded` renders across JSON/NDJSON/SARIF.

**Constraints:** correlate is downstream of the P98 observation path; anti-inference type guard held; no
regression to peer adapters' correlate.

### Phase 100 — Output + final gates + release + docs

**Goal:** Serialize recovered schemas + findings honestly, pass every gate, ship the musl release, document.

**Requirements:** OUT-19, BUILD-31 (final gates), BUILD-32.

**Success criteria:**
1. Recovered schemas + grpc-web findings serialize across JSON/NDJSON/SARIF; the §9.3 capability table
   renders the static ceiling + runtime per-endpoint statuses on separate axes.
2. All gates green: default byte-unchanged (sha `a7753795…` + empty `Cargo.lock` diff); `nm` cfg-coverage
   (reflect-only symbols absent from default rlib + present under feature + negative control); cargo-tree
   banned-dep-class clean + positive membership (✎ prost PRESENT in reflect graph AND in
   `discover,proto-grpcweb-reflect`, ABSENT from `discover`; `PROTOBUF_BANNED` on proto-grpcweb/discover
   still passes); `cargo clippy` 0 new across both graphs.
3. ✎ **Determinism leg** (v14/v15 precedent): net-free, sorted method/field/`EffectLink` output; repeated
   decode+serialize byte-identical.
4. musl static-PIE release for `default` + `--features proto-grpcweb-reflect`, ldd-clean (CI leg). Docs
   updated (README feature matrix + capability notes); archaeologist refreshes `docs/` + the map at close.

**Constraints:** no scope creep; the byte-unchanged proof is the hard gate; CI-only legs flagged.

---

## Traceability (REQ-ID → phase)

| REQ-ID | Phase |
|---|---|
| BUILD-31 (dep/byte/Cargo.lock/MSRV proof legs) · GRPCWEB-05/06/07 (proof legs) | 96 |
| GRPCWEB-05, GRPCWEB-06, GRPCWEB-07, GRPCWEB-08, SEC-18 (read door) | 97 |
| GRPCWEB-09, GRPCWEB-10, GRPCWEB-12 (detection), SEC-18 (exercise + GRPCWEB-04 rewrite + decoded-PII redaction) | 98 |
| GRPCWEB-11, GRPCWEB-12 (full matrix) | 99 |
| OUT-19, BUILD-31 (final gates), BUILD-32 | 100 |

All 12 requirements mapped; the detection-Supported chain (reflection → decode → schema → exercise →
oracle) is risk-ordered behind the P96 spike + its FORK-1-at-close gate.

---

## Trajectory (post-v17 sketch)

- **Native-h2 gRPC reflection transport** — the [FORK 1] path (PROBABLE per red-team); ratifying a
  `no_smuggle`-invariant revision for a harness-owned native-h2 client. Co-driver ruling at P96-close.
- **`.proto` / FileDescriptorSet file IMPORT** — descriptor from a user-supplied file for reflection-off
  targets; candidate follow-up.
- **protobuf-body mutation / fuzzing** (behind `--allow-destructive` + cleanup) — deferred destructive family.

---

*Milestone v17.0 — gRPC-Web descriptor lift. Reshaped at intake (FORK 0, co-driver "detection/Supported").
Phases 96–100 (5). Transport resolved conservatively to grpc-web-text through the ONE gated door;
**roadmap-red-team ran (HEAD `e26779e`) + folded** (GO-WITH-FOLDS, 7 MAJOR + 5 MINOR): transport is likely
infeasible over grpc-web-text (bidi-streaming spec limit) ⇒ P96 broadened to ≥3 server surfaces + FORK 1
forced at P96-close [FORK 1]; default `Cargo.lock`-diff-empty made an explicit P96 gate; GRPCWEB-04 is a
REWRITE (delegating to the `sec_regression` scan) not a carve-out; GRPCWEB-10 reframed as a NEW
synthesize-driven oracle (v2 IDOR is GET-URL-only); decoded field-VALUE redaction + firing PII control
added (SEC-18); discover-combo activation named; static-vs-runtime status axis split; recon firing control,
determinism leg, MSRV check, P96-codec-as-seed all added. Co-driver-approved pending.*
