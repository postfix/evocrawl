# Roadmap: EvoCrawl (Rust) — v18.0 gRPC completion

## Overview

**Complete the gRPC story from the v17 backlog — three legs, each earning only what it can honestly
deliver:** (1) **native-h2 gRPC server-reflection** to reach spec-compliant grpc-web (Envoy grpc_web
filter / traefik pass-through / directly-exposed h2) that v17's grpc-web-text path structurally could not;
(2) **`.proto`/FileDescriptorSet local-file import** to lift the STATIC `import` row `Degraded`→`Supported`
for reflection-off targets; (3) **destructive-gated protobuf-body mutation/fuzzing** as a real detection
family (today `mutate = PolicyBlocked`). A 4-agent intake research pass (3 external feasibility + 1
internal subsystem map, HIGH-grounded/source-verified — `.planning/research/v18-*.md`) + an adversarial
**requirements-interrogation (GO-WITH-FOLDS; 1 BLOCKER + 4 MAJOR + 6 MINOR folded)** shaped this. A
**roadmap-red-team is pending** on this drafted roadmap.

- **🟡 Leg 1 native-h2 reflection — FEASIBLE-BUT-COSTLY.** Reflection needs only single-request-then-
  half-close (not true bidi); v17's hand-rolled codec reuses byte-for-byte, only the transport wrapper
  changes (5-byte gRPC prefix). Tonic-free recipe reuses the vendored `h2 0.4` + rustls(ring) ALPN-`h2`.
  **Reach is PARTIAL and runtime-contingent** — real gain only where the origin answers native
  `application/grpc` over h2 (Envoy grpc_web filter passes native grpc through; grpc-web-only proxies hide
  it → honest `Degraded`). **Invariant cost is STRUCTURAL:** `no_smuggle` bans `h2::client`/`SendStream`
  across ALL `src/detect/**`, so the raw client MUST live outside that tree (`src/transport/h2grpc.rs`),
  reached only through a new gated harness read door — a **second physical egress socket** (disclosed, not
  hidden).
- **✅ Leg 2 import — FEASIBLE, near-zero cost.** FDS/`.pb` import is a read-from-disk shim over the
  already-proven `DescriptorPool::decode` (`grpcweb_reflect::descriptor_pool_from_files`) — zero new crate,
  zero codegen. `.proto`-text via `protox` (clean pure-Rust, +4 crates) is a FORK (sub-feature vs FDS-only).
- **✅ Leg 3 mutation — FEASIBLE, zero new crate.** `prost-reflect` `DynamicMessage` decode→`try_set_field`
  →`encode_to_vec`; sends through the EXISTING destructive `inject_proto` door; never touches native h2.

**Co-driver scope LOCK (kickoff, 2026-07-23, FORK 0): "gRPC completion — all three legs; native-h2 is
feasibility-spike-gated with an honest-Degraded fallback."** All three legs ship; native-h2 (Leg 1) begins
with a P0 feasibility spike whose typed `gate_result` splits `protocol_viable` (net-free-provable) from
`reachability` (a RUNTIME per-target observation the spike NEVER settles). On `protocol_viable = false` →
Branch-B: proven-`Degraded`, no transport code — legs 2+3 land regardless.

**Per-leg ceilings (intake + interrogator-locked; full text in REQUIREMENTS.md):** native-h2 lifts status
ONLY for origins that actually answer native `application/grpc` AND reflect; grpc-web-only-proxy /
reflection-off / reflection-behind-auth / transport-unreachable stay `Degraded` by construction. Import
lifts ONLY for descriptor-covered services. Mutation is `PolicyBlocked` without `--allow-destructive`;
`Supported` only on a fired oracle + firing negative control; SEC-02 keeps decoded field VALUES out of
evidence. Default binary byte-unchanged (sha `a7753795…`); everything behind off-by-default `proto-*`
features; **zero new crate in the DEFAULT graph** (the `proto-h2-reflect` graph gains the pinned h2 set —
a disclosed, not hidden, delta).

**Why this is tractable — the seams are shipped.**
- The reflection message codec, `DescriptorPool`/`DynamicMessage` decode, the `encode_text_frame` codec,
  the `inject_proto` destructive door + `inject_proto_read` read door, the `honest_status` §9.3 machinery,
  and the v17 BOLA oracle scaffolding all exist and are reused. Only three genuinely new pieces:
  the `src/transport/h2grpc.rs` native-h2 client (Leg 1), the FDS-import shim + row-lift (Leg 2), and the
  mutation strategy engine + oracles (Leg 3).
- **The one gated send AUTHORITY holds** — Leg 3 reuses `inject_proto`; Leg 1's second physical socket is
  reached ONLY through the new `inject_h2_reflect` gated door, machine-enforced by extending the
  `sec_regression` send-monopoly coverage to `src/transport/**` + a caller-scope control (BLOCKER-1 fold).

**Risk-first sequencing (interrogator-recommended):** the two low-risk, zero-new-crate, gracefully-
degrading legs ship FIRST (Leg 2 import P102, Leg 3 mutation P103) so the milestone banks guaranteed value
even if the high-uncertainty native-h2 leg proves infeasible. Leg 1's P0 feasibility spike (P104) gates its
build phase (P105); on infeasible, P105 is a thin proven-`Degraded` Branch-B (v16-P91 precedent). Legs 2/3
consume descriptors from v17 reflection (grpc-go) OR P102 import, so they do not depend on Leg 1.

**Independence gates:** intake research + a requirements-interrogation (GO-WITH-FOLDS) both ran and are
folded into REQUIREMENTS.md; the roadmap-red-team RAN on this drafted roadmap (RESHAPE-NEEDED, narrow —
1 BLOCKER + 4 MAJOR + 4 MINOR) and its findings are folded below (✎RT). Leg decomposition / sequencing /
spike→Branch-B / walled-transport shape verified SOUND; the reshape is the STATIC-row-lift mechanism + the
P101 gate-spine criteria.

---

## Phase details

### Phase 101 — Foundation & honesty spine

**Goal:** Land the feature scaffolds, module skeletons, and the extended safety/coverage gates for all
three legs BEFORE any capability code — establishing the byte-unchanged baseline + the machine-enforced
send-monopoly coverage the second socket (Leg 1) will need.

**Requirements:** BUILD-33 (baseline: features declared, nm cfg-coverage marker sets, banned-dep membership
pins prepared), SEC-19 (spine: `src/transport/**` added to send-monopoly coverage, `no_smuggle` companion
clause skeleton, per-family `test-bypass` controls).

**Success criteria:**
1. Off-by-default features declared: `proto-grpcweb-import = ["proto-grpcweb-reflect","discover"]`,
   `proto-grpcweb-mutate = ["proto-grpcweb-reflect","discover"]` (✎RT-MAJOR-C — needs the discover-gated
   `OracleStatus`/`synthesize_frame`/`input`+`output_descriptor`), `proto-h2-reflect` (✎RT-MINOR-F: ADD
   `h2 = {version="0.4", optional=true}` to `[dependencies]` while KEEPING the `[dev-dependencies]` h2 the
   h2probe fixtures use), and the `proto-grpcweb-import-text` sub-feature stub (resolved P102). DEFAULT
   `cargo tree -e no-dev` sha256 == `a7753795…` AND DEFAULT `Cargo.lock` diff EMPTY after declaration.
2. Module skeletons compile under their features (`src/transport/h2grpc.rs` reserved, the mutation engine
   beside `src/detect/grpcweb_oracle.rs`, the import shim in `src/protocol/`); every new nm-visible symbol
   is `#[cfg]`-gated + registered in a SEPARATE per-feature nm marker set built WITH that feature (✎RT-D —
   NOT `REFLECT_MARKERS`, whose negative control builds `--features proto-grpcweb-reflect` only + asserts
   all present); default rlib carries none. ✎RT-MAJOR-D: extend the WHOLE source-diff cfg-coverage guard
   suite — every `NON_DEFAULT_CFGS` list gains the EXACT normalized v18 cfg forms (incl. compound
   `all(...)`), and `ALWAYS_COMPILED_EDITED` gains any always-compiled file v18 touches (harness.rs,
   protocol/mod.rs, detect/mod.rs, main.rs).
3. **BLOCKER-1 spine (structural now; caller-mechanism finalized P105 — ✎RT-MAJOR-E):** `src/transport/**`
   ADDED to the `sec_regression` send-monopoly coverage set (required-file list); the `no_smuggle` companion
   clause for `src/transport/h2grpc.rs` is a NEGATIVE assertion (✎RT-MINOR-I — BANS arbitrary-path / body /
   second-RPC tokens, so it passes trivially at the stub + under Branch-B), NOT a positive must-contain; a
   caller-scope scan bans the bare identifier `h2grpc` across `src/**` except {`harness.rs`,
   `src/transport/**`} (exact shape depends on the P105 door API — the door MUST return a NON-transport
   type). Each ships a `#[cfg(test-bypass)]` firing negative control that FIRES. (Gates pass trivially now —
   no transport code — proving the guard exists before the code.)
4. Banned-dep gate extended with the deliberate per-graph membership pins (delta-over-DEFAULT), pinned
   EXACTLY as each leg lands (✎RT-MAJOR-B): `proto-h2-reflect` = the 9-crate union `{either, fnv, h2,
   itertools, prost, prost-derive, prost-reflect, prost-types, tokio-util}` (composes reflect + adds h2,
   NOT the `{fnv,h2,tokio-util}` h2-increment); `proto-grpcweb-import`(FDS)/`proto-grpcweb-mutate` add zero
   over the reflect+discover baseline.

**Constraints:** default byte-unchanged; no capability behavior yet; every gate fireable before its code.

### Phase 102 — Leg 2: `.proto`/FileDescriptorSet import (`import` Degraded→Supported)

**Goal:** Ship local descriptor import so reflection-off gRPC-Web services are schema-decoded, lifting
import honestly on the RUNTIME per-endpoint axis (the static row only via a guarded decision) — the first
guaranteed-value leg.

**Requirements:** IMPORT-01, IMPORT-02, IMPORT-03, IMPORT-04 (fork resolution).

**Success criteria:**
1. `--grpc-descriptor <PATH.pb>` (repeatable `Vec<PathBuf>`, Scan subcommand) reads local
   FileDescriptorSet file(s) → cached `DescriptorPool` via `DescriptorPool::decode`/`add_file_descriptor_set`
   (reuse `grpcweb_reflect` decode). No network egress; zero new crate; zero codegen.
2. Imported descriptors populate the adapter's reflect-pool carrier (`with_reflect_pools`) so
   `normalize`/`synthesize`/the v17 BOLA oracle/the v18 mutation family light up for reflection-off
   targets; per-endpoint `schema_coverage` lifts `degraded`→`supported` ONLY for covered services.
3. **✎RT-BLOCKER-A:** the PRIMARY lift is the RUNTIME per-endpoint `schema_coverage` `degraded`→`supported`
   for descriptor-covered services (uncovered / no-descriptor stays `Degraded`) — the v17 GRPCWEB-12 axis,
   which the stateless `report_capability` + the golden `discover_grpcweb.rs:289-309` never touch. Lifting
   the STATIC `import` row is a SEPARATE deliberate step: state-thread descriptor presence into
   `adapter_capability_table` (source-diff-guarded `protocol/mod.rs`+`main.rs`) AND REWRITE the golden
   never-Supported control to be conditional; absent that, the static row honestly STAYS `Degraded`. A
   firing control proves an uncovered-only import does NOT lift.
4. **IMPORT-04 FORK RESOLVED (typed `gate_result`/`decision`):** either `.proto`-text ships behind
   `proto-grpcweb-import-text` (protox, +4 pinned pure-Rust crates, `--grpc-proto`/`--grpc-proto-include`),
   OR recorded-as-deferred with the honest cost-choice doc (NEVER "no clean parser exists").

**Constraints:** local file read only (no egress); byte-unchanged default; import feature composes
`proto-grpcweb-reflect + discover`; membership pins updated deliberately.

### Phase 103 — Leg 3: protobuf-body mutation/fuzzing family

**Goal:** Turn `mutate = PolicyBlocked` into a real destructive-gated detection family with firing oracles
+ discriminating controls — the second guaranteed-value leg (feeds off v17 reflection OR P102 import).

**Requirements:** MUTATE-01, MUTATE-02, MUTATE-03, MUTATE-04, MUTATE-05.

**Success criteria:**
1. The mutation engine (`proto-grpcweb-mutate = ["proto-grpcweb-reflect","discover"]` — ✎RT-MAJOR-C, zero
   new crate over that baseline) realizes strategies via TWO paths — TYPED `decode → try_set_field →
   encode_to_vec → encode_text_frame → inject_proto` (strategies 1–6, handles `SetFieldError`, never
   `.unwrap`) and RAW-WIRE (`proto_body_set_field`/hand-built frame + truncation for type-confusion &
   truncated). ChaCha-seeded deterministic; reserved `EnumBudget` partition; capped payloads; all sends ride
   the EXISTING destructive `inject_proto` door (`PolicyBlocked` without `--allow-destructive`). `no_smuggle`
   untouched. ✎RT-MINOR-G: net-free oracle fixtures consume the P102 `with_reflect_pools` import carrier (or
   build an in-test `DescriptorPool`), so P103 verification never needs a live target.
2. Oracle A (schema-aware injection): SQLi (CWE-89) + SSTI (CWE-1336/94) via the reused `sqli.rs`/`ssti.rs`
   product/differential; **Firm** only on product/differential + reflection-exclusion + a benign control
   that does NOT fire. NoSQLi (CWE-943) included ONLY with its own control, else cut (MINOR-1).
3. Oracle B (mass-assignment / field-level authz, CWE-915/639): privileged-field set + decoded schema-typed
   witness vs a without-field control; **Firm** iff witnessed + control clean; else **Tentative**.
   Oracle C (robustness, CWE-20/248): boundary/enum/omission/oversized vs valid-baseline; **Tentative**
   ceiling (never Firm from a status code); **Degraded** if baseline errors. Each ships a firing control.
4. Mutation earns `Supported` on the RUNTIME per-family axis (a v17-`OracleStatus`-style verdict via
   `honest_status`, ✎RT-BLOCKER-A — SEPARATE from the stateless STATIC `mutate` row) for descriptor-covered
   targets under `--allow-destructive` + a fired hit; applicable-but-no-hit ⇒ `NotObserved`;
   reflection/import-off ⇒ `Degraded`; without `--allow-destructive` ⇒ `PolicyBlocked`. The STATIC row moves
   off `PolicyBlocked` ONLY via the same guarded, golden-rewritten change as P102 (else stays its honest
   ceiling). SEC-02 redaction (names + grpc-status + verdict + own payload/product only, never a decoded
   response value).

**Constraints:** destructive-gated + bounded + seeded-replayable; reuse v2 detect engine + one gated
Harness; SEC-02; no new egress; byte-unchanged default.

### Phase 104 — Leg 1: native-h2 reflection P0 feasibility spike (gates P105)

**Goal:** Prove the PROTOCOL mechanics net-free before any production transport code, and record the typed
verdict that gates the build phase. Mirrors the v16-P91 spike→Branch-B precedent.

**Requirements:** H2GRPC-01.

**Success criteria:**
1. A net-free fixture proves the tonic-free `h2 0.4` client performs a single-request-then-half-close
   `ServerReflectionInfo` round-trip over native `application/grpc` (ALPN-`h2`, rustls+ring) and decodes a
   `FileDescriptorProto` set with the reused v17 codec + prost-reflect, where the grpc-web-text path
   returns UNIMPLEMENTED/bidi-blocked. v1→v1alpha fallback exercised.
2. A typed `gate_result` records TWO SEPARATE fields: `protocol_viable` (net-free-provable here) and
   `reachability` = **UNSETTLED-BY-SPIKE** (a self-authored fixture cannot prove a real Envoy listener
   passes native grpc through; reachability is a RUNTIME per-target observation, deferred to H2GRPC-04).
   The spike NEVER asserts "Envoy fronts are reachable."
3. **FORK at P104-CLOSE:** `protocol_viable = true` → P105 builds the transport + door (H2GRPC-02/03/04);
   `protocol_viable = false`/too-costly → P105 is Branch-B (proven-`Degraded`, no transport code). The
   co-driver's pre-ruling (spike-gated + Branch-B fallback) means this resolves automatically — no new
   ruling needed unless the spike surfaces an unforeseen invariant cost.

**Constraints:** net-free only; NO production transport code yet; the spike proves protocol, never reach.

### Phase 105 — Leg 1: native-h2 transport build OR Branch-B

**Goal:** If P104 `protocol_viable` → ship the walled native-h2 reflection transport + gated door + honest
runtime reach lift. Else → the proven-`Degraded` Branch-B (documented, no transport code).

**Requirements:** H2GRPC-02, H2GRPC-03, H2GRPC-04 (each satisfied-as-N/A under Branch-B).

**Success criteria (VIABLE branch):**
1. `src/transport/h2grpc.rs` (behind `proto-h2-reflect`, OUTSIDE `src/detect/**`) holds the tonic-free
   native-h2 reflection client; the harness door returns a NON-transport type + the caller-scope control
   (finalized here — ✎RT-MAJOR-E: bans the bare `h2grpc` identifier across `src/**` except {`harness.rs`,
   `src/transport/**`}) proves it is reachable ONLY through the door. Zero new compiled crate in the DEFAULT
   graph; the `proto-h2-reflect` graph adds the EXACT 9-crate union `{either, fnv, h2, itertools, prost,
   prost-derive, prost-reflect, prost-types, tokio-util}` (✎RT-MAJOR-B, re-derived); `no_smuggle` stays
   green (no banned token in `src/detect/**`).
2. `Harness::inject_h2_reflect` runs the `inject_proto_read` gate chain (scope→skip-method→destructive-URL→
   budget→rate) and delegates to the transport; recon is anonymous read-only; the transport connects ONLY to
   the gate-approved authority (no redirect/alt-svc). The `no_smuggle` NEGATIVE companion clause +
   `src/transport/**` send-monopoly coverage + the caller-scope control all pass, with `test-bypass` firing
   controls.
3. Native-h2 reflection lifts per-endpoint `schema_coverage`/reflection status `degraded`→`supported` ONLY
   for origins that answer native `application/grpc` AND reflect — verified on a **net-free loopback
   native-h2 fixture** (✎RT-MINOR-H, NEVER a live Envoy); grpc-web-only-proxy / reflection-off /
   reflection-behind-auth / unreachable stay `Degraded`. The lift is OR-merged with the v17 grpc-web-text
   lift; evidence records WHICH transport achieved it (second-socket auditability).

**Success criteria (BRANCH-B branch):**
1. No transport code; the Branch-B N/A record = the P104 `gate_result` (`protocol_viable=false`) + a
   proven-`Degraded` `proto-h2-reflect` capability note citing it; H2GRPC-02/03/04 recorded
   satisfied-as-N/A (✎RT-MINOR-H). Legs 2/3 unaffected.

**Constraints:** the second physical socket is a locked-constraint honesty disclosure; anonymous read-only;
one gated send authority machine-enforced.

### Phase 106 — Honest output, safety, determinism, release & close

**Goal:** Render the lifted capability table + new finding classes honestly, re-assert the full safety
spine + determinism, verify the byte-unchanged/release legs, refresh docs, and close.

**Requirements:** OUT-20, SEC-19 (final), BUILD-33 (final), BUILD-34.

**Success criteria:**
1. The four gRPC-Web §9.3 rows (discover/import/execute/mutate) with lifted `import`/`mutate` statuses +
   the native-h2 reflection runtime axis + the v18 mutation finding classes + CWEs round-trip across
   JSON/NDJSON/SARIF 2.1.0; every status renders (no false clean, no silent omission); CWE never 840.
2. SEC-19 final: all three legs' network paths ride a Harness door; the `no_smuggle` companion clause +
   `src/transport/**` send-monopoly extension + caller-scope control + per-family `test-bypass` controls
   all FIRE; SEC-02 credential/value redaction hygiene test; a net-free deterministic suite over every new
   stochastic path (seeded mutation, reflection recon).
3. BUILD-33 final: DEFAULT `cargo tree -e no-dev` sha `a7753795…` unchanged + Cargo.lock default diff empty;
   all nm cfg-coverage marker sets + banned-dep membership pins EXACT (proto-h2-reflect = the 9-crate union
   `{either,fnv,h2,itertools,prost,prost-derive,prost-reflect,prost-types,tokio-util}`, mutate/import-FDS
   zero over reflect+discover, import-text pinned if shipped); `PROTOBUF_BANNED` intact for non-reflect
   graphs; clippy 0 new.
4. BUILD-34: musl static-PIE release builds (default + each new feature) ldd-clean (reproducible-hash leg
   CI-only, carried caveat); README + docs/ARCHITECTURE refreshed with the three legs + the native-h2
   second-socket disclosure + scope/consent/RoE.

**Constraints:** system re-read for the audit, not summaries; honest statuses only.

---

## Requirement → phase coverage

| Phase | Requirements |
|---|---|
| 101 Foundation & honesty spine | BUILD-33 (baseline), SEC-19 (spine) |
| 102 Leg 2 import | IMPORT-01, IMPORT-02, IMPORT-03, IMPORT-04 |
| 103 Leg 3 mutation | MUTATE-01, MUTATE-02, MUTATE-03, MUTATE-04, MUTATE-05 |
| 104 Leg 1 spike | H2GRPC-01 |
| 105 Leg 1 build / Branch-B | H2GRPC-02, H2GRPC-03, H2GRPC-04 |
| 106 Output, safety, release & close | OUT-20, SEC-19 (final), BUILD-33 (final), BUILD-34 |

All 17 v18.0 requirements mapped; SEC-19 + BUILD-33 span foundation (P101) → close (P106) per the
established spine-then-finalize pattern.

---

*Roadmap — v18.0 gRPC completion (2026-07-23). 17 requirements across 6 phases (101–106).
Requirements-interrogation (GO-WITH-FOLDS) + roadmap-red-team (RESHAPE-NEEDED, narrow) both RAN + folded
(✎ / ✎RT). Ready to lock.*
