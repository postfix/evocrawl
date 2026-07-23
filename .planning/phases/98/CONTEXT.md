---
phase: 98
title: Schema-aware exercise + detection oracle (the honest Supported)
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [GRPCWEB-09, GRPCWEB-10, GRPCWEB-12, SEC-18]
milestone: v17.0
author: architect
responsible: architect
status: discussed
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/96/SUMMARY.md, .planning/phases/97/VERIFICATION.md]
---

# Phase 98 — Schema-aware exercise + detection oracle (the honest `Supported`)

## The milestone crux
This is where v17 earns its honest `Supported`. P97 recovers schema (recon); P98 turns it into a real
detection oracle. Per §9.3, `Supported` means a **fired oracle**, not passive parsing — so P98 must make
gRPC-Web synthesize/execute production-reachable AND build a schema-aware BOLA/IDOR oracle that fires only on
a decoded cross-tenant witness, in the production path where its inputs (recovered pools + trialB) actually
coexist (the **Command::Scan / `detect::run_scan`** path — see the design correction below).

## Grounded finding this phase must resolve (from the op-loop scout map, HEAD `1edd56a`)
**gRPC-Web is NOT wired into the op-loop synthesize/execute path today — three independent gaps:**
1. `GrpcWebAdapter` is NOT in the production op-loop adapter registry (`src/crawl.rs:1112-1116` =
   `Arc::new(vec![OpenApiAdapter::new()])` ONLY) → its `discover` never seeds `Action::Invoke` genes.
2. `GrpcWebAdapter` has NO `synthesize`/`execute` override (`src/protocol/grpcweb.rs:446-542`) → inherits the
   trait defaults (None/empty, `mod.rs:329-346`) → `realize_invoke_metered` short-circuits at
   `adapter.synthesize(&op,&bindings)?` (`src/evo/discover.rs:511`).
3. The P97-recovered `DescriptorPool`s live only on the adapter returned by `enrich_surface_reflect`, which
   `src/main.rs:485-503` DISCARDS.

## Design correction (architect ruling during execution, HEAD `1edd56a`)
The scout map located `adapter.synthesize` in the `Engine::run` op-loop, but that op-loop runs ONLY in
`Command::Crawl`, whereas the reflect pools + trialB relational identities + `inject_proto` all live in
`Command::Scan` (`detect::run_scan`) — disjoint command flows, and the Crawl op-loop has no 2nd identity, so
a cross-tenant BOLA oracle structurally CANNOT fire there. **Ruling:** the oracle lives in the Scan detect
path where its inputs coexist; `synthesize`/`execute` overrides on `GrpcWebAdapter` are invoked by that Scan
oracle (production-reachable, not dead code). The anti-stub proof is an END-TO-END test through the REAL Scan
flow, NOT `Engine::run`. Registering `GrpcWebAdapter` in the Crawl op-loop registry (crawl.rs:1113) and
relocating `RelationTrials` into the Crawl coordinator are BOTH REJECTED (no pools/2nd-identity in Crawl ⇒
test-only stub / wrong-place high blast radius). This supersedes the "Engine::run op-loop" phrasing in SC1
and the original PLAN Step 2.

**Shipping a tested-but-unwired oracle would be a stub — PROHIBITED.** P98 must make the oracle FIRE in the
real production Scan path (`detect::run_scan`), proven by an end-to-end test through that flow (recon → pool
→ synthesize → gated `inject_proto` → decode-compare → fired cross-tenant witness), not only a unit test.

## FORK 1 ruling in force (Option A)
grpc-go-class permissive targets only; no native-h2 client; all egress on the ONE gated `Harness` door
(`inject_proto`, destructive-gated). Non-grpc-go / reflection-off / undecodable stay `Degraded`/`PolicyBlocked`.

## Scope (what P98 owns)
- **GRPCWEB-09 (synthesize + destructive exercise):** implement `synthesize` on `GrpcWebAdapter` (gated
  `all(proto-grpcweb-reflect, discover)`): op_id → (service, method) → resolve the input `MessageDescriptor`
  from `self.reflect_pools` (reuse the `schema_for` pool walk) → build a well-typed `DynamicMessage` (decode
  → set field → re-encode) → grpc-web-text frame. Implement `execute`/`execute_for_discovery` to send via the
  EXISTING gated `Harness::inject_proto` (`harness.rs:636`, destructive-gated — `PolicyBlocked` without
  `--allow-destructive`). **Thread the pool-carrying adapter** from `main.rs:492` into `crawl.rs:1112`
  `EvoCtx.adapters` so it registers in the op-loop (mirrors OpenApiAdapter's stateful-adapter pattern,
  `openapi.rs:44-60,699`). Extend the door, never bypass; NO new egress.
- **GRPCWEB-10 (schema-aware BOLA/IDOR oracle):** a NEW cross-identity oracle reusing ONLY the v5
  `RelationTrials` cross-tenant methodology (`idor.rs:76-96,769-923 classify_cross_tenant`) + the
  operator-supplied 2nd identity (`main.rs:607-782 trialB`) — NOT the v2 GET-URL `locus_value`/
  `rebuild_sibling_url` machinery. Via GRPCWEB-09 synthesize a peer-identity message → gated `inject_proto`
  → decode-compare. Make `Locus::ProtoBody` ID-bearing (add a field-path locator, `candidate.rs:57`; give
  `locus_value`/`rebuild_sibling_url` a real ProtoBody arm that decodes→substitutes-ID→re-encodes,
  `idor.rs:1364-1424`). Fires ONLY on a decoded cross-tenant witness (stable schema-typed ID-field match +
  distinct-tenant data). Ships a FIRING negative control (`grpc-status: PERMISSION_DENIED` / identical-data
  endpoint the control proves the oracle does NOT fire on). `Supported` only on the fired hit.
- **SEC-18 (GRPCWEB-04 rewrite + decoded-PII redaction):** **REWRITE** `tests/discover_grpcweb.rs`'s
  observe-only source-scan — delete the `fn synthesize`/`fn execute`/`.inject_proto(`/`.exercise(`
  prohibitions; delegate the direct-client prohibition to the `sec_regression.rs` send-monopoly scan (which
  already covers `grpcweb.rs`, bans `reqwest`/`hyper`/` h2`/`TcpStream`, NOT `inject_proto`); keep the
  `synthesize`-returns-None assertion ONLY for the non-reflect build. Decoded field VALUES never enter
  evidence/logs (SEC-02): evidence cites field NAMES + types + `grpc-status` + a boolean cross-tenant
  verdict; ship a **firing PII control** — a planted secret/email in a decoded field reaches NONE of
  JSON/NDJSON/SARIF, with a leaky-oracle control proving non-vacuity.
- **GRPCWEB-12 (detection leg §9.3):** discriminate + render `PolicyBlocked` (destructive without
  `--allow-destructive`) / `NotObserved` (applicable + fired + no hit) / `Degraded` (undecodable/
  reflection-off) / `Supported` (covered + decoded + fired oracle) on the RUNTIME axis; the STATIC
  `report_capability` rows stay unchanged (`import` Degraded; `mutate` PolicyBlocked).

## Non-goals (deferred)
- `correlate` producer-consumer `EffectLink`s + discovery op-reveal loop hardening — P99 (though P98's op-loop
  wiring is the enabler P99 builds on).
- Output serialization polish, release, docs — P100.
- protobuf-body mutation/fuzzing (a separate destructive family) — deferred post-v17.
- Native-h2 / spec-compliant grpc-web reach — FORK 1 Option B, not taken.

## Verifiable bar (success criteria — the hard gate)
**SC1 (GRPCWEB-09 synthesize + execute + op-loop wiring):**
- `GrpcWebAdapter::synthesize` + `execute`/`execute_for_discovery` overrides exist (gated
  `all(proto-grpcweb-reflect,discover)`), reading `reflect_pools`, sending via `Harness::inject_proto`
  (verified: NOT a new door, NOT `inject_proto_read` — this is the destructive exercise). `PolicyBlocked`
  without `--allow-destructive` (a test proves the send is denied neutrally, no byte leaves).
- The pool-carrying `GrpcWebAdapter` is registered in the op-loop (`crawl.rs:1112` includes it under the
  reflect feature); its `discover` seeds Invoke genes; an **end-to-end test through the op-loop**
  (`Engine::run`/`realize_invokes`) shows a synthesized grpc-web message actually sent via the gated door.
- non-reflect build: `synthesize` still returns `None` (op-loop builds/sends nothing for grpc-web).

**SC2 (GRPCWEB-10 oracle fires on a real witness):**
- `Locus::ProtoBody` is ID-bearing (field-path locator added; `locus_value`/`rebuild_sibling_url` have a real
  ProtoBody arm). The oracle reuses v5 `RelationTrials`/`classify_cross_tenant` + operator trialB.
- Fires ONLY on a decoded cross-tenant witness (schema-typed ID-field match + distinct-tenant data), proven
  by a positive test; a FIRING negative control (`PERMISSION_DENIED` / identical-data) proves it does NOT
  fire on a non-vulnerable endpoint. `Supported` only on the fired hit.

**SC3 (SEC-18 GRPCWEB-04 rewrite + redaction):**
- `tests/discover_grpcweb.rs` rewritten as specified; the `test-bypass` firing control STILL FIRES on a
  planted direct send; the `sec_regression.rs` `src/protocol/**` scan + `no_smuggle` stay green.
- Value-redaction: a planted secret/email in a decoded field reaches NONE of JSON/NDJSON/SARIF; a
  leaky-oracle control proves the redaction assertion is non-vacuous.

**SC4 (GRPCWEB-12 §9.3 + invariants):**
- Runtime `PolicyBlocked`/`NotObserved`/`Degraded`/`Supported` discriminated + rendered; STATIC rows
  unchanged.
- Default binary byte-unchanged (`-e no-dev` sha `a7753795…`; Cargo.lock diff empty — no new deps; nm
  cfg-coverage extended); banned-dep + sec_regression + no_smuggle green; clippy 0 new.

## Invariants preserved (Hoare Q)
- ONE gated door: exercise egress = the EXISTING `Harness::inject_proto` (destructive-gated) ONLY;
  reflection recon stays on `inject_proto_read`. `no_smuggle` intact; NO new egress/client.
- No `Supported` without a FIRED oracle + a firing negative control. Honest degradation first-class.
- Decoded field VALUES never leave the decoder into evidence/logs (names + types + status + boolean verdict).
- Byte-unchanged default; every reflect/oracle symbol feature-gated + nm-proven absent from default.

## Acceptance
- 4 planning artifacts under `.planning/phases/98/`.
- `cargo build` green for {default, proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect};
  `cargo test --features discover,proto-grpcweb-reflect` green (X passed / 0 failed); default `cargo test` green.
- Default sha `a7753795…` unchanged; Cargo.lock diff empty; banned-dep + sec_regression + no_smuggle + nm
  cfg-coverage green; clippy 0 new.
- Oracle end-to-end op-loop test + firing negative control + value-redaction/PII control + PolicyBlocked +
  GRPCWEB-04 rewrite (test-bypass still fires) all pass.
- Committed: `feat(proto-grpcweb-reflect): phase 98 — schema-aware exercise + BOLA/IDOR oracle (the honest Supported)` (staging EXCLUDES `.smtc/memories/*`).
