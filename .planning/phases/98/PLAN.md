---
phase: 98
title: Schema-aware exercise + detection oracle — executable plan
requirements: [GRPCWEB-09, GRPCWEB-10, GRPCWEB-12, SEC-18]
author: architect
responsible: architect
status: planned
---

# Phase 98 — executable PLAN (grounded against HEAD `1edd56a` via the op-loop scout map)

## Grounded seams (all file:line from the scout; engineer refines against HEAD)
- **Op-loop entry + synthesize short-circuit:** `Engine::run` (`src/evo/mod.rs:350`) → `DefaultExecutor::
  realize_invokes` (`src/evo/default_executor.rs:626-680`, looks up adapter by capability_id in the registered
  set, `continue` if absent) → `realize_invoke_metered` (`src/evo/discover.rs:484-517`) calls
  `adapter.synthesize(&op,&bindings)?` (SHORT-CIRCUIT on None @ **discover.rs:511**) then
  `execute_for_discovery` (metered door).
- **Production adapter registry:** `src/crawl.rs:1112-1116` = `Arc::new(vec![OpenApiAdapter::new()])` ONLY;
  stored into `EvoCtx.adapters` (field `crawl.rs:445-446`); per-page `register_adapter` loop `crawl.rs:610-612`;
  `adapter.discover`→`seed_op_genes` `crawl.rs:636-639`.
- **Discarded pool-carrying adapter:** `src/main.rs:485-503` — the `#[cfg(feature="proto-grpcweb-reflect")]`
  block calls `GrpcWebAdapter::enrich_surface_reflect(&mut attack_surface,&reflect_harness).await` as a bare
  statement; the returned `Self` (holding recovered `DescriptorPool`s in `reflect_pools`) is dropped. CAPTURE it.
- **State-carrying seam already built (P97):** `reflect_pools: Vec<ReflectedService>` (`grpcweb.rs:75-77`),
  `with_reflect_pools` (288), `enrich_surface_reflect` (399-429), `schema_for` (439-443). Stateful-adapter
  precedent: `OpenApiAdapter` holds `schemas: Mutex<HashMap<…>>` (`openapi.rs:44-47`) + `synthesize` override
  (699) building a real body (`openapi_synthesize` 839).
- **Gated exercise door:** `Harness::inject_proto` (`harness.rs:635-655`, destructive-gated: scope→method→
  destructive→budget→rate→sole send; builds `Locus::ProtoBody`). This is what `execute` calls. (Reflection
  recon stays on `inject_proto_read` @668.)
- **Locus::ProtoBody:** `src/detect/candidate.rs:56-60` `{base, content_type, headers}` (gated
  any(proto-soap,proto-grpcweb)); `key()`→`pb:{content_type}` (78) — NO field path (unlike JsonBody's `path:
  Vec<String>` → `j:{path.join('.')}` @72). `locus_value`(`idor.rs:1364-1384`) + `rebuild_sibling_url`
  (1386-1424) both match `ProtoBody => None` (1382,1422) — currently non-ID-bearing.
- **v5 oracle to reuse (NOT v2 URL rebuild):** `RelationTrial`/`RelationTrials` (`idor.rs:76-96`),
  `classify_cross_tenant` (`idor.rs:769-923` — trialB reads owner's tenant-A object, ctrlB2 subtracts
  personalization, fires on decoded cross-tenant witness + enforcement-witness + boundary). 2nd identity from
  operator trialB: `build_scan_identity("trialB",…)` (`main.rs:607-615`) → `RelationTrials{cross_tenant:…}`
  (778-782) → `IdorDetector::new(...).configure_relations(...)` (806-808).

## Build sequence

### Step 1 — GrpcWebAdapter `synthesize` + `execute` overrides (GRPCWEB-09, gated all(proto-grpcweb-reflect,discover))
- Add `synthesize(&self, op, bindings) -> Option<ExecutableMessage>` (match the trait sig in `mod.rs:329`):
  parse op_id → (service, method); walk `self.reflect_pools` (reuse `schema_for`'s lookup) for the method's
  INPUT `MessageDescriptor`; build a `DynamicMessage` (decode a base template → set the ID field per
  `bindings` → re-encode), wrap in the grpc-web-text frame (`encode_text_frame`). `None` if no descriptor
  covers the op (non-reflect build ⇒ always `None`, keeping the observe-only ceiling honest).
- Add `execute`/`execute_for_discovery` overrides: send the synthesized body via
  `harness.inject_proto(identity, endpoint, "application/grpc-web-text", &[("x-grpc-web","1")], &body)`
  (destructive-gated). Normalize the response via existing `normalize_response`/`decode_message`. A gate-denied
  (`PolicyBlocked`) / failed send ⇒ neutral empty (no fabricated observation).

### Step 2 — [REVISED by architect ruling] wire synthesize/execute into the Scan oracle path
**Original Step 2 (thread the pool-adapter into the Crawl op-loop registry crawl.rs:1112) is CANCELLED.**
The `Engine::run` op-loop runs only in `Command::Crawl`, which has NO reflect pools and NO 2nd identity;
the reflect pools + trialB + `inject_proto` all coexist in `Command::Scan` (`detect::run_scan`). So:
- Capture the discarded return in `main.rs:485-503`:
  `let grpcweb_reflect_adapter = GrpcWebAdapter::enrich_surface_reflect(&mut attack_surface,&reflect_harness).await;`
  (holds the recovered `reflect_pools`), gated `#[cfg(feature="proto-grpcweb-reflect")]`.
- Hand that pool-carrying adapter + the trialB `RelationTrials` (already built in `main.rs:607-782`) to the
  Scan oracle detector (Step 4). This is a LOCAL wiring inside the Scan command — no cross-command thread,
  no Crawl op-loop registration, no `RelationTrials` relocation. `synthesize`/`execute` (Step 1) are invoked
  by the Scan oracle ⇒ production-reachable, not dead code.
- Keep everything `proto-grpcweb-reflect`-gated so `default` + `--features discover` (no reflect) are
  byte-unchanged.

### Step 3 — make `Locus::ProtoBody` ID-bearing (GRPCWEB-10)
- Add a field-path/locator to `Locus::ProtoBody` (`candidate.rs:57`) — e.g. `field_path: Vec<String>` (or a
  proto field number path) — gated to the existing feature set; update `key()` to encode it (mirror JsonBody's
  `j:{path}`). Update ALL `Locus::ProtoBody { .. }` construction + match sites (grep them; `harness.rs:647`,
  `inject_proto*`, etc.) — a new field is a breaking match; use `lsp references`/grep to hit every site.
- Give `locus_value` (`idor.rs:1364-1384`) + `rebuild_sibling_url` (1386-1424) a real `ProtoBody` arm:
  decode the proto body against the recovered descriptor → read/substitute the ID field at `field_path` →
  re-encode. Keep it gated; non-reflect build keeps `ProtoBody => None`.

### Step 4 — the schema-aware BOLA/IDOR oracle (GRPCWEB-10)
- Build a NEW cross-identity oracle path that reuses `RelationTrials`/`classify_cross_tenant`
  (`idor.rs:769-923`) + operator trialB (`main.rs:607-782`): via GRPCWEB-09 `synthesize` a peer-identity
  message (trialB identity, cross-tenant ID) → gated `inject_proto` → `decode_message` the response →
  compare. FIRE only on a decoded cross-tenant witness (stable schema-typed ID-field match + distinct-tenant
  data + enforcement-witness). Ship a FIRING negative control (`grpc-status: PERMISSION_DENIED` /
  identical-data endpoint that the control proves does NOT fire). Mark the runtime endpoint `Supported` ONLY
  on the fired hit; applicable-but-no-hit ⇒ `NotObserved`.

### Step 5 — GRPCWEB-04 REWRITE + SEC-02 redaction (SEC-18)
- REWRITE `tests/discover_grpcweb.rs`: delete the `fn synthesize`/`fn execute`/`.inject_proto(`/`.exercise(`
  prohibitions; assert the direct-client prohibition is covered by the `sec_regression.rs` send-monopoly scan
  (grpcweb.rs bans reqwest/hyper/h2/TcpStream, NOT inject_proto); keep `synthesize`-returns-None assertion
  ONLY for the non-reflect (`--features discover` without reflect) build. Confirm the `test-bypass` firing
  control still FIRES on a planted direct send.
- SEC-02 redaction: evidence/`RecoveredOperation`/logs cite field NAMES + types + `grpc-status` + a boolean
  cross-tenant verdict ONLY — decoded field VALUES never enter. Firing PII control: a planted secret/email in
  a decoded field reaches NONE of JSON/NDJSON/SARIF; a leaky-oracle control proves non-vacuity.

### Step 6 — §9.3 statuses (GRPCWEB-12) + tests + gates + commit
- Discriminate + render runtime `PolicyBlocked`/`NotObserved`/`Degraded`/`Supported`; STATIC rows unchanged
  (golden test still asserts static `import`=Degraded, `mutate`=PolicyBlocked).
- Tests (net-free/net-controlled, gated except cfg/gate legs): op-loop end-to-end (synthesized grpc-web
  message sent via gated door through `Engine::run`/`realize_invokes`); PolicyBlocked-without-destructive;
  oracle positive + firing negative control; ProtoBody ID-bearing round-trip; value-redaction + PII control;
  GRPCWEB-04 rewrite + test-bypass fires; extend nm cfg-coverage for new symbols.
- Gates: `cargo tree -e no-dev|sha256sum`==`a7753795…`; `git diff Cargo.lock` empty; builds {default,
  proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect}; `cargo test --features
  discover,proto-grpcweb-reflect`; default `cargo test`; `bash scripts/banned-dep-gate.sh`; sec_regression +
  no_smuggle; clippy 0 new.
- Author SUMMARY.md (gate evidence + `gate_result` — the oracle FIRES end-to-end, the honest Supported) +
  VERIFICATION inputs. Commit `feat(proto-grpcweb-reflect): phase 98 — schema-aware exercise + BOLA/IDOR
  oracle (the honest Supported)`, `git add -A` EXCEPT `.smtc/memories/*`.

## Anti-stub guard (non-negotiable — this phase's defining risk)
The oracle MUST fire in the PRODUCTION op-loop, not only in a unit test. The end-to-end test through
`Engine::run`/`realize_invokes` (Step 6) is the proof the wiring (Step 2) actually carries a synthesized
grpc-web message to the gated door. A `synthesize`/oracle that passes a unit test but is unreachable from the
op-loop (adapter not registered, pool not threaded) is a STUB and fails this phase. All egress stays on
`Harness::inject_proto` (the ONE gated door); everything feature-gated ⇒ default byte-unchanged.
