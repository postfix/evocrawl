---
phase: 98
title: Schema-aware exercise + BOLA/IDOR oracle (the honest Supported) [FORK 1 = Option A]
requirements: [GRPCWEB-09, GRPCWEB-10, GRPCWEB-12, SEC-18]
status: complete
verdict: passed
---

# Phase 98 — SUMMARY

The milestone crux: turn the P97 reflection-recovered schema into a REAL detection `Supported` via a
destructive-gated exercise path + a schema-aware cross-tenant BOLA/IDOR oracle that FIRES in a
production path — proven end-to-end, not a unit-test-only stub.

## Design correction (architect-ratified mid-phase)

The PLAN's "wire into the op-loop (`Engine::run`/`realize_invokes`)" framing collided with codebase
reality: the evo op-loop runs ONLY in `Command::Crawl` (`crawl.rs::run_esm`), which has NEITHER the
P97 reflection pools NOR a 2nd identity; both the recovered `DescriptorPool`s and the operator
`trialB` identity live ONLY in `Command::Scan` (`detect::run_scan` path), which never reaches
`Engine::run`. Registering the adapter in the Crawl op-loop registry would have been a test-only
mechanism (a stub). **Ruling (recorded):** the oracle is a `Command::Scan`-path detector reusing the
SAME `synthesize`/`inject_proto` + `RelationTrials.cross_tenant`; the anti-stub proof is an
end-to-end test through the REAL Scan production entry (`grpcweb_oracle::run`, invoked by
`main.rs`) with a net-controlled grpc-go reflection fixture + `trialB`. PLAN Step 2 (thread into
`crawl.rs:1113`) is CANCELLED and REPLACED by the local Scan-arm wiring below.

## What shipped (all gated ⇒ default byte-unchanged)

- **GRPCWEB-09 `synthesize` + `execute` (gated `all(proto-grpcweb-reflect, discover)`)** —
  `src/protocol/grpcweb.rs`. `synthesize` resolves `(service, method, endpoint)` for a recovered op
  (`grpcweb_op_parts`), looks up the INPUT `MessageDescriptor` from `self.reflect_pools`
  (`input_descriptor`), builds a well-typed `DynamicMessage` (fresh msg → `set_field` per binding via
  `value_for_kind` → `encode_to_vec`), and wraps it in the `-text` frame (`synthesize_frame` — the ONE
  message builder, reused by the oracle). `None` when no pool covers the op (⇒ non-reflect build has
  no override ⇒ trait-default `None`, observe-only ceiling honest). `execute` sends the synthesized
  body through the EXISTING gated destructive door `Harness::inject_proto` (`x-grpc-web`,
  destructive-gated — `PolicyBlocked` without `--allow-destructive`, NOT `inject_proto_read`); a
  gate-denied/failed send ⇒ EMPTY (neutral). No new client, no 2nd egress.
- **GRPCWEB-10 `Locus::ProtoBody` is ID-bearing** — `src/detect/candidate.rs`: added
  `field_path: Vec<u32>` (proto field-NUMBER path) to the variant + `key()`; every construction site
  updated (`harness.rs` ×3 doors: `field_path: Vec::new()`). `src/detect/idor.rs`: `locus_value` /
  `rebuild_sibling_url` gained a real `ProtoBody` arm (reflect build: read/substitute the ID field via
  the descriptor-free raw-wire `GrpcWebAdapter::proto_body_read_field` / `proto_body_set_field`;
  non-reflect keeps `None`). The v2 GET-URL machinery is method-gated GET-only, so POST ProtoBody
  candidates never reach it — the arm is exercised by a direct round-trip test.
- **GRPCWEB-10 the cross-tenant BOLA/IDOR oracle** — NEW `src/detect/grpcweb_oracle.rs` (gated
  `all(proto-grpcweb-reflect, discover)`). Reuses ONLY the v5 methodology (`RelationTrials.cross_tenant`
  = `trialB` + `ctrlB2`, mirroring `classify_cross_tenant`) + `synthesize` + the gated `inject_proto`
  door — NOT the v2 URL machinery. Per covered endpoint: pick a schema-typed ID field
  (`pick_id_field`) → synthesize a peer-identity message over a bounded id window → send under owner /
  `trialB` / `ctrlB2` → decode each response against the OUTPUT descriptor → FIRE only on a decoded
  cross-tenant witness (owner OK + trialB OK + schema-typed ID-field match + byte-identical
  distinct-tenant data + `ctrlB2` subtraction). `PERMISSION_DENIED` / identical-across-all-tenants ⇒
  no fire (the firing negative controls). Emits a `security_boundary_violation_validated` (High/Firm)
  or `suspicious_access_differential` (Medium/Tentative when `ctrlB2` absent) `Finding` (CWE-639).
- **GRPCWEB-09/10 wiring (REPLACES PLAN Step 2)** — `src/main.rs` `Command::Scan`: CAPTURE the
  pool-carrying adapter `enrich_surface_reflect` returns (P97 discarded it); invoke
  `grpcweb_oracle::run(&adapter, &surface, &relations, &owner_harness)` before `relations` is
  consumed; fold the fired findings into the report after `run_scan`. Gated ⇒ default + non-reflect
  output unchanged.
- **GRPCWEB-12 §9.3 runtime statuses** — `OracleStatus::{PolicyBlocked, NotObserved, Degraded,
  Supported}` discriminated per endpoint (returned + logged; `Supported` = a fired oracle = a
  `Finding` in the report). STATIC `report_capability` rows unchanged (`import` Degraded, `mutate`
  PolicyBlocked) + the static `discovery_coverage_table` `synthesize`=Degraded golden test still
  passes (the observe-only ceiling for uncovered services is honest; only the runtime axis moves).
- **SEC-18 GRPCWEB-04 REWRITE + decoded-value redaction** — `tests/discover_grpcweb.rs`: deleted the
  now-false source-scan prohibitions (`fn synthesize`/`fn execute`/`.inject_proto(` DO exist under
  reflect); the direct-client prohibition is delegated to the `sec_regression.rs` send-monopoly scan
  (whose `test-bypass` firing control still fires); kept the synthesize-returns-None assertion for the
  no-covering-descriptor case (non-reflect ceiling). **SEC-02:** decoded response field VALUES are read
  TRANSIENTLY for the comparison and NEVER stored — findings cite field NAMES + protobuf TYPE labels +
  `grpc-status` + a boolean verdict only. A planted secret in the decoded response reaches NONE of the
  serialized findings; a leaky-oracle control proves the redaction assertion is non-vacuous.

## Anti-stub proof (the key deliverable)

`tests/grpcweb_oracle.rs::oracle_fires_end_to_end_through_scan_path` drives the REAL production Scan
flow against a net-controlled in-process grpc-go permissive fixture: reflection recon
(`enrich_surface_reflect`) → recovered `DescriptorPool` (schema_coverage lifted degraded→supported) →
`synthesize` a peer-identity message from the INPUT descriptor → send under owner + `trialB` +
`ctrlB2` via the gated `Harness::inject_proto` door → decode-compare → FIRES on a decoded cross-tenant
witness → runtime `Supported` + one `security_boundary_violation_validated` Finding. A synthesized
grpc-web message really leaves via the gated door in a production path — not a unit-test-only mechanism.

## Gate evidence

```yaml
gate_result:
  phase: 98
  verdict: passed
  anti_stub_end_to_end_test: "tests/grpcweb_oracle.rs::oracle_fires_end_to_end_through_scan_path — PASS (oracle fires end-to-end through the Scan production entry via the gated inject_proto door)"
  default_cargo_tree_sha256: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (== pinned HEAD; unchanged)"
  cargo_lock_diff: empty
  builds_green: [default, proto-grpcweb-reflect, discover, "discover,proto-grpcweb-reflect", proto-soap, proto-grpcweb]
  cargo_test_discover_proto_grpcweb_reflect: "653 passed / 0 failed"
  cargo_test_default: "388 passed / 0 failed"
  banned_dep_gate: "exit 0 (PASS; detector fires on *-sys/aws-lc/native-tls, clean on graph)"
  sec_regression: "14 passed / 0 failed"
  sec_regression_test_bypass_firing: "FIRES (5 send-monopoly controls fail under --features test-bypass, incl. protocol_send_monopoly_no_direct_reqwest_in_protocol — non-vacuity proven)"
  no_smuggle: "1 passed / 0 failed"
  nm_cfg_coverage: "grpcweb_reflect_cfg_coverage 5/5 (proto_body_read_field/proto_body_set_field markers added; absent from default, present in reflect rlib); h2probe 5/5; race 4/4"
  clippy_new_warnings: 0
  key_tests:
    - "oracle_fires_end_to_end_through_scan_path (Supported + Finding) — PASS"
    - "oracle_firing_negative_control_permission_denied (no fire) — PASS"
    - "oracle_policyblocked_without_destructive (gate deny, no byte leaves) — PASS"
    - "oracle_decoded_value_never_enters_findings + leaky non-vacuity control — PASS"
    - "classify_{fires_on_cross_tenant_witness,does_not_fire_on_permission_denied,suppresses_globally_shared,does_not_fire_on_distinct_data} — PASS"
    - "protobody_is_id_bearing_round_trip (idor.rs) — PASS"
    - "grpcweb_synthesize_none_without_covering_descriptor (GRPCWEB-04 rewrite) — PASS"
    - "grpcweb_discovery_coverage_row_renders_degraded (STATIC rows unchanged) — PASS"
  invariants:
    - "ONE gated door: exercise egress = existing Harness::inject_proto (destructive-gated); reflection recon stays on inject_proto_read; no new client/egress"
    - "no Supported without a fired oracle + firing negative control; applicable+no-hit ⇒ NotObserved"
    - "SEC-02: decoded field VALUES never enter findings/logs/output (names+types+grpc-status+boolean verdict only)"
    - "default binary byte-unchanged (sha == a7753795…, Cargo.lock diff empty, nm cfg-coverage extended); everything reflect/oracle-gated"
```

## Non-goals honored

`correlate` producer-consumer EffectLinks + op-reveal loop hardening (P99); output serialization
polish / full per-endpoint status rows in JSON/NDJSON/SARIF (P100); protobuf field fuzzing; native-h2.
