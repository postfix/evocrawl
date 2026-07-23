---
author: security-engineer
responsible: security-engineer
milestone: v17.0
phase: v17.0-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/96..100/SUMMARY.md
  - .planning/SECURITY-REVIEW-v16.md
---

# Security Review: EvoCrawl v17.0 — gRPC-Web server-reflection descriptor lift

**Verdict: PASSED** — no Critical/High/Medium/Low findings. 3 Informational (an
`inject_proto_read` door-body no-new-egress scan-parity gap; the reflection-recon POST-body
read-classification as an intentional RoE-visible read path; the carried CI-only musl static-link
leg), all non-blocking. Reviewed at HEAD `d898cf3`.

> **Provenance note.** This review was performed by an **independent security-engineer subagent
> (`V17SecurityReview`)** that did NOT build v17.0, against the real code at HEAD `d898cf3` plus a
> fresh security test battery reproduced locally — an actual second-pair-of-eyes pass. Grading is at
> **HIGH confidence (cargo-verified)**: every load-bearing claim rests on source I read plus
> test/gate/sha evidence I reproduced, cited inline. `cargo` is authoritative; no claim rests on the
> phase SUMMARYs.

## Scope

v17.0 (phases 96–100) adds an **off-by-default `proto-grpcweb-reflect`** feature that lifts the
gRPC-Web adapter above its observe-only `Degraded` ceiling by recovering a service SCHEMA at runtime
via **gRPC server reflection** — a hand-rolled, panic-free protobuf wire decoder feeding a
`prost-reflect` `DescriptorPool` (NO codegen). The default binary is byte-unchanged (keystone sha
`a7753795…`, reproduced below). Reviewed surface:

- **Hand-rolled protobuf codec** (`src/protocol/grpcweb_reflect.rs`): the bounds-checked
  `read_varint`/`read_len_payload`/`skip_field`/`read_tag` primitives and the
  `decode_server_reflection_response` / `decode_file_descriptor_response` / `decode_*` walk that
  ingest ATTACKER-CONTROLLED reflection-response bytes; `descriptor_pool_from_files` /
  `decode_message` (the `prost-reflect` runtime ingest of attacker-supplied descriptors);
  `method_io_schema` / `kind_label` (SEC-02 value-free schema derivation).
- **The NEW read-classified door** (`src/detect/harness.rs`): `inject_proto_read` — a
  gate-2-skipped (method), gates-1/3/4/5-kept read door mirroring `inject_json_read`.
- **The gRPC-Web adapter** (`src/protocol/grpcweb.rs`): `reflect_service` / `enrich_surface_reflect`
  (read-safe recon), `synthesize_frame` / `synthesize` / `execute` (schema-aware message build +
  destructive exercise through the EXISTING gated `inject_proto`), `correlate` /
  `grpcweb_correlate_reflect` / `decoded_present_output_names` (names-only EffectLinks).
- **The cross-tenant BOLA/IDOR oracle** (`src/detect/grpcweb_oracle.rs`): `run` / `scan_endpoint` /
  `probe` / `classify` (`Command::Scan` path; SEC-02 value redaction).
- **`Locus::ProtoBody` made ID-bearing** (`src/detect/candidate.rs` + `src/detect/idor.rs`):
  `field_path` locator + `proto_body_read_field` / `proto_body_set_field`.
- **Render honesty**: `§9.3` runtime-status axis in `src/report.rs` + `src/detect/sarif.rs`;
  `GrpcWebEndpoint` / `RecoveredOperation.inferred_schema` serialization.
- **Supply-chain / byte-unchanged-default** integrity of the reflect graph.

## Methodology & grounding tier

Read the discipline (`skill://anvil-security-review`, the noninterference/taint lens), the v16
baseline, and the whole new surface at HEAD. Enumerated the v17 trust boundaries — a NEW
untrusted-input parser (hand-rolled protobuf wire + `prost-reflect` descriptor ingest of
attacker-controlled reflection responses); a NEW gated read door; the schema-aware synthesis/exercise
path; the cross-tenant oracle that reads decoded VALUES transiently; the render/serialization paths —
and traced each source→sink for a missing sanitizer, a panic on hostile input, a value leak, or an
ungated/unmetered bypass. **Grounding tier: HIGH (cargo-verified)** — reproduced the load-bearing
evidence at HEAD `d898cf3`: the five v17 reflect/oracle test files (31/0), the send-monopoly firing
controls under `test-bypass`, the reflect banned-dep clause + firing controls, the `nm` cfg-coverage
gate, the `h2desync_no_smuggle` build-time invariant, and the keystone sha. No load-bearing claim is
grep-only.

## Findings

**No Critical, High, Medium, or Low findings.** The `proto-grpcweb-reflect` feature adds an honest
runtime schema lift whose every egress routes through the SAME single gated chokepoint
(`inject_proto_read` read-classified / `inject_proto` destructive-gated), whose hand-rolled decoder is
bounds-checked and panic-free with a fail-safe `None` on any hostile input, whose decoded field
VALUES never reach any finding/log/output (names + types + grpc-status + boolean verdict only), whose
oracle exercise is `PolicyBlocked` without `--allow-destructive`, and whose default binary is
byte-unchanged. Three Informational items, all non-blocking, are recorded below.

### Security invariants — all upheld (evidence at HEAD d898cf3)

1. **Untrusted-input parsing is panic-free / bounds-checked / fail-safe (GRPCWEB-06/07) — UPHELD.**
   The hand-rolled wire decoder ingests attacker-controlled reflection-response bytes with NO panicky
   construct: `read_varint` reads via `*buf.get(*pos)?` (never index-panics), caps at 10 bytes
   (`if shift >= 64 { return None }`, `grpcweb_reflect.rs:148-150`) so no shift overflow and no
   unbounded loop; `read_len_payload` uses `start.checked_add(len)?` + an `end > buf.len()`
   bounds-check (`:166-169`) so a hostile declared length can neither over-read nor over-allocate (the
   payload is capped by the ACTUAL buffer, never the declared length — no unbounded alloc);
   `skip_field` `checked_add`s the fixed-32/64 widths and rejects group wire-types 3/4 (`:177-207`).
   Every `decode_*` fn is a `?`-propagating field walk with no `unwrap`/`expect`/slice-index/`[..]`
   on hostile bytes; each match arm advances `*pos` by ≥1 (a tag varint is ≥1 byte), so the
   `while pos < bytes.len()` loops make monotone progress (no infinite loop). Any malformed field ⇒
   `None` — never a panic, never a partial-fabricated descriptor (`:224-248`). The `prost-reflect`
   ingest is equally fail-safe: `DescriptorPool::decode(...).ok()` (`:335`) and
   `DynamicMessage::decode(...).ok()` (`:347`) convert any decode error to `None` (fail-safe
   `Degraded`, never a crash or fabricated witness); an empty file set short-circuits to `None`
   (`:327-329`). **Reproduced:** `grpcweb_reflect_transport` 6/0 (the wire-decode → pool → resolve
   round-trip + the truncated/hostile-input `None` legs); `grpcweb_reflect_recon` 11/0.

2. **Single send chokepoint preserved — the send-monopoly (ENGINE-02 / REVIEW-03 / SEC-18 #1) —
   UPHELD.** `grpcweb_reflect.rs` and `grpcweb_oracle.rs` contain ZERO direct egress; the ONLY
   `reqwest` token anywhere in the v17 protocol surface is the pre-existing
   `#[cfg(feature="test-bypass")] _bypass_direct_send` control in `grpcweb.rs:801-804`. The NEW read
   door `inject_proto_read` delegates in a single tail call to the private `inject_as_gated`
   (`harness.rs:695`); the oracle `probe` egresses ONLY via `harness.inject_proto` (the existing
   destructive door, `grpcweb_oracle.rs:214-216`); the reflect recon egresses ONLY via
   `inject_proto_read` (`grpcweb.rs` `reflect_service`). NO native-h2 / `hyper` / `TcpStream` /
   second `reqwest::Client` is added (FORK 1 = Option A: grpc-go-class only, no native-h2 client). The
   recursive `src/detect/**` and `src/protocol/**` send-monopoly scans WALK the new files (a real
   egress token in either would fail the scan). **Reproduced:** clean without bypass
   (`sec_regression` 14/0 under `discover,proto-grpcweb-reflect`); under `test-bypass` the scans FIRE
   as designed (7 failed) — `review03_send_monopoly_no_direct_reqwest_in_detect` and
   `protocol_send_monopoly_no_direct_reqwest_in_protocol` both fire (not vacuous);
   `h2desync_no_smuggle` 1/0 (no smuggling prefix / raw framing in `detect::`).

3. **Read-door correctly skips ONLY gate 2, keeps scope/destructive-URL/budget/rate + the sole send
   (GRPCWEB-05) — UPHELD.** `inject_proto_read` calls `inject_as_gated(identity, &candidate, body,
   false, None)` (`harness.rs:695`); the shared gate chain applies gate 1 scope (`:469-471`), gate 2
   method ONLY `if enforce_method_gate` (`:476-483` — skipped here, exactly as `inject_json_read`
   at `:592-594`), gate 3 destructive-URL (`:486-488`), gate 4 budget, gate 5 rate, then the sole
   `identity.auth_ctx.send()`. A `ServerReflectionRequest` (`list_services` / `file_containing_symbol`)
   is a READ the protocol overloads onto a POST body, so `allow_destructive` is correctly NOT required
   to recon — but an out-of-scope or destructive-blocklisted target is still denied before any send,
   and no state-changing request can slip through (no non-idempotent semantics are exercised on this
   door; the destructive exercise uses the SEPARATE gate-2-enforced `inject_proto`). **Reproduced:**
   `grpcweb_reflect_recon` asserts recon succeeds WITHOUT `allow_destructive` (`:471-474`) yet the
   oracle exercise is `PolicyBlocked` without it (invariant 4).

4. **SEC-02 decoded-VALUE redaction — UPHELD (with a dedicated firing leak test).** Decoded
   `DynamicMessage` field VALUES are read TRANSIENTLY for the cross-tenant comparison and NEVER
   stored. The oracle `Finding` (`grpcweb_oracle.rs:353-372`) carries only field NAME (`param`,
   `evidence`'s `id_field`), the two identity LABELS, `grpc-status=0`, and a boolean `cross-tenant=true`
   verdict; `payload: String::new()`, `request` is our OWN synthesized frame. `read_field_string`
   (`:265-279`) and the `Probe.body`/`id_echo` fields (`:50-65`) are transient (dropped with the
   struct). Schema derivation `method_io_schema` (`grpcweb_reflect.rs:364-387`) never touches a
   message body — names + TYPE labels only. `correlate` / `grpcweb_correlate_reflect`
   (`grpcweb.rs:849-908`) emit `EffectLink`s whose `identifier` is a shared field NAME only;
   `decoded_present_output_names` (`:916-930`) reads decoded fields ONLY to test presence
   (`dm.has_field(f)`) and returns field NAMES. `GrpcWebEndpoint` (`surface.rs:296-310`) and
   `RecoveredOperation.inferred_schema: Option<String>` (`protocol/mod.rs:234`) — the only things
   `report.rs`/`sarif.rs` serialize — carry no value fields. **Reproduced:**
   `grpcweb_oracle::oracle_decoded_value_never_enters_findings` (plants a `PLANTED_SECRET` in tenant
   A's decoded object and asserts it never appears in the emitted finding),
   `grpcweb_reflect_recon::decoded_field_value_never_enters_inferred_schema` (planted secret, schema
   layer), and `grpcweb_reflect_output` 6/0 (the planted secret is absent from JSON, NDJSON, and
   SARIF). This is a STRONGER guarantee than v16's hygiene-by-construction (v16 Info-02): v17 ships
   an end-to-end planted-secret leak assertion across all three serializers.

5. **Destructive gating — UPHELD.** The oracle exercise (`synthesize_frame` → `inject_proto`) is a
   body-bearing POST, so gate 2 denies it (`MethodDenied` ⇒ `probe.gate_denied` ⇒ `scan_endpoint`
   returns `OracleStatus::PolicyBlocked`, `grpcweb_oracle.rs:131-134,157-158`) unless
   `--allow-destructive`. The read-safe reflection recon (`inject_proto_read`) is correctly
   read-classified and changes no state. **Reproduced:**
   `grpcweb_oracle::oracle_policyblocked_without_destructive` PASS.

6. **Cross-tenant oracle correctness — UPHELD (fires only on a genuine decoded witness; no
   self-escalation).** The oracle uses the OPERATOR-supplied 2nd identity `relations.cross_tenant.trial`
   (trialB) + `.control` (ctrlB2) — never self-escalation (`grpcweb_oracle.rs:106,130,136-137`).
   `classify` (`:292-372`) FIRES only when owner OK + trialB OK (`grpc-status==0` + `decoded_ok`) +
   the schema-typed ID-field echo matches the requested id for BOTH (`:314`) + the trialB body is
   byte-identical to the owner's (`same_object`, `:318`) + ctrlB2 noise-subtraction (a globally-shared
   object where ctrlB2 ALSO sees identical data ⇒ suppressed, `:323-326`). A `PERMISSION_DENIED`
   (non-zero grpc-status) or distinct data ⇒ NO fire (the firing negative control). The probed id
   window is a bounded RNG-free `[1, 2]` (`:48`) — our own synthesized probe ids, never a value
   exfiltrated from a response. No false-positive can itself exfiltrate: a non-fire pushes no finding
   and the transient bodies are dropped. **Reproduced:**
   `oracle_fires_end_to_end_through_scan_path` (real fire on a planted cross-tenant leak) +
   `oracle_firing_negative_control_permission_denied` (PERMISSION_DENIED ⇒ no fire) PASS.

7. **Byte-unchanged default as a security property + reflect-graph supply chain (BUILD-31) —
   UPHELD.** Every v17 symbol is `#[cfg(feature = "proto-grpcweb-reflect")]`- (or
   `all(...,discover)`-) gated; `prost`/`prost-reflect` are `optional` deps pulled ONLY by the reflect
   feature (`Cargo.toml:62-63,192`). **Reproduced:** `cargo tree -e no-dev | sha256sum` ==
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (byte-unchanged vs v10–v16);
   `grpcweb_reflect_cfg_coverage` 5/0 (the DEFAULT rlib contains NONE of the reflect marker symbols
   incl. `decode_server_reflection_response`/`inject_proto_read`/`descriptor_pool_from_files`; the
   reflect rlib contains ALL of them — the gate is not vacuous; + the no-always-compiled-source-diff
   guard);
   `banned_dep_gate::build31_grpcweb_reflect_graph_permits_prost_bans_class_and_pins_membership` PASS
   (the reflect graph PERMITS the pure-Rust prost family
   {prost, prost-reflect, prost-types, prost-derive, itertools} but carries NO codegen/toolchain class
   {prost-build, protoc, tonic}, NO aws-lc/native-tls/OpenSSL/`*-sys`; `PROTOBUF_BANNED` still keeps
   prost OUT of the `proto-grpcweb`/`discover` graphs).

8. **FORK 1 honesty — Degraded by construction, not a gap — UPHELD.** Reflection is a bidi-streaming
   RPC gRPC-Web cannot carry through a spec-compliant front-end; only grpc-go's permissive single-frame
   handler works. Envoy/grpcwebproxy/traefik-fronted and reflection-off targets stay `Degraded`
   (recon returns `None` ⇒ `schema_coverage` stays `degraded` ⇒ oracle returns `Degraded`), never a
   fabricated `viable`. **Reproduced:** `grpcweb_reflect_transport` 6/0 (VIABLE grpc-go vs INFEASIBLE
   Envoy/grpcwebproxy legs).

### Info-01 (inject_proto_read door-body no-new-egress scan-parity gap, non-blocking / tech-debt)

The recursive `src/detect/**` send-monopoly scan EXEMPTS `harness.rs` (`is_harness`), so the four
prior harness doors that were added post-v10 each carry a DEDICATED body-scoped no-new-egress
assertion to close that blind spot (`race_burst_body_no_direct_egress`,
`rapid_reset_burst_body_no_direct_egress`, `inject_proto_metered_body_no_direct_egress`,
`ws_send_metered_body_no_direct_egress`). v17's NEW `inject_proto_read` door does NOT get a matching
`inject_proto_read_body_no_direct_egress` scan — its in-body `#[cfg(feature="test-bypass")]`
`_inject_proto_read_bypass = reqwest::Client::new()` control (`harness.rs:681-682`) is counted only by
the recursive `review03` scan (as a control that makes THAT scan fire under `test-bypass`), so a
REAL egress helper introduced inside the `inject_proto_read` body in a future edit would evade both
the recursive scan (harness-exempt) and any dedicated body scan (none exists). Risk is confined to the
already-trusted sender and the door provably delegates in a single tail call to `inject_as_gated` at
HEAD (invariant 3, read directly). This is the same class as the accepted v16 Info-03 grep gap.
Disposition: **accepted / tracked** — non-blocking; adding an `inject_proto_read_body_no_direct_egress`
scan for parity with its four siblings would close it.

### Info-02 (reflection recon is a POST-body read the protocol overloads, non-blocking / documented)

Under `proto-grpcweb-reflect`, the read-safe recon drives a `ServerReflectionRequest` through
`inject_proto_read`, which intentionally SKIPS gate 2 (the destructive-method check) because a
reflection list/describe is a READ the gRPC protocol overloads onto a POST body — exactly mirroring
the shipped `inject_json_read` GraphQL-query precedent. The send is still fully scope- /
destructive-URL- / budget- / rate-gated and carries no seed credentials, and it changes no server
state (reflection is a pure query). Operators running under a strict RoE that treats ANY POST as a
write should be aware this recon POSTs a reflection query without `--allow-destructive`; it is
confined to grpc-go-class permissive targets (all others return `None`/`Degraded`). Disposition:
**accepted / documented** — an intentional, semantically-justified read path, flagged in the door's
own doc-comment for security review (`harness.rs:667`); not a defect.

### Info-03 (carried CI-only musl static-link leg, non-blocking / tech-debt)

Carried, pre-existing, unchanged from v16 Info-03: the byte-unchanged-default guarantee rests locally
on the keystone `cargo tree -e no-dev` sha (`a7753795…`, reproduced) + the `nm` cfg-coverage gate;
the musl static-PIE link + `ldd => not a dynamic executable` + reproducible-artifact checks are
CI-only in this environment (the x86_64-linux-musl toolchain is absent locally; the gate SKIPS rather
than ldd-ing a stale binary). Disposition: **accepted / tracked** — non-blocking; a CI-verified
deferral.

## Per-invariant confirmation table

| Invariant | Status | Primary evidence (HEAD d898cf3) |
|---|---|---|
| **Send-monopoly** (one gated egress; no native-h2/2nd client) | UPHELD | `grpcweb_reflect.rs`/`grpcweb_oracle.rs` egress-free; `inject_proto_read`→`inject_as_gated` (`harness.rs:695`); `sec_regression` 14/0 clean, FIRES 7 under `test-bypass`; `h2desync_no_smuggle` 1/0 |
| **Untrusted-parse safety** (panic-free/bounded/fail-safe) | UPHELD | `read_varint` 10-byte cap + `.get()?` (`:148-151`); `read_len_payload` `checked_add`+bounds (`:166-169`); `.ok()` on prost-reflect decode (`:335,347`); `grpcweb_reflect_transport` 6/0 |
| **SEC-02** (decoded VALUES never leave; names+types+status+bool only) | UPHELD | `classify` evidence template value-free (`grpcweb_oracle.rs:353-372`); `decoded_present_output_names` names-only (`grpcweb.rs:924-928`); `oracle_decoded_value_never_enters_findings` + `grpcweb_reflect_output` 6/0 (planted-secret) |
| **Destructive-gating** (oracle exercise PolicyBlocked w/o flag; recon read-safe) | UPHELD | `inject_proto` gate-2-enforced ⇒ `PolicyBlocked` (`grpcweb_oracle.rs:131-134,157`); `oracle_policyblocked_without_destructive` PASS; recon succeeds w/o flag (`grpcweb_reflect_recon.rs:471-474`) |
| **Cross-tenant correctness** (genuine decoded witness; operator trialB; no self-escalation) | UPHELD | operator `cross_tenant.trial`/`.control` (`:106,130,136`); `classify` requires ID-echo + byte-identical + ctrlB2 subtraction (`:306-329`); fire + negative-control tests PASS |
| **Byte-unchanged default** (no default-graph expansion) | UPHELD | `cargo tree -e no-dev` sha == `a7753795…`; `grpcweb_reflect_cfg_coverage` 5/0; `build31` reflect-graph gate PASS |

## Verdict

**PASSED.** v17.0 lifts the gRPC-Web adapter above its `Degraded` ceiling via runtime server-reflection
schema recovery without opening any attack surface that bypasses the shipped safety spine. The
hand-rolled protobuf wire decoder + `prost-reflect` descriptor ingest — both fed
attacker-controlled bytes — are bounds-checked, panic-free, and fail-safe (`None`/`Degraded` on any
malformed/truncated/hostile input, never a crash, never a fabricated witness). Every new egress rides
the ONE gated chokepoint: the read-classified `inject_proto_read` (gate 2 skipped by design, gates
1/3/4/5 + the sole send kept — mirroring `inject_json_read`) for read-safe recon, and the existing
gate-2-enforced `inject_proto` for the destructive oracle exercise; no native-h2 client, no second
egress, and the recursive send-monopoly + no-smuggle scans hold with their firing controls proven
non-vacuous. Decoded field VALUES never reach any finding/EffectLink/log/JSON/NDJSON/SARIF — names,
types, grpc-status, and a boolean verdict only — proven by an end-to-end planted-secret leak battery
across all three serializers (a hardening over v16). The cross-tenant BOLA/IDOR oracle fires only on a
genuine decoded witness (operator-supplied trialB + ctrlB2 subtraction + schema-typed ID-echo +
byte-identical distinct-tenant data), is `PolicyBlocked` without `--allow-destructive`, and cannot
self-escalate or exfiltrate on a non-fire. FORK 1 Option A keeps reflection-off / non-grpc-go /
spec-compliant-grpc-web targets honestly `Degraded`. Zero new default crates land — the default
binary is byte-unchanged (sha `a7753795…`); `prost`/`prost-reflect` enter ONLY the reflect graph,
which stays codegen/toolchain-free and banned-class-clean. Three Informational items (the
`inject_proto_read` body-scan parity gap; the reflection-recon RoE-visible read path; the carried
CI-only musl leg) are accepted and non-blocking. Safe to ship.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v17
  kind: security_review
  gates_subject: milestone-v17.0
  evaluator: security-engineer
  verdict: pass
  status: accepted
  method:
    - independent security-engineer subagent review at HEAD d898cf3 (did not build the feature)
    - fresh security test battery (5 reflect/oracle test files 31/0, send-monopoly firing controls under test-bypass, reflect banned-dep clause + firing controls, nm cfg-coverage gate 5/0, h2desync_no_smuggle 1/0, keystone sha)
  evidence_refs:
    - E-SEC-v17-monopoly
    - E-SEC-v17-supplychain
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo test
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v17-monopoly
  subject_ref: G-SEC-v17
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/grpcweb_oracle.rs
      - tests/grpcweb_reflect_recon.rs
      - tests/grpcweb_reflect_transport.rs
      - tests/grpcweb_reflect_output.rs
      - tests/grpcweb_correlate.rs
      - tests/sec_regression.rs
      - tests/h2desync_no_smuggle.rs
      - src/protocol/grpcweb_reflect.rs
      - src/protocol/grpcweb.rs
      - src/detect/grpcweb_oracle.rs
      - src/detect/harness.rs
    rationale: "reflect/oracle suites 31/0 (oracle 4/0, recon 11/0, transport 6/0, output 6/0, correlate 4/0); sec_regression 14/0 clean under discover,proto-grpcweb-reflect and FIRES 7 under test-bypass (review03 + protocol_send_monopoly both fire, non-vacuous); h2desync_no_smuggle 1/0; hand-rolled decoder bounds-checked/panic-free (read_varint 10-byte cap + .get()?, read_len_payload checked_add+bounds, prost-reflect .ok()); inject_proto_read skips only gate 2, keeps scope/destructive-URL/budget/rate + sole send; oracle exercise PolicyBlocked without --allow-destructive; decoded VALUES never enter findings/schema/EffectLink/output (planted-secret leak tests pass across JSON/NDJSON/SARIF); cross-tenant oracle fires only on a genuine decoded witness with operator trialB + ctrlB2 subtraction"
  freshness:
    status: fresh
    checked_against: HEAD d898cf3
  supports:
    - G-SEC-v17
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo tree + tests/banned_dep_gate.rs + tests/grpcweb_reflect_cfg_coverage.rs
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v17-supplychain
  subject_ref: G-SEC-v17
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/banned_dep_gate.rs
      - tests/grpcweb_reflect_cfg_coverage.rs
      - Cargo.toml
      - Cargo.lock
    rationale: "cargo tree -e no-dev | sha256sum == a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (byte-unchanged default vs v10-v16); grpcweb_reflect_cfg_coverage 5/0 (default rlib carries NONE of the reflect marker symbols, reflect rlib carries ALL — gate not vacuous — + no-always-compiled-source-diff guard); build31_grpcweb_reflect_graph_permits_prost_bans_class_and_pins_membership PASS (reflect graph permits pure-Rust prost family, bans codegen/toolchain class {prost-build,protoc,tonic} + aws-lc/native-tls/OpenSSL/*-sys; PROTOBUF_BANNED keeps prost out of proto-grpcweb/discover)"
  freshness:
    status: fresh
    checked_against: HEAD d898cf3
  supports:
    - G-SEC-v17
```
