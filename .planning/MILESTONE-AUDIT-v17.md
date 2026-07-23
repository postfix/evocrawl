---
author: architect
responsible: architect
phase: v17.0-close
status: complete
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/SECURITY-REVIEW-v17.md]
grounding: HIGH (cargo-authoritative; per-phase gates independently re-verified at HEAD d898cf3)
---

# Milestone Audit — v17.0 gRPC-Web descriptor lift

**Verdict: PASS (HIGH grounding).** The built system refines the v17.0 intent. All 12 requirements are
implemented at their FORK-1-Option-A ceiling; the milestone's central thesis — lift the gRPC-Web adapter
above its observe-only `Degraded` ceiling to an honest `Supported` via runtime server-reflection schema
recovery + a schema-aware BOLA/IDOR oracle that FIRES on a real decoded cross-tenant witness — is faithfully
implemented, reachable end-to-end in the production Scan path (not a unit-test stub), with decoded field
VALUES never entering evidence. Default binary byte-unchanged (sha `a7753795…`, empty `Cargo.lock` diff).
Independent security review PASSED (0 Critical/High/Medium/Low; 3 Info accepted/tracked).

## Method

Refinement check (does the concrete system satisfy the abstract milestone intent?), driver-run, grounded in
DISK REALITY at HEAD `d898cf3`, not the phase SUMMARYs. The architect independently re-verified the
load-bearing gates on disk at every phase boundary (default `-e no-dev` sha, `Cargo.lock` diff, prost graph
membership, op-loop registry untouched, anti-stub test presence); an independent qa subagent verified every
phase (5× VERIFICATION.md, all `passed`, zero gaps); an independent security review re-verified the SEC-18
invariants against code.

## Requirement-by-requirement (12/12)

| REQ | Phase | Built reality (verified) | Status |
|---|---|---|---|
| BUILD-31 | 96,100 | `proto-grpcweb-reflect = ["proto-grpcweb","dep:prost","dep:prost-reflect"]` OFF by default; default `cargo tree -e no-dev` sha `== a7753795…` + `Cargo.lock` diff EMPTY (pure additions {either,itertools,prost,prost-derive,prost-reflect,prost-types}, no shared-crate bump); nm cfg-coverage 5/5; dedicated reflect banned-dep clause + positive membership + firing control; `PROTOBUF_BANNED` on proto-grpcweb/discover still passes; MSRV 1.85<1.90 (default MSRV unaffected) | ✅ |
| GRPCWEB-06 | 96,97 | Hand-rolled bounds-checked panic-free skip-unknown protobuf wire codec for ServerReflection messages (`grpcweb_reflect.rs`); P96 fixture-proven seed IS the production codec (parity test) | ✅ |
| GRPCWEB-07 | 96,97 | Runtime `prost-reflect` `DescriptorPool` decode (NO codegen) → `DynamicMessage` field read; fail-safe (miss → None/Degraded, never panic/fabrication) on attacker-controlled bytes | ✅ |
| GRPCWEB-05 | 96,97 | P96 spike recorded the per-server-surface transport `gate_result` matrix (grpc-go viable/conditional; Envoy+grpcwebproxy infeasible — bidi ServerReflectionInfo not invocable over spec-compliant grpc-web) → FORK 1; P97 `reflect_service` (v1→v1alpha fallback) fetches an FDS through the NEW read-classified `inject_proto_read` door; recon firing control never fabricates | ✅ |
| GRPCWEB-08 | 97 | `normalize` enriches `RecoveredOperation.inferred_schema` (field NAMES+types) for covered ops; `GrpcWebEndpoint.schema_coverage` lifts `degraded`→`supported` on the RUNTIME per-endpoint axis for grpc-go-class covered endpoints only; STATIC `import` row stays Degraded; `--features discover` (no reflect) compiles prost out, no lift | ✅ |
| GRPCWEB-09 | 98 | `GrpcWebAdapter::synthesize`+`execute` overrides read the recovered `MessageDescriptor` and send via the EXISTING gated `inject_proto` (destructive-gated, `PolicyBlocked` w/o `--allow-destructive`); GRPCWEB-04 REWRITTEN (prohibitions delegated to `sec_regression` scan; synthesize-None kept for non-reflect; test-bypass fires) | ✅ |
| GRPCWEB-10 | 98 | NEW Scan-path schema-aware cross-tenant BOLA/IDOR oracle (`grpcweb_oracle.rs`) reusing v5 `RelationTrials`/`classify_cross_tenant` + operator trialB; `Locus::ProtoBody` made ID-bearing (field_path locator + real idor arms); fires ONLY on a decoded cross-tenant witness; PERMISSION_DENIED/identical-data firing negative control; `Supported` only on the fired hit; **anti-stub: fires end-to-end through the real Scan production path** | ✅ |
| GRPCWEB-11 | 99 | `grpcweb_correlate` non-empty: names-only producer-consumer `EffectLink`s from decoded field bindings, reachable in the Scan path (main.rs Command::Scan → `report.discovery_links`), NOT dead code; closed `DiscoveryProvenance`/`DiscoveryEvidence` (no `TraceInferred`); single obs never `Confirmed`. [Scope: op-reveal-loop feeding out-of-reach under FORK-1 Option A — co-driver-ratified deferral, documented not faked] | ✅ |
| GRPCWEB-12 | 98,99 | Runtime `PolicyBlocked`/`NotObserved`/`Degraded`/`Supported` discriminated + rendered across JSON/NDJSON/SARIF; static ceiling (`report_capability`) vs runtime per-endpoint axis kept SEPARATE (distinct SARIF PropertyBags); static-axis golden never-Supported control | ✅ |
| SEC-18 | 97,98 | Send-monopoly extended not bypassed: `inject_proto_read` (read-classified) + `inject_proto` (destructive-gated) are the ONLY new egress; no native-h2/2nd client; `sec_regression` + `no_smuggle` scans hold with firing controls under `test-bypass`. **SEC-02 hardening:** decoded field VALUES reach NONE of findings/EffectLink/schema/logs/JSON/NDJSON/SARIF (planted-secret leak battery, non-vacuous) | ✅ |
| OUT-19 | 99,100 | Recovered schema (services/methods/field NAMES+types) + findings + §9.3 static+runtime table serialize across JSON/NDJSON/SARIF; SEC-02 non-vacuity re-proven per format; static+runtime on separate axes | ✅ |
| BUILD-32 | 100 | Determinism leg: repeated decode+serialize byte-identical across all 3 formats (sorted methods/fields/EffectLinks); musl static-PIE `--release` for `default` + `--features proto-grpcweb-reflect` built LOCALLY + ldd-verified static (BuildIDs 6c834e75…/d6639c4a…); clippy 0 new across both graphs | ✅ |

## Independently re-verified gates (driver, not trusting SUMMARYs)

- **Byte-unchanged default:** `cargo tree -e no-dev | sha256sum` = `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — matches the keystone. **Held across all 5 phases** (re-verified on disk at each boundary; `Cargo.lock` never entered any phase commit).
- **Anti-stub (the milestone crux):** `tests/grpcweb_oracle.rs::oracle_fires_end_to_end_through_scan_path` drives the REAL Scan production entry (`grpcweb_oracle::run`, invoked from main.rs) — recon → pool → synthesize → gated `inject_proto` → decode-compare → fired cross-tenant witness → `Supported` + Finding. Verified genuine (not a bypass mock) by the independent qa pass.
- **FORK-1 ruling honored:** `git show --stat` confirms `src/crawl.rs` (the Crawl op-loop registry) was NOT changed by P98/P99 — grp-web detection lives in the Scan path per Option A; no native-h2 client added anywhere in the v17 diff.
- **Test suite:** `cargo test --features discover,proto-grpcweb-reflect` = 666/0; default `cargo test` = 388/0 (byte-unchanged default surface). Security review reproduced.
- **Independent security review:** `.planning/SECURITY-REVIEW-v17.md` — PASS (HIGH tier), 0 Critical/High/Medium/Low; 3 Info accepted/tracked (Info-01 `inject_proto_read` door-body scan-parity gap — same class as accepted v16 Info-03, door provably tail-call-delegates; Info-02 intentional RoE-visible reflection read; Info-03 carried CI-only musl leg).

## Refinement judgment

The milestone was reshaped at intake (FORK 0, co-driver "detection/Supported") and its transport wall was
resolved EMPIRICALLY at the P96 spike before any production code: the red-team's prediction held — grpc-web
reflection is viable only against grpc-go's permissive wrapper and structurally infeasible over
spec-compliant grpc-web (bidi ServerReflectionInfo). The co-driver ruled **FORK 1 = Option A** (accept the
grpc-web-text `Degraded` ceiling; no native-h2; `no_smuggle` intact). v17 then shipped the FULL honest path
within that ceiling: read-safe reflection recon → runtime schema decode → schema-aware discovery lift →
a schema-aware BOLA/IDOR oracle that fires on a real decoded cross-tenant witness. Two architecture
corrections surfaced during execution and were resolved by the architect against disk reality — the oracle
and correlate live in the Scan path (where the recovered pools + trialB identities coexist), NOT the
Crawl-only op-loop — preserving the anti-stub guarantee (production-reachable, not dead code) without a
disproportionate blast radius. This is the same honesty discipline as v10 (`Degraded`/`PolicyBlocked`) and
v16 (empirical feasibility gate before oracle). The concrete system is a faithful refinement of the abstract
intent; nothing was overclaimed (grpc-go-class only; everything else honestly `Degraded`), nothing silently
dropped (the one scope reduction — op-reveal-loop feeding — was co-driver-ratified and documented).

**Carried caveats (honest, non-blocking):**
- **Ledger-witness records partial:** this OMP deployment has `agents_installed: false`, so the discuss/plan/
  execute/verify spans ran via task subagents that produced VERIFICATION.md verdicts on disk (all `passed`)
  but did NOT emit the machine-typed `gate_result` records the `anvil ledger witnesses` probe expects
  (evaluator: qa/anvil-code-reviewer/etc.). The verification is REAL (5× VERIFICATION.md + independent
  security review); the typed-ledger trace is the gap. This is a harness-integration limitation, not a
  correctness gap, and is consistent with the pre-existing partial ledger state in v14/v15/84–86.
- **Info-01 scan-parity:** add an `inject_proto_read_body_no_direct_egress` door-body scan for parity with
  the other post-v10 doors (tracked; the door is provably safe by single tail-call delegation to
  `inject_as_gated`).
- **musl reproducible-hash leg** remains CI-only (v4–v16 carried caveat); the local static-PIE build succeeded.

---
*v17.0 MILESTONE-AUDIT = PASS (HIGH grounding). 12/12 requirements. Default byte-unchanged (sha a7753795…).
Independent security review PASSED. FORK 1 = Option A. Phases 96–100, commits 1092aa3→d898cf3. Ready to
ship + close.*
