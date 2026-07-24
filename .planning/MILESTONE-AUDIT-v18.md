---
author: architect
responsible: architect
phase: v18.0-close
status: complete
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/SECURITY-REVIEW-v18.md]
grounding: HIGH (cargo-authoritative; per-phase gates + close findings independently re-verified at HEAD 7b3cee9)
---

# Milestone Audit — v18.0 gRPC completion

**Verdict: PASS (HIGH grounding).** The built system refines the v18.0 intent. All 17 requirements are
implemented at their honest ceilings across 6 phases (101–106). The milestone's central thesis — complete
the gRPC story from the v17 backlog via three legs, each earning only what it can honestly deliver — is
faithfully implemented: **Leg 2** local FileDescriptorSet import lifts reflection-off services on the runtime
per-endpoint axis; **Leg 3** turns `mutate = PolicyBlocked` into a real destructive-gated protobuf-mutation
family (SQLi/SSTI Firm) sending only through the existing gated door; **Leg 1** ships a tonic-free native-h2
reflection transport behind a new gated read door — a disclosed, machine-enforced second physical egress
socket. Default binary byte-unchanged (`cargo tree -e no-dev` sha `a7753795…`, empty `Cargo.lock` default
diff) across every phase. Independent security review returned `gaps_found` (1 Medium DoS + 1 Low
defense-in-depth); **both were resolved in a gap-closure pass before close — post-resolution posture: no open
findings ≥ medium.**

## Method

Refinement check (does the concrete system satisfy the abstract milestone intent?), driver-run, grounded in
DISK REALITY at HEAD `7b3cee9`, not the phase SUMMARYs. The architect independently re-verified the
load-bearing gates on disk at every phase boundary (default `-e no-dev` sha, `Cargo.lock` diff, the
`proto-h2-reflect` 9-crate-union delta via `comm`, the firing `test-bypass` controls, the musl static-PIE
release leg, the OUT-20 round-trip, full default `cargo test`). Each phase produced a VERIFICATION.md
(`passed`); an independent security review audited the new attack surface against code; a gap-closure pass
closed both findings with firing net-free tests.

## Requirement-by-requirement (17/17)

| REQ | Phase | Built reality (independently verified) | Status |
|---|---|---|---|
| BUILD-33 | 101,106 | 4 OFF-by-default features declared (`proto-grpcweb-import`/`-mutate` compose reflect+discover; `proto-h2-reflect` composes reflect+`dep:h2`(+bytes,tokio-rustls already default-resolved); `-import-text` reserved stub); `h2 0.4` direct optional dep, dev-dep h2 kept. Default `cargo tree -e no-dev` sha `== a7753795…` + `Cargo.lock` default diff EMPTY (verified at every boundary). `proto-h2-reflect` delta over default = EXACTLY the 9-crate union `{either,fnv,h2,itertools,prost,prost-derive,prost-reflect,prost-types,tokio-util}` (verified via `comm`); import-FDS/mutate ZERO-delta over reflect+discover; `PROTOBUF_BANNED` intact for non-reflect graphs; nm cfg-coverage per-feature marker sets pass (default rlib carries none); clippy 0 new | ✅ |
| SEC-19 | 101,105,106 | All three legs' network paths ride a `Harness` door (Leg 1 native-h2 via `inject_h2_reflect`; Leg 3 mutation via `inject_proto`/`inject_proto_metered`). Send-monopoly coverage EXTENDED to `src/transport/**`; bare-`h2grpc` caller-scope ban (+ re-export/alias ban after LOW-01); `no_smuggle` NEGATIVE companion clause for `h2grpc.rs`. All firing `#[cfg(test-bypass)]` controls FIRE (verified: `transport_send_monopoly_...`, `h2grpc_caller_scope_...`, `h2grpc_caller_scope_no_reexport_or_alias_...`, `no_abuse_primitive_...` all FAILED-as-designed). SEC-02 redaction hygiene passes; net-free determinism suite over seeded mutation + reflection recon | ✅ |
| IMPORT-01 | 102 | `--grpc-descriptor <PATH.pb>` (repeatable `Vec<PathBuf>`, Scan subcommand, cli.rs:387) reads local FileDescriptorSet file(s) → cached `DescriptorPool` reusing `grpcweb_reflect::descriptor_pool_from_files` (single decode chokepoint); no egress, zero new crate, zero codegen | ✅ |
| IMPORT-02 | 102 | Imported descriptors populate `with_reflect_pools` (`enrich_with_imported_descriptors`); normalize/synthesize/BOLA oracle/mutation family light up for reflection-off targets; per-endpoint `schema_coverage` lifts `degraded`→`supported` only for descriptor-covered services | ✅ |
| IMPORT-03 | 102 | PRIMARY lift is the RUNTIME per-endpoint `schema_coverage` axis (v17 GRPCWEB-12 pattern); stateless `report_capability` + golden `discover_grpcweb.rs` static never-Supported control UNTOUCHED → static `import` §9.3 row honestly STAYS `Degraded` (golden passes under the import feature, verified). Firing control proves an uncovered-only import does NOT lift (typed decision IMPORT-03-static-row recorded) | ✅ |
| IMPORT-04 | 102 | FORK resolved (typed decision/gate_result): `.proto`-text import DEFERRED as a documented +4-crate (protox/…) cost choice — a clean parser EXISTS (never "no clean parser"); `proto-grpcweb-import-text` left the reserved stub, banned-dep pin unchanged | ✅ |
| MUTATE-01 | 103 | ChaCha-seeded DETERMINISTIC mutation engine (`grpcweb_mutate.rs`) — TYPED path (DynamicMessage `decode→try_set_field→encode_to_vec→encode_text_frame`, SetFieldError handled, no `.unwrap`) + RAW-WIRE (type-confusion + truncation); reserved `EnumBudget`; capped payloads; ALL sends via the EXISTING destructive `inject_proto` door (`PolicyBlocked` w/o `--allow-destructive`); `no_smuggle` untouched; net-free fixtures use an in-test/imported `DescriptorPool` | ✅ |
| MUTATE-02 | 103 | Two realization paths shipped (typed + raw-wire); deterministic (same seed → same frames, verified `plan_is_deterministic_same_seed_same_frames`) | ✅ |
| MUTATE-03 | 103 | Oracle A schema-aware injection: SQLi (CWE-89) + SSTI (CWE-1336) both reach **Firm** on product/differential + reflection-exclusion + benign control; NoSQLi (CWE-943) CUT per MINOR-1 (no clean protobuf operator-differential control — a half-oracle was NOT shipped; typed decision recorded) | ✅ |
| MUTATE-04 | 103 | Oracle B mass-assignment (CWE-915) Firm iff witnessed + control clean else Tentative; Oracle C robustness (CWE-20/248) Tentative-ceiling / Degraded-on-baseline-error; each ships a firing control | ✅ |
| MUTATE-05 | 103,106 | Mutation earns `Supported` on the RUNTIME per-family `OracleStatus` axis only; STATIC §9.3 `mutate` row deliberately STAYS `PolicyBlocked` (golden untouched, verified); `NotObserved`/`Degraded`/`PolicyBlocked` discriminated; SEC-02 decoded response VALUES never reach evidence (dedicated hygiene test, planted-secret sentinel) | ✅ |
| H2GRPC-01 | 104 | P0 net-free feasibility spike (`h2grpc_spike.rs`, 2/2): tonic-free `h2 0.4` client (ALPN `h2`, ring rustls) performs single-request-then-half-close `ServerReflectionInfo` over native `application/grpc`, v1→v1alpha fallback exercised, decodes FileDescriptorProto set with the reused v17 codec where grpc-web-text is bidi-blocked. Typed `gate_result`: `protocol_viable=true`, `reachability=UNSETTLED-BY-SPIKE`. NO production/Cargo changes | ✅ |
| H2GRPC-02 | 105 | `src/transport/h2grpc.rs` (behind `proto-h2-reflect`, OUTSIDE `src/detect/**`) holds the tonic-free native-h2 reflection client (ported P104-proven recipe); reachable ONLY through the door (caller-scope + re-export/alias ban, both firing controls verified); zero new default-graph crate; `no_smuggle` green (no `h2::client`/`SendStream` in `src/detect/**`) | ✅ |
| H2GRPC-03 | 105 | `Harness::inject_h2_reflect` (harness.rs:720) runs the `inject_proto_read` gate chain (scope→skip-method→destructive-URL→budget→rate) BEFORE any connect and returns a NON-transport type (`ServerReflectionResponse` — no SendStream/Connection handle); anonymous read-only; connects only to the gate-approved authority (fixed path, one request-then-half-close, no redirect/second-RPC); post gap-closure: 10 MiB drain cap + 30s round-trip timeout (bounded non-panic) | ✅ |
| H2GRPC-04 | 105 | Native-h2 reflection lifts per-endpoint `schema_coverage` `degraded`→`supported` only for origins that answer native `application/grpc` AND reflect — verified on a NET-FREE loopback fixture (proves the LIFT MECHANISM, not real-Envoy reachability, which stays UNSETTLED-BY-SPIKE — a runtime observation); OR-merged with the v17 grpc-web-text lift; evidence records the achieving transport (`reflect_transport`); static row untouched | ✅ |
| OUT-20 | 106 | Four gRPC-Web §9.3 rows + lifted `import`/`mutate` runtime statuses + native-h2 runtime axis + the four mutation finding classes + CWEs (89/1336/915/20) round-trip across JSON / NDJSON / SARIF 2.1.0 (new gated `ScanReport.grpcweb_mutate_status` field + distinct SARIF PropertyBag); every status renders (no false clean, no silent omission); CWE never 840; deterministic field order (round-trip test 5/5) | ✅ |
| BUILD-34 | 106 | musl static-PIE `--release` builds succeed for default + all three new features; independently verified static-PIE ldd-clean (default: `static-pie linked, stripped`, ldd `statically linked`); README + `docs/ARCHITECTURE.md` refreshed (three legs + second-socket disclosure + mutation RoE); reproducible-hash leg CI-only (carried v4–v17 caveat) | ✅ |

## Independently re-verified gates (driver, not trusting SUMMARYs)

- **Byte-unchanged default:** `cargo tree -e no-dev | sha256sum` = `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — held across all 6 phases + the gap-closure (`Cargo.lock` default diff never non-empty; only dev-dep tokio `test-util` added, excluded from `-e no-dev`).
- **Dependency-graph honesty:** `comm` of default vs `--features proto-h2-reflect` no-dev trees = EXACTLY the 9-crate union — `bytes`/`tokio-rustls` confirmed already default-resolved (not in the delta), so the disclosed delta stays 9 crates.
- **The one gated send authority (milestone crux):** both new second-socket machine-enforcement controls FIRE under `--features test-bypass` (`transport_send_monopoly_no_direct_reqwest_in_transport`, `h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport`, and post-LOW-01 `h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files`), pass on the normal build. The second physical egress socket is machine-enforced, not code-review discipline.
- **Honest ceilings preserved:** static §9.3 `import`=Degraded and `mutate`=PolicyBlocked stay their honest ceilings (goldens untouched, verified under the import/mutate features); lifts ride distinct RUNTIME axes only.
- **Test suite:** full default `cargo test` = 126 test binaries all `ok`, 0 failed; v18 gate set green under the full `proto-grpcweb-import proto-grpcweb-mutate proto-h2-reflect` combo.
- **Independent security review:** `.planning/SECURITY-REVIEW-v18.md` — `gaps_found` (0 Critical/High; 1 Medium + 1 Low), **both RESOLVED** in `.planning/phases/105/GAP-CLOSURE.md`: MED-01 (uncapped native-h2 drain + no timeout → DoS) fixed with a 10 MiB cap + 30s timeout proven by net-free oversized/slow-loris firing tests; LOW-01 (caller-scope alias/re-export evasion) fixed with a re-export ban + firing control. Post-resolution: no open findings ≥ medium.

## Refinement judgment

The milestone was scoped at intake (FORK 0, co-driver LOCK: all three legs; native-h2 spike-gated with an
honest-Degraded Branch-B fallback) and its one high-uncertainty leg was resolved EMPIRICALLY at the P104
net-free spike before any production transport code — `protocol_viable=true` auto-resolved the P104-CLOSE fork
to the build branch per the pre-ruling, no unforeseen invariant cost surfaced. Risk-first sequencing paid off:
the two zero-new-crate, gracefully-degrading legs (import P102, mutation P103) shipped first, banking
guaranteed value independent of Leg 1. Every honesty discipline from v10/v16/v17 held: static rows stayed at
their honest ceilings while lifts rode runtime axes; native-h2 real-Envoy reachability was never asserted from
a self-authored fixture (UNSETTLED-BY-SPIKE); the second physical egress socket was DISCLOSED and
machine-enforced rather than hidden; NoSQLi was CUT (not faked) and `.proto`-text DEFERRED (with the honest
cost rationale, never "no parser exists"); no CWE-840 emitted; decoded response VALUES never entered evidence.
The independent security review found a genuine availability regression in the new transport (the drain lost
the codebase's own 10 MiB anti-exhaustion cap) — routed UP to the architect, closed by a scoped gap-closure
pass with firing net-free proofs, not waved through. The concrete system is a faithful refinement of the
abstract intent; nothing was overclaimed, nothing silently dropped.

**Carried caveats (honest, non-blocking):**
- **Ledger-witness records partial:** this OMP deployment has `agents_installed: false`, so the phase spans
  ran via task subagents that produced VERIFICATION.md verdicts on disk (all `passed`) + a resolved security
  review, but did NOT emit the machine-typed `gate_result` records the `anvil ledger witnesses` probe expects.
  Verification is REAL (6× VERIFICATION.md + independent security review + gap-closure + driver re-verification);
  the typed-ledger trace is the gap. Harness-integration limitation, consistent with v14–v17.
- **native-h2 reachability is runtime-contingent by construction** — the net-free fixtures prove protocol +
  lift mechanism; whether a real Envoy grpc_web front passes native `application/grpc` through is a per-target
  runtime observation (H2GRPC-04 honest `Degraded` where it doesn't).
- **Fixed 30s transport timeout** (no `ScanConfig` timeout threaded to this door — same as the reqwest doors);
  **LOW-01 static-substring scan** (same tier as the accepted v17 Info-01). Both tracked, non-blocking.
- **musl reproducible-hash leg** remains CI-only (v4–v17 carried caveat); local static-PIE build succeeded + ldd-verified.

---
*v18.0 MILESTONE-AUDIT = PASS (HIGH grounding). 17/17 requirements. Default byte-unchanged (sha a7753795…).
Independent security review gaps_found → both resolved (no open findings ≥ medium). Three legs shipped at
honest ceilings; native-h2 VIABLE branch. Phases 101–106, commits 3f99649→7b3cee9. Ready to ship + close.*
