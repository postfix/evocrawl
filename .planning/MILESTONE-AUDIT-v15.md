---
author: architect
responsible: architect
milestone: v15.0
status: complete
verdict: PASS
grounding: HIGH (per-phase gate battery independently re-run by the driver + code re-read at close)
parent_artifacts:
  - .planning/PROJECT.md
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/84..90/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md
  - .planning/SECURITY-REVIEW-v15.md
---

# MILESTONE-AUDIT — v15.0 Evolutionary discovery: runtime loop closure + protocol-family parity

**Verdict: PASS** (HIGH grounding). All 15 requirements validated; the built system refines the
milestone intent — v13's runtime discovery loop is no longer dormant and is PROVEN so end-to-end;
SOAP / AsyncAPI / gRPC-Web reach honest discovery parity at their real ceilings. Default
single-static-musl binary byte-unchanged (`cargo tree -e no-dev` sha256 `a7753795…`, Cargo.lock diff
**empty across all of v15** — zero new crates); independent security review PASSED (0
Critical/High/Medium/Low, 3 accepted Info); `debt=0`. Accepted non-blocking debts recorded below.
Audited at HEAD `944406d` (+ uncommitted close artifacts: SECURITY-REVIEW-v15 `1b4ebd5`, this audit,
spine rotation).

## Milestone intent (the refinement target)

v13 *shipped the discovery MACHINERY* (`realize_invoke`/`discover_active`/`reachability_verdict`, the
`Engine::run` op-pass scaffold, trait methods, `w_discover`) + static recovery + unit tests — but the
active loop was **DORMANT at runtime for all six families** (`default_executor.rs:594 Action::Invoke`
no-op; `observed_op_reveal` default `None`; `calibrated_ops` hardcoded `0` ⇒ `w_discover` contributes
0; `crawl.rs` has no discovery dispatch). The requirements-interrogator RESHAPED the milestone (BLOCKER
F1, co-driver FORK 0): **first make the loop real** (realize `Action::Invoke` → trait `synthesize` →
**metered** door → `Harness`; feed `observed_op_reveal`; coordinator dispatch with a scan-scoped
reserved budget), proven end-to-end on the openapi/graphql/ws trio (`calibrated_ops > 0` in a real
net-free scan; `w_discover` ablation > 0), **THEN** bring SOAP / gRPC-Web / AsyncAPI to parity at honest
ceilings. Off-by-default `discover` extended with **zero new crate declarations**; default binary
byte-unchanged; ONE gated send chokepoint; black-box / read-safe; honest two-axis coverage + firing
negative controls per family.

## Refinement check — does the concrete system satisfy the abstract intent?

**Yes — grounded in per-phase gate re-runs + code inspection at close, not summaries.**

- **The loop is REAL (P84).** `DefaultExecutor` gained an adapter registry + reserved `DiscoveryBudget`
  + `ObservedOpRevealMap`, and realizes an `Action::Invoke` via NEW `realize_invoke_metered` (adapter
  TRAIT `synthesize` → `execute_for_discovery` → `replay_as_metered`, spending ONLY the reserved
  partition) — **BLOCKER B1 fixed** (the shipped unmetered `realize_invoke` now has zero runtime
  callers; retained test-only). `observed_op_reveal` is overridden to feed `Engine::run`'s op-pass;
  proven at engine level (producer→consumer Invoke next gen; byte-identical absent an edge).
- **The loop is DISPATCHED (P85).** `crawl.rs run_esm` owns the registry, seeds producer Invoke genes,
  and plumbs a **scan-scoped shared reserved `DiscoveryBudget`** (one `Arc<AtomicUsize>` cloned into
  every concurrent per-page executor ⇒ probe volume bounded ACROSS the `JoinSet`, red-team M5) that
  never deducts from the shared detect budget; discovered ops fold into the frontier + the v2
  detect-engine surface.
- **The loop is PROVEN NON-DORMANT (P86 — the acceptance witness).** A net-free loopback-fixture scan
  drives the **PRODUCTION `OpenApiAdapter`** over the real gated door (NOT a stub) to `Confirmed`
  reachability via an actually-executed ≥2-of-3 probe with `calibrated_ops > 0`; a paired non-reflecting
  fixture stays `Unconfirmed`. FIT-02 ablation shows a `w_discover` delta = 25 (== calibrated_ops×weight,
  attributable). DISCOVER-11 two-axis honesty holds. **Honest scope (red-team m7):** only the openapi
  leg reaches Confirmed; graphql (`_disc` embedded as field NAME, not value) and ws (Mutating →
  PolicyBlocked) are honestly DROPPED from the Confirmed-leg claim — openapi-alone satisfies the witness.
- **Three families at honest ceilings (P87-89).** SOAP: full TRAIT normalize/correlate/synthesize +
  NEW `inject_proto_metered` active leg, destructive-gated (POST → PolicyBlocked without
  `--allow-destructive`). AsyncAPI: leg-split — http-channel reaches Confirmed under `--allow-destructive`
  (new `classify_probe` http arm), ws-publish **structurally never-Confirmed** (fire-and-forget, no
  echo — BLOCKER F2, a discriminating control), broker `Unavailable`; NEW `ws_send_metered`. gRPC-Web:
  observe-only `Degraded` — TRAIT normalize/correlate over hand-parsed frames, **NO synthesize override**
  ⇒ no protobuf body ever built/sent (source-scoped assertion), protobuf-class positively absent.
- **Honest output + release (P90).** The 6-family discovered-op surface + two-axis coverage table
  round-trip across JSON/NDJSON/SARIF 2.1.0; run-reachability populated only by executed probes; musl
  static-PIE release (default + discover) links ldd-clean.

## Requirements coverage — 15/15 validated

| REQ | Phase | Status | Evidence (driver-verified at close) |
|-----|-------|--------|-----------|
| DISCOVER-08 (realize Action::Invoke, executor foundation + B1 metered fix) | 84 | ✅ | `executor_realizes_invoke_sets_calibrated_ops`, `executor_realization_spends_only_reserved_partition`, gate-denial-neutral; real-path non-starvation |
| DISCOVER-09 (feed observed_op_reveal → Engine::run op-pass) | 84 | ✅ | `engine_run_producer_yields_consumer_invoke_next_gen`; `engine_run_absent_edge_byte_identical_to_no_reveal` (determinism, RNG-free) |
| DISCOVER-10 (coordinator dispatch + scan-scoped budget + end-to-end witness) | 85+86 | ✅ | `seed_op_genes…`, `scan_scoped_budget_bounds_probes_across_concurrent_pages`, `coordinator_folds_discovered_op_into_detect_surface`; `witness_openapi_confirmed_reachability_and_calibrated_ops` + paired-non-reflecting-Unconfirmed (production adapter, real door, net-free) |
| DISCOVER-11 (two-axis runtime honesty) | 86 | ✅ | `discover11_two_axis_reachability_honesty` — Confirmed only via executed probe; unprobed→Unconfirmed; provenance ⟂ evidence-status; no `TraceInferred` |
| FIT-02 (w_discover effective; ablation delta>0) | 86 | ✅ | `fit02_w_discover_ablation_delta_attributable_to_realized_discovery` — delta=25 == calibrated_ops(1)×w_discover(25); single-reading, seed-free |
| SOAP-03 (TRAIT normalize + correlate) | 87 | ✅ | `soap_normalize_success_response_is_observed` / `…_fault_response_yields_no_op` / `soap_correlate_returned_id_yields_one_effectlink` |
| SOAP-04 (TRAIT synthesize + inject_proto_metered active, destructive-gated) | 87 | ✅ | `soap_synthesize_builds_envelope…`, `soap_op_classify_probe_is_mutating`, `soap_active_leg_policyblocked_without_destructive`, `soap_realization_spends_only_reserved_partition` |
| ASYNCAPI-03 (TRAIT normalize + real correlate; broker Unavailable) | 88 | ✅ | `asyncapi_normalize_http_observation_is_observed`, `…_broker_endpoint_yields_no_op`, `asyncapi_correlate_bidirectional_id_yields_effectlink` |
| ASYNCAPI-04 (http-leg ≥2-of-3; ws-publish never-Confirmed; ws_send_metered) | 88 | ✅ | `asyncapi_http_leg_reaches_confirmed_under_destructive`, `asyncapi_ws_publish_never_confirmed_even_under_destructive` (F2), `asyncapi_http_active_leg_denied_without_destructive` |
| GRPCWEB-03 (TRAIT normalize + correlate, observe-only) | 89 | ✅ | `grpcweb_normalize_status0_frame_is_observed` / `…_nonzero_status_yields_no_op` / `…_malformed_framing_is_panic_free` / `grpcweb_correlate_is_honestly_empty` |
| GRPCWEB-04 (honest Degraded; no synthesize / no proto body) | 89 | ✅ | `grpcweb_synthesize_returns_none_observe_only_ceiling`, `grpcweb_no_proto_body_on_discovery_path` (source-scoped), coverage row `Degraded` |
| OUT-18 (cross-format serialization; run-reachability separate) | 90 | ✅ | `discovery_surface_round_trips_across_json_ndjson_sarif`, `run_reachability_is_separate_from_static_capability_table`, `discovery_surface_serialization_is_deterministic` |
| SEC-17 (send-monopoly + both-door body no-new-egress + hygiene + gate denial) | 84/87/88/90 | ✅ | send-monopoly green + FIRES under `discover,test-bypass`; `inject_proto_metered_body_no_direct_egress` + `ws_send_metered_body_no_direct_egress` fire; `…redact_captured_secrets`; `…gate_denies_out_of_scope_and_blocklisted` |
| BUILD-29 (byte-unchanged default + positive discover-graph membership) | 84/87/88/89/90 | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty across v15; nm cfg-coverage 2/2; `build29_discover_graph_positive_membership`; banned-dep-gate clean incl. protobuf-class-absence |
| BUILD-30 (determinism + aggregate firing controls + musl release + docs) | 87/88/89/90 | ✅ | net-free deterministic suite; aggregate per-family firing controls (soap/asyncapi/grpcweb); musl static-PIE default+discover ldd-clean (local); README + docs/ARCHITECTURE v15 sections |

## Independent verification performed by the driver

Every phase's gate battery was **re-run firsthand by the driver at the phase commit** (NOT trusted from
the runner's SUMMARY), and the full suite re-confirmed at close:

- **Keystone byte-unchanged** (driver re-run at close): `cargo tree -e no-dev` sha256 ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; `git diff 9f8f248..HEAD --
  Cargo.lock` **empty** (the definitive zero-new-crate proof across the ENTIRE milestone); nm
  cfg-coverage 2/2 (default rlib carries no discover-only symbol).
- **Suite totals** (driver re-run): default **375/0** (byte-identical behavior to v14 baseline),
  `--features discover` **615/0**.
- **Send-monopoly + both metered-door bodies** (driver re-run): `--features discover,test-bypass` →
  the send-monopoly scans AND both `inject_proto_metered_body_no_direct_egress` /
  `ws_send_metered_body_no_direct_egress` controls FAIL by design; clean without the bypass.
- **Per-family firing controls** (driver re-run): SOAP / AsyncAPI / gRPC-Web positive fires, negative
  control does not; the **F2 ws-publish-never-Confirmed** control passes.
- **musl static-PIE** (driver-verified artifact): `file` → `ELF … static-pie linked, stripped`; `ldd`
  → `statically linked`, for the default build (and the discover build per P90). Only the *cross-machine
  reproducible-hash* leg remains CI-only.
- **Independent security review** (separate security subagent, HIGH cargo-verified): verdict **PASS**,
  0 Critical/High/Medium/Low, 3 accepted Info (SECURITY-REVIEW-v15.md `1b4ebd5`).

## Friction the process caught (health signal — not a rubber-stamp)

- **The P86 build-runner errored (exit 1) AFTER its tests passed but BEFORE authoring artifacts /
  committing.** This was surfaced, not hidden: the driver inspected the dirty tree, **independently
  re-ran the full P86 gate battery** (all green), reviewed the one production change
  (`openapi_synthesize` guarded op-id fallback — legitimate, closes the residual moot-fitness gap) and
  the witness, then authored the four artifacts + the commit. Provenance is stated in
  `.planning/phases/86/{SUMMARY,VERIFICATION}.md`. Subsequent runners were given an incremental-commit
  discipline to prevent recurrence.
- **Honest trio scoping (red-team m7) was preserved, not fudged:** only the openapi leg reaches
  Confirmed; graphql/ws are dropped with stated structural reasons.
- **BUILD-29 crate-list nuance caught:** the requirement text names the added crates as
  `{quick-xml, base64, serde_norway}`, but the true `discover`-graph extension over the v13 trio is
  `{quick-xml, serde_norway, unsafe-libyaml-norway}` (base64 was already in the default graph;
  `serde_norway` transitively pulls the pure-Rust `unsafe-libyaml-norway`). The positive-membership test
  asserts the **true** set and pins it against a silent 4th crate; Cargo.lock-empty-across-v15 proves
  zero crates were actually added. The membership gate is therefore more precise than the requirement's
  parenthetical — recorded as F-AUDIT-v15-membership below.
- **Co-driver interjections corrected a driver over-claim:** an initial "C/C++ dependency ban" framing
  for the gRPC/protobuf lock was imprecise (the `h2` crate is pure-Rust; the real drivers are tonic's
  h2/aws-lc egress stack + protobuf descriptor-opacity + the `protoc` codegen tool). Corrected on record;
  HTTP/2 transport (+ h2-desync oracles) and a gRPC-Web-`Degraded`-ceiling revisit recorded to the
  PROJECT.md backlog as the co-driver-approved next milestone.

## Debts — accepted, non-blocking (tracked)

- **F-SEC-v15-01/02/03 (Info, accepted — SECURITY-REVIEW-v15).** (a) realized SOAP/AsyncAPI-http POSTs
  mutate the target under `--allow-destructive` (intended gated capability, PolicyBlocked otherwise,
  budget-bounded, ws-publish never-Confirmed); (b) credential/PII hygiene enforced by construction; (c)
  musl reproducible-hash leg CI-only + carried v14 token-literal send-monopoly grep-completeness note +
  a theoretical serde_norway YAML-alias DoS bounded by the 10 MiB body cap (pre-existing v10 surface).
- **F-AUDIT-v15-ledger (low, accepted).** `anvil ledger validate` reports record-schema drift on some
  phase VERIFICATION.md `## Records` blocks (typed records present + human-readable, but a `finding`/
  `gate_result` missing `record_author`/`accountable_owner` or with an empty `kind`), same class as the
  pre-existing v14 MILESTONE-AUDIT record. `debt=0` and 38 typed gate_results parsed cleanly
  (`measure refusal-rate`); the drift is a validator-conformance nit, not a coordination gap. A future
  records-schema normalization pass closes it.
- **F-AUDIT-v15-membership (low, accepted).** BUILD-29's requirement text under-specifies the
  discover-graph extension crate set (see friction above); the shipped positive-membership test carries
  the accurate set and the byte gate (Cargo.lock-empty) proves zero new crates. Documentation nit.

## Verdict

**PASS (HIGH grounding).** v15.0 turns v13's dormant runtime discovery loop into a real, dispatched,
and end-to-end-PROVEN capability (net-free trio witness: production adapter over the one gated door
reaches Confirmed via an executed probe, `calibrated_ops > 0`), and brings SOAP / AsyncAPI / gRPC-Web to
discovery parity each at its honest ceiling (SOAP full destructive-gated active; AsyncAPI leg-split with
a structurally-forced ws-publish-never-Confirmed control; gRPC-Web observe-only Degraded, no protobuf
body). The default single-static-musl binary is byte-unchanged, zero crates were added, the ONE gated
send chokepoint holds (both new metered doors delegate to it; controls fire), coverage is honest, and
the independent security review passed with only accepted Informational items. `debt=0`.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-AUDIT-v15
  kind: release_gate
  gates_subject: milestone-v15.0
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - re-ran each phase's full gate battery firsthand at its commit (not the SUMMARY)
    - re-confirmed at close default 375/0 + discover 615/0; cargo-tree sha a7753795; git diff 9f8f248..HEAD Cargo.lock empty
    - re-confirmed both metered-door body-scans + send-monopoly FIRE under discover,test-bypass; per-family firing controls + F2 ws-publish-never-Confirmed
    - verified musl static-PIE binary (file: static-pie linked; ldd: statically linked)
    - commissioned + read the independent security review (PASS, 0 High/Critical/Medium/Low)
  evidence_refs:
    - E-AUDIT-v15-byte-unchanged
    - E-AUDIT-v15-suite-totals
    - E-AUDIT-v15-monopoly-and-doors
    - E-SEC-v15
```

```yaml
finding:
  record_author: architect
  accountable_owner: architect
  id: F-AUDIT-v15-process-p86
  subject_ref: .planning/phases/86
  finder: architect
  kind: other
  severity: low
  statement: "The P86 build-runner errored (exit 1) after tests passed but before authoring artifacts/committing. The driver independently re-ran the full P86 gate battery (all green), reviewed the single production change (openapi_synthesize guarded op-id fallback) + the witness, and authored the artifacts + commit. Provenance stated in phases/86 artifacts; incremental-commit discipline added for later runners. Not a defect in the shipped code."
  disposition: accepted
```

```yaml
finding:
  record_author: architect
  accountable_owner: architect
  id: F-AUDIT-v15-ledger
  subject_ref: .planning/phases/84..90
  finder: architect
  kind: other
  severity: low
  statement: "anvil ledger validate reports record-schema drift on some phase VERIFICATION.md Records blocks (missing record_author/accountable_owner or empty kind), same class as the pre-existing v14 audit record. debt=0; 38 typed gate_results parsed cleanly. Validator-conformance nit, not a coordination gap; a future records-schema normalization pass closes it."
  disposition: accepted
```

```yaml
finding:
  record_author: architect
  accountable_owner: architect
  id: F-AUDIT-v15-membership
  subject_ref: .planning/REQUIREMENTS.md
  finder: architect
  kind: other
  severity: low
  statement: "BUILD-29 text names the discover-graph added crates {quick-xml,base64,serde_norway}; the true extension over the v13 trio is {quick-xml,serde_norway,unsafe-libyaml-norway} (base64 already in default; serde_norway pulls pure-Rust unsafe-libyaml-norway). The shipped positive-membership test asserts the true set + pins against a silent 4th crate; Cargo.lock diff empty across v15 proves zero new crates. Documentation nit; the gate is correct."
  disposition: accepted
```
