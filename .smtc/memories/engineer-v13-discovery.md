---
slug: engineer-v13-discovery
created_at: 2026-07-21T16:45:21Z
modified_at: 2026-07-21T16:45:21Z
---
v13.0 discovery subsystem (phases 74-79, feature=discover) — implementation patterns that passed code review:

CFG-GATING FOR BYTE-UNCHANGED DEFAULT: whole module gated via '#[cfg(feature="discover")] pub mod discover;' (src/evo/mod.rs:35). Every new struct field is BOTH #[cfg(feature=discover)] AND #[serde(default, skip_serializing_if=...)] so proto-only readers tolerate records and default output stays byte-identical (RecoveredOperation.provenance/inferred_schema/evidence_status; SequenceOutcome.calibrated_ops/correlated_links; ScanReport.discovered_operations/discovery_links/discovery_coverage; Weights.w_discover). Fitness score() uses a shadow binding 'let f = <5-term>; #[cfg(discover)] let f = f + calibrated_ops*w_discover; f' — trivial 'let f=expr;f' under default. Verified: default sha a7753795, default 370, cfg-cov 2/2.

ADDITIVE PASS IN Engine::run: op-level dependency-ordered insertion (dependency_ordered_op) wired into run AND its persist mirror as IDENTICAL cfg-gated blocks (mod.rs:377-432 and 524-570) so PERSIST-03 byte-identical resume holds. The pass is RNG-FREE — never touches self.rng / never advances the ChaCha stream — so determinism is preserved (5/5 regression). Executor::observed_op_reveal() default None keeps backends dormant.

METERED-DOOR BUDGET ROUTING (RT-13 non-starvation): discovery probes must NOT charge the shared detect budget. probe_with_token calls adapter.execute_for_discovery(&msg, harness, budget.as_enum_budget()) — NOT adapter.execute. openapi override routes harness.replay_as_metered(owner,candidate,budget); graphql routes inject_json_read_metered — gate 4 spends the RESERVED EnumBudget partition. LANDMINE (P76 SC4 gap, caught by driver): the FIRST cut called adapter.execute whose real impl routed replay_as (shared budget) => double-charge/starvation. A StubAdapter test masked it. Lesson: test budget routing against the REAL adapter send path, not a stub.

HAND-ROLLED TYPE INFERENCE, NO GRAMMAR CRATE: detect_type + is_uuid_canonical/is_email/is_ipv4 are shape checks; InferredType lattice Uuid<Email<Ipv4<Int<String (String=catch-all, conservative=low FP). Determinism from serde_json::Map=BTreeMap sorted iteration. RT-06 conflict: resolve_conflict prefers stricter + conflicted:true; freeze_schema retains ghost-params (required=false), never drops.

HONESTY SPINE: two orthogonal axes DiscoveryProvenance (SOURCING) + DiscoveryEvidence (EVIDENCE-STATUS), both closed enums with NO TraceInferred variant (RT-07 compile guard), both #[default] to the weakest (Observed/Unconfirmed). reachability_verdict requires >=2-of-3 full-token containment (1-of-1 => Probed never Confirmed). All ops RETAINED (ghost => Unconfirmed). SARIF renders discovered ops as run-level PropertyBags, NEVER as results (a discovered op cannot masquerade as a vuln). Fitness rewards ONLY calibrated_ops (canary-witnessed), never recovered_ops => no false Firm.

DEFENSIVE PARSING: discover.rs has ZERO unwrap/expect/panic/index — all parse via ?/let-else/.ok(); malformed JSON in correlate_observations skipped via let-else; failed send => Err(_)=>Vec::new() (honest miss). Send monopoly: all I/O via ProtocolAdapter::execute/execute_for_discovery -> Harness; _discover_bypass_direct_send negative control is #[cfg(feature=test-bypass)] only.