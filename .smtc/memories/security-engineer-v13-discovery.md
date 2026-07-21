---
slug: security-engineer-v13-discovery
created_at: 2026-07-21T16:36:44Z
modified_at: 2026-07-21T16:36:44Z
---
v13.0 Evolutionary API/schema operation discovery — security review PASSED (0 High/Critical/Medium; 2 Info). Reviewed at HEAD 3b688b9.

SECURITY INVARIANTS UPHELD (all re-verified with a fresh test battery):
1. Send-monopoly: every discovery send rides the ONE gated Harness (replay_as/replay_as_metered/inject_json_read[_metered]/ws_send); NO new send-class/door. sec_regression 8/8 green + 3 controls FIRE under discover,test-bypass (evo/protocol/detect; _discover_bypass_direct_send at src/evo/discover.rs:1215).
2. Budget non-starvation (DISCOVER-03/RT-13/locked-#7): discovery spends a RESERVED DiscoveryBudget partition via execute_for_discovery->replay_as_metered; NEVER the shared detect budget. THE load-bearing gap of the milestone: a StubAdapter in tests hid that the REAL openapi execute charged the shared detect budget via replay_as (discovery could starve XSS/IDOR). Caught on driver re-verification (P76 SC4, twice-gap-closed). LESSON: a stub adapter whose execute returns canned echoes makes a 'detect-budget-untouched' assertion pass TRIVIALLY — always add a REAL-adapter invariant test for budget/side-effect isolation.
3. False-Firm prevention: >=2-of-3 statistical reachability (K=3, high-entropy run-scoped token) + calibrated-only fitness reward (ghost-op => calibrated_ops=0 => Degraded, no false Firm).
4. Anti-inference: DiscoveryProvenance + DiscoveryEvidence closed enums, NO TraceInferred variant.
5. Destructive-gate: two layers — harness DESTRUCTIVE_METHODS gate (allow_destructive) + classify_probe PolicyBlocks non-idempotent ops BEFORE the K=3 discriminator fires.
6. Hygiene: discriminator token minted->sent->checked->discarded, never stored; no secret/token in JSON/NDJSON/SARIF.
7. Supply chain: zero new crates; banned-dep 10/10 incl. parser-generator block (pest/lalrpop/peg); hand-rolled type inference (no grammar crate). Default binary byte-unchanged (sha a7753795).

WITNESS NOTE: security_relevant is satisfiable at MILESTONE scope — a single SECURITY-REVIEW-v{N}.md with a gate_result{evaluator: security-engineer} under an EXACT ## Records heading witnesses every security_relevant phase of that milestone (anvil ledger milestoneScopeGates). No per-phase security record needed.