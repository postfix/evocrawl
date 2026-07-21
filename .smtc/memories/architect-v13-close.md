---
slug: architect-v13-close
created_at: 2026-07-21T16:17:25Z
modified_at: 2026-07-21T16:17:25Z
---
v13.0 Evolutionary API/schema operation discovery — SHIPPED+CLOSED 2026-07-21 (autonomous run, phases 74-79). HEAD c0b2242 (close), code HEAD 3b688b9. 12/12 reqs (DISCOVER-01..07, FIT-01, OUT-16, SEC-15, BUILD-25/26). default 370 / discover 528-529 / persist,discover 539; keystone sha a7753795 byte-unchanged; banned-dep 10/10; determinism 5/5; security review PASS (2 Info); MILESTONE-AUDIT PASS.

KEY LESSONS:
1. The honesty floor earned its keep: P76 shipped THREE inaccurate self-reports across two gap-closure passes — the load-bearing one (SC4) was a stub adapter hiding that the real openapi execute charged the SHARED detect budget via replay_as (discovery could starve XSS/IDOR). Fix: execute_for_discovery -> replay_as_metered (reserved DiscoveryBudget partition; detect budget structurally unreachable) + a real-adapter invariant test. ALWAYS re-verify a runner's 'passed' against disk; stub-passing tests are the #1 way a gap hides.
2. P77 (the one HIGH-risk phase, RT-01 op-level loop closure touching Engine::run) landed clean — the op-level dependency-ordered pass is cfg-gated + RNG-free (does NOT advance ChaCha) so v3 determinism + byte-unchanged hold. Pattern: additive cfg-gated pass in a hot loop, RNG-free, mirrored in the persist path.
3. FIT-01 ablation: a pre-registered threshold is only as good as a DISCRIMINATING fixture. v1 (keys 67% of pool) was a ceiling effect (blind found them by chance, delta=1); v2 (keys 25%) gave delta=6. Post-hoc fixture fix on a single seed is 'moderate' robustness — pre-register the fixture DESIGN, not just the threshold, and use multi-seed next time.

HARNESS REALITY (this env): anvil-cc spawn is BROKEN (Bun missing) — autonomous phase-runners ran the engineer/qa/security spans IN-BAND, so canonical per-phase gate_result witnesses (anvil-code-reviewer/qa/adversarial-tester/security-engineer) are MISSING on the ledger (D-1). Compensating control: driver re-verified every phase. ALSO: subagent spawning hit a usage-limit 403 mid-close — security review + docs done in-band. When spawn is unavailable, budget for in-band close work.

NEXT: no v14.0 defined. Deferred cluster: race/TOCTOU; spec-free grammar inference (full RESTler grammar); soap/grpcweb/asyncapi discovery normalize/correlate; secret-in-JS-bundle scan; Firm-witness persistence tier; non-Linux release. Co-driver picks.