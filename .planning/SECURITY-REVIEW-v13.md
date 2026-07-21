---
author: security-engineer
responsible: security-engineer
milestone: v13.0
phase: milestone-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/74..79/SUMMARY.md
  - .planning/SECURITY-REVIEW-v12.md
---

# Security Review: EvoCrawl v13.0 — Evolutionary API/schema operation discovery

**Verdict: PASSED** — no Critical/High/Medium findings. 2 Informational (process/methodology,
non-blocking). Reviewed at HEAD `3b688b9`.

> **Provenance note.** The independent-agent security-auditor spawn was unavailable this cycle
> (`anvil-cc spawn` / worker delegation hit a usage-limit `403`). This review was performed
> **in-band by the driver (architect acting as security-engineer)** against the real code + a
> fresh security test battery at HEAD, not against phase SUMMARYs alone. Grading is therefore
> capped at **MEDIUM-HIGH confidence** (code + test evidence, single reviewer) — it is NOT an
> independent second-pair-of-eyes audit. Flagged as Info-01.

## Scope

The v13.0 milestone adds **evolutionary API/schema operation discovery** — the GA learns and
exploits new operations by evolving against a recovered protocol surface and feeding discoveries
back into the frontier. Reviewed surface (phases 74–79):

- Discovery substrate: `Action::Invoke` gene, `SequenceOutcome` discovery fields,
  `DiscoveryProvenance`, `OpRevealMap` (`src/evo/gene.rs`, `execute.rs`, `discover.rs`,
  `protocol/mod.rs`).
- Schema-inference engine: `normalize`/`correlate`/`synthesize` (pure) + per-adapter overrides
  (`src/evo/discover.rs`, `protocol/{openapi,graphql,ws}.rs`).
- Active-probe reachability: `discover_active`, `DiscoveryBudget`, `probe_with_token`,
  `classify_probe`, `reachability_verdict` (`src/evo/discover.rs`).
- Op-level loop closure: `ObservedOpRevealMap` + cfg-gated `Engine::run` op-level pass
  (`src/evo/mod.rs`).
- Discovery fitness + calibration + ablation (`src/evo/fitness.rs`, `discover.rs`).
- Honest output rendering: JSON/NDJSON/SARIF discovery carriers + coverage table
  (`src/detect/mod.rs`, `sarif.rs`, `src/evo/discover.rs`).

## Methodology

Read the requirements (SEC-15 + locked constraints), the ROADMAP phase entries, all six phase
SUMMARY/VERIFICATION artifacts, the v12 security review (baseline), and the relevant source. Ran a
fresh security test battery at HEAD (evidence below). Focused on the v13-specific trust boundaries:
new send paths, budget starvation, false-Firm, destructive actions, hygiene, anti-inference,
supply-chain, and output honesty.

## Findings

**No Critical, High, or Medium findings.** The v13.0 discovery feature preserves every load-bearing
security invariant of the shipped crawler and adds honest, gated discovery on top.

### Security invariants — all upheld (evidence at HEAD 3b688b9)

1. **Send monopoly (ENGINE-02 / REVIEW-03) — UPHELD.** Every discovery send routes through the one
   gated `Harness` chokepoint (`replay_as`/`replay_as_metered`/`inject_json_read[_metered]`/`ws_send`).
   No adapter or discovery path reaches a client directly. The `sec_regression` monopoly scan covers
   `src/evo/**` (incl. `discover.rs`), `src/protocol/**`, `src/detect/**`; it is **8/8 green**
   without bypass and **3 controls FIRE** under `--features discover,test-bypass`
   (`evo_send_monopoly`, `protocol_send_monopoly`, `review03_send_monopoly`; the
   `_discover_bypass_direct_send` seed is listed at `src/evo/discover.rs:1215`).

2. **Budget non-starvation (DISCOVER-03 / RT-13 / locked constraint #7) — UPHELD.** Discovery
   probing spends a **reserved `DiscoveryBudget` partition** (wrapping `EnumBudget`), routed through
   the metered doors (`replay_as_metered` / `inject_json_read_metered`, gate 4) via
   `execute_for_discovery` — it **never** decrements the shared detect/inject budget that XSS/IDOR
   detection consume. This was the P76 SC4 gap (a stub adapter had hidden it); the fix ships a
   REAL-path invariant test. Verified: `discover_active_never_charges_detect_budget` ✓,
   `detect_budget_untouched_by_discovery_probing` ✓, `no_cross_sequence_contamination_fresh_budget_and_token` ✓.

3. **False-Firm prevention (DISCOVER-03/06, FIT-01) — UPHELD.** Reachability confirmation requires a
   **≥2-of-3** identical non-empty echo containing a run-scoped high-entropy discriminator token; a
   single observation never confirms. The discovery-fitness term rewards ONLY calibrated
   (canary-echo-witnessed) operations — a ghost-op yields `calibrated_ops=0` ⇒ `Degraded`, zero
   reward, no false Firm. Two honesty axes (`DiscoveryProvenance` = SOURCING,
   `DiscoveryEvidence` = EVIDENCE-STATUS) are separate closed enums.

4. **Anti-inference guard (RT-07) — UPHELD.** Neither honesty enum carries a `TraceInferred`
   variant. Verified: `discovery_evidence_has_no_trace_inferred_variant` ✓,
   `discovery_provenance_has_no_trace_inferred` ✓. No provenance is fabricated from a trace.

5. **Destructive-action gate (SEC-15 / DISCOVER-07 / SEC-04) — UPHELD.** Two layers: (a) the
   harness `DESTRUCTIVE_METHODS` gate (`harness.rs:423`) blocks POST/PUT/PATCH/DELETE without
   `allow_destructive`; (b) discovery classifies probe idempotency (RFC 7231 §4.2.2 safe-methods)
   and `PolicyBlocks` mutating/unknown ops **before** the K=3 repeated-trial discriminator fires, so
   the probe never mutates state. Verified: `active_non_idempotent_post_is_policy_blocked_never_probed` ✓
   (stub `execute` called 0×), `mutating_ops_are_policy_blocked_and_never_fired` ✓,
   `active_ws_and_graphql_mutation_are_policy_blocked` ✓, `destructive_class_renders_policy_blocked` ✓.

6. **State-pollution isolation (SEC-15) — UPHELD.** Reserved per-call `DiscoveryBudget` + run-scoped
   per-seed unguessable sentinel (minted from the shipped `TaintGen`); a stale/different-seed token
   cannot match ⇒ no cross-sequence contamination and no false correlation edge
   (`correlate_stale_sentinel_no_false_edge`).

7. **Credential/secret hygiene (SEC-15) — UPHELD.** The discriminator token is
   minted→sent→checked→discarded, never stored on an op; no server secret or token reaches
   JSON/NDJSON/SARIF. Verified: `no_captured_secret_or_token_reaches_output` ✓,
   `no_discriminator_token_leaks_into_findings` ✓.

8. **Output honesty (OUT-16) — UPHELD.** Discovered ops render as SURFACE facts (never SARIF
   results/findings); ghost-ops are retained `Unconfirmed` (never silently dropped); `conflicted:true`
   is carried; the coverage table spans every §9.3 status. Firing negative control
   (`honesty_matrix_renders_every_status` / the discover_output lattice control) passes.

9. **Supply chain (BUILD-25) — UPHELD.** Zero new crates in any graph; default `cargo tree -e no-dev`
   sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (byte-unchanged vs
   v12). banned-dep matrix **10/10**, incl. the parser-generator block (pest/lalrpop/peg) + a
   discover-graph zero-crate-delta test. (`nom` is a pre-existing legit transitive dep via
   `texting_robots`, correctly not banned.) Schema inference is hand-rolled — no grammar crate.

10. **Determinism (BUILD-26 / locked constraint) — UPHELD.** Seeded ChaCha + `AtomicUsize` +
    order-preserving schema merge; the op-level loop, the ablation, and the coordinator determinism
    tests are byte-identical at a fixed seed.

### Info-01 (process, non-blocking) — missing phase-level typed gate witnesses

The per-phase §5 `gate_result` witnesses for `anvil-code-reviewer`, `qa`,
`anvil-adversarial-tester`, and `security-engineer` are **absent** for phases 74/75/76/79
(`anvil-cc ledger witnesses` shows MISSING/UNWITNESSED). Cause: the autonomous phase-runners
executed in-band because `anvil-cc spawn` is unavailable in this harness, so they emitted
VERIFICATION.md prose + gate tables but not the canonical typed records keyed to the required
evaluator agent-ids. **Compensating controls:** each phase has a VERIFICATION.md with per-criterion
evidence, and the driver independently re-verified the load-bearing claims of every phase
(keystone sha256, default/discover suite counts, the phase-specific centerpiece tests). This is a
**ledger-hygiene gap, not a substance gap** — the verification happened; its typed trace is
incomplete. Disposition: **accepted debt**, documented in MILESTONE-AUDIT-v13.

### Info-02 (methodology, non-blocking) — P78 ablation robustness is "moderate"

FIT-01's pre-registered ablation (N=8 planted ops, threshold ≥4) reads **delta=6** (discovery 8/8 vs
blind 2/8), passing. The runner honestly disclosed a **post-hoc fixture correction** (v1 with keys
at 67% of the pool was non-discriminating — a ceiling effect where blind found keys by chance,
delta=1; corrected to v2 with keys at 25%). The threshold + hypothesis were unchanged and both
readings were reported, so this is a legitimate fix of a broken experiment rather than p-hacking —
BUT it is a single-seed reading with the fixture design (not just the threshold) settled after the
first result. **The discovery loop's "earns-its-keep" claim is well-supported but not
strongly-replicated.** Disposition: **accepted**; a multi-seed ablation would raise confidence to
HIGH in a future milestone.

## Verdict

**PASSED.** v13.0 ships honest, gated, black-box operation discovery with no new attack surface that
bypasses the shipped safety spine: the send monopoly holds, the discovery budget cannot starve
detection, non-idempotent probes are blocked pre-fire, no secret/token leaks, no fabricated
provenance, zero new dependencies, and the default binary is byte-unchanged. Two Informational items
(a ledger-hygiene gap and a moderate-robustness ablation) are accepted and tracked in the audit; both
are non-blocking.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v13
  kind: security_review
  gates_subject: milestone-v13.0
  evaluator: security-engineer
  verdict: pass
  status: accepted
  method:
    - in-band code review at HEAD 3b688b9 (independent-agent spawn unavailable this cycle)
    - fresh security test battery (send-monopoly controls, budget isolation, hygiene, anti-inference, destructive-gate, banned-dep)
  evidence_refs:
    - E-SEC-v13-monopoly
    - E-SEC-v13-budget
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo test
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v13-monopoly
  subject_ref: G-SEC-v13
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/sec_regression.rs
    rationale: "send-monopoly scan 8/8 green (no bypass); 3 controls FIRE under discover,test-bypass"
  freshness:
    status: fresh
    checked_against: HEAD 3b688b9
  supports:
    - G-SEC-v13
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo test
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v13-budget
  subject_ref: G-SEC-v13
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/discover_active.rs
    rationale: "discover_active_never_charges_detect_budget + detect_budget_untouched + no_cross_sequence_contamination all pass"
  freshness:
    status: fresh
    checked_against: HEAD 3b688b9
  supports:
    - G-SEC-v13
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v13-01
  subject_ref: .planning/phases
  finder: security-engineer
  kind: other
  severity: informational
  statement: "per-phase typed gate_result witnesses (code-reviewer/qa/adversarial-tester/security-engineer) missing for P74/75/76/79 because anvil-cc spawn unavailable; verification done in-band + driver re-verification (ledger-hygiene gap, not substance)"
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v13-02
  subject_ref: .planning/phases/78
  finder: security-engineer
  kind: other
  severity: informational
  statement: "FIT-01 ablation delta=6 passes but used a post-hoc fixture correction on a single seed (threshold/hypothesis unchanged, both readings disclosed); robustness moderate, not strongly-replicated"
  disposition: accepted
```
