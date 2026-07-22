---
author: architect
responsible: architect
milestone: v14.0
status: complete
verdict: PASS
grounding: HIGH (code re-read + fresh full test battery re-run by the driver at close)
parent_artifacts:
  - .planning/PROJECT.md
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/80..83/{SUMMARY,VERIFICATION}.md
  - .planning/SECURITY-REVIEW-v14.md
---

# MILESTONE-AUDIT — v14.0 Race / TOCTOU business-logic detection

**Verdict: PASS** (HIGH grounding). All 10 requirements validated; the built system refines the
milestone intent; default single-static-musl binary byte-unchanged; independent security review
PASSED (0 High/Critical); `debt=0` at build close. Two accepted, non-blocking Info debts recorded
below. Audited at HEAD `fff4bf7` (+ uncommitted close artifacts: SECURITY-REVIEW-v14, MAP.md addendum,
this audit).

## Milestone intent (the refinement target)

Add the **last-remaining oracle in the business-logic cluster** — concurrent-request **race / TOCTOU**
detection — over the shipped HTTP + protocol surface, through the **ONE gated `Harness`**, reusing the
v2 detect engine, the v8 pure-statistical-verdict discipline, the v5 relational identities, and the
§9.3 honest capability lattice. Completes the cluster after v11 (typed-invariant) + v12 (workflow +
source-to-sink). ONE new off-by-default feature `race = ["inject"]` (composition only, **zero new
crates**); single-static-musl default binary byte-unchanged; honest §9.3 coverage + firing negative
controls. Structural scope ceiling (research-locked): **naive concurrent burst over HTTP/1.1 only**
(HTTP/2 single-packet BANNED — no `h2`; last-byte-sync REJECTED — would need a second raw-socket egress
that breaks the one-chokepoint invariant); reliable only for coarse (multi-ms) single-endpoint races.

## Refinement check — does the concrete system satisfy the abstract intent?

**Yes — grounded in code re-read at close, not summaries.** The load-bearing integration point is
`Harness::race_burst` (`src/detect/harness.rs`): it issues K concurrent sends via
`futures::future::join_all` over the borrowed `&self`, and **every branch goes through the EXISTING
private `inject_as_gated` gate chain** (scope → method → destructive → budget → rate → send). There is
no second egress door — the driver re-confirmed this at close: the `race,test-bypass` send-monopoly
battery **fires** (4 controls FAIL by design, including `race_burst_body_no_direct_egress` and the
`review03` recursive scan over `src/detect/race/**`), and passes clean without the bypass. The burst
draws from a **reserved `RaceBudgets` partition** (metered at gate 4, never touching
`ScanConfig::budget`), so concurrency cannot starve the shared detect budget. The two firing families
are real `Detector` trait impls (`impl Detector for RaceLimitOverrunDetector` at `limit_overrun.rs:163`
with a genuine `fn run`; the duplicate-resource oracle mirrors it) — `RESERVED_RACE_FAMILIES` is now
empty, so both v14 families resolve to real oracles, not honest-`Unavailable` placeholders. Verdicts
are decided by the **pure** `RaceContract::verdict -> RaceVerdict{Firm,Tentative,NotObserved}` (a
distinct enum, not `Confidence`; deterministic, no wall-clock). The milestone's central claim — race
detection through the one gated chokepoint, honest and gated — is realized in the substrate.

## Requirements coverage — 10/10 validated

| REQ | Phase | Status | Evidence (driver-verified at HEAD) |
|-----|-------|--------|-----------|
| RACE-01 (race_burst concurrent primitive + reserved budget + distinct identities) | 80 | ✅ | net-free rendezvous concurrency spike (concurrent passes / serialized deadlock→FAIL, logical arrival count); reserved `RaceBudgets`; round-robin identities + single-identity `Degraded` note |
| RACE-02 (pure verdict / distinct `RaceVerdict`) | 80 | ✅ | `RaceContract::verdict` byte-identical over synthetic vectors; `RaceVerdict` distinct enum; no `Instant`/RNG |
| RACE-05 (candidate-exclusion FP spine) | 80 | ✅ | `is_race_candidate` drops read-only/idempotent/append-only; idempotent GET → no candidate |
| RACE-03 (limit-overrun Firm CWE-367 + discriminating control) | 81 | ✅ | Firm on reproducible `accepted_count > limit` (deterministic redeem-once rendezvous); locked atomic-CAS control does NOT fire; spaced width-1 control == baseline on the SAME fixture |
| RACE-06 (destructive gate + knobs + rate-limit) | 81 | ✅ | `PolicyBlocked` without `--allow-destructive`; `--race-k` cap 30 / `--race-rounds` floor 2 / `--race-margin`; `--rate-limit`→`Degraded` + MI-1 no-stall (shared budget untouched); connection warming |
| RACE-04 (duplicate-resource Firm CWE-362 + Declared balance) | 82 | ✅ | Firm on duplicate ids (create-unique rendezvous); unique-per-request control no-fire; balance-TOCTOU Declared-only (`--invariants` carrier), Tentative, anti-inference guard in both compositions |
| OUT-17 (honest §9.3 coverage + serialization) | 83 | ✅ | JSON/NDJSON/SARIF 2.1.0 round-trip (`tests/race_output.rs`); every applicable status; `discovery_only` N/A; Degraded on observable proxies (distinct-conn count declared non-observable); CWE set {362,367} never 840; `Unavailable` when race off |
| SEC-16 (send-monopoly + redaction + hygiene) | 80/81/83 | ✅ | `race_burst`-body-scoped + `race/**` path-scoped monopoly scans fire under `test-bypass`; `redact.rs` scrubs Set-Cookie/token/Bearer/PII; planted secret never reaches serialized output |
| BUILD-27 (byte-unchanged default + banned-dep + nm cfg-coverage) | 80/83 | ✅ | cargo-tree sha256 `a7753795…` unchanged; Cargo.lock diff empty (zero new crates); nm cfg-coverage 4/4; banned-dep-gate `race`+`race,proto` (not `race,multistep`) + firing control |
| BUILD-28 (determinism + release + docs) | 83 | ✅ | net-free deterministic suite (logical counts, `#[ignore]` on scheduler-timed); musl static-PIE release default+race (shas recorded; clean-rebuild bit-reproducibility CI-mandatory); README + docs/ARCHITECTURE refreshed |

## Independent verification performed by the driver

Every phase's load-bearing claims were re-verified by an independent qa subagent at its commit (NOT
trusted from the SUMMARY), and the driver re-ran the full battery firsthand at close:

- **Keystone byte-unchanged** at close (driver-re-run): `cargo tree -e no-dev` sha256 ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; `git diff HEAD -- Cargo.lock`
  empty (zero new crates); nm cfg-coverage proves the default rlib carries none of the race symbols.
- **Suite totals at close** (driver-re-run): default **375/0**, `--features race` **520/0**,
  `--features race,proto` **539/0**.
- **Send-monopoly firing control** (driver-re-run): `--features race,test-bypass` → 4 controls FAIL by
  design (`race_burst_body_no_direct_egress`, `review03` over `race/**`, evo, protocol) = the negative
  control genuinely works; clean without the bypass.
- **Phase centerpieces** (per-phase independent qa): concurrency spike + reserved-budget non-starvation
  (P80); limit-overrun Firm + discriminating control + redaction firing (P81); duplicate-resource Firm
  + Declared-only balance anti-inference + the **forced-and-honest** proto-gating judgment (P82);
  OUT-17 round-trip + banned-dep firing control + musl static-PIE (P83).
- **Security battery** (this close, independent security-engineer): send-monopoly UPHELD; destructive
  opt-in; reserved-budget non-starvation (lock-free AcqRel); credential/PII hygiene; honesty/no-overclaim;
  supply-chain clean — verdict PASS, 0 High/Critical (SECURITY-REVIEW-v14.md).

## Friction the process caught (health signal)

The verify/audit spine did real work — not a rubber-stamp:
- **P82 surfaced a genuine composition constraint** the naive plan missed: the Declared `--invariants`
  carrier (`surface.declared_invariants`) is proto-gated at the type level, so the balance-TOCTOU leg
  could NOT ship under bare `race` without breaking the byte-unchanged-default / locked
  `race=["inject"]` invariants. The runner recorded it as a forced gating decision; the independent
  verifier scrutinized it against the four shipped v11 detectors and confirmed **forced-and-honest** —
  the leg is `#[cfg(feature="proto")]`, full behavior under `race,proto`, dormant + trivially
  anti-inference-safe under bare `race`, with the operator/output composition documented honestly. This
  is the audit catching a real architectural seam, not a rubber stamp.
- The security review returned two **Info** items (accepted debt), not a clean-sweep silence.

## Debts — accepted, non-blocking (tracked)

- **F-SEC-v14-01 — RoE residue (Info, accepted).** The race families succeed by issuing K
  state-changing sends (over-redeem / duplicate create), so successful detection genuinely mutates
  target state; residue is real and operator-owned. Correctly gated behind `--allow-destructive`
  (early `PolicyBlocked`) and bounded (`RACE_K_CAP=30`, budget-metered). Intended gated capability,
  documented in the RoE/module headers — not a defect.
- **F-SEC-v14-02 — send-monopoly scans are token-literal greps (Info, accepted).** The
  `race_burst`-body + `review03` monopoly scans are text/token-literal (deterministic SMTC-spec
  companions). A hypothetical NEW egress helper added inside the scan-exempt `harness.rs` and called
  from `race_burst` would evade both — a pre-existing grep-guard completeness property, with risk
  confined to the already-trusted sender. A future SMTC dataflow assertion closes it. Non-blocking.

## Verdict

**PASS (HIGH grounding).** v14.0 ships race/TOCTOU detection as designed: the concurrent burst runs
through the ONE gated chokepoint in real code, both firing families are real oracles with discriminating
negative controls, verdicts are pure and deterministic, coverage is honest (Degraded on observable
proxies only; balance-TOCTOU Declared-only), the default binary is byte-unchanged, and no safety
invariant regressed. The security review passed with only two Informational, accepted items. The
business-logic cluster (v11 typed-invariant + v12 workflow/source-sink + v14 race) is complete.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-AUDIT-v14
  kind: release_gate
  gates_subject: milestone-v14.0
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - re-read the race_burst -> inject_as_gated integration + real Detector oracles (not the SUMMARY)
    - re-ran full battery at close (default 375/0, race 520/0, race,proto 539/0)
    - re-confirmed byte-unchanged (cargo-tree sha a7753795, Cargo.lock diff empty) + monopoly firing control
  evidence_refs:
    - E-AUDIT-v14-byte-unchanged
    - E-AUDIT-v14-suite-totals
    - E-SEC-v14-monopoly
```

```yaml
finding:
  record_author: architect
  accountable_owner: architect
  id: F-AUDIT-v14-proto-gating
  subject_ref: .planning/phases/82
  finder: architect
  kind: other
  severity: low
  statement: "The Declared balance-TOCTOU leg is #[cfg(feature=proto)] because the --invariants carrier (surface.declared_invariants) is proto-gated at the type level; un-gating would break the byte-unchanged default and the locked race=[inject] fork. Independently judged forced-and-honest against the four shipped v11 detectors: full behavior under race,proto, dormant + anti-inference-safe under bare race, composition documented. Not a gap."
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: architect
  id: F-SEC-v14-02
  subject_ref: tests/sec_regression.rs
  finder: security-engineer
  kind: other
  severity: info
  statement: "Send-monopoly scans (race_burst body-scan + review03) are token-literal greps; a hypothetical new egress helper inside scan-exempt harness.rs called from race_burst would evade them. Pre-existing grep-guard completeness property, risk confined to the already-trusted sender; a future SMTC dataflow assertion closes it."
  disposition: accepted
```
