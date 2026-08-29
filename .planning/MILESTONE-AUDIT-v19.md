---
author: architect
responsible: architect
milestone: v19.0
kind: milestone_audit
verdict: PASS
grounding: HIGH
date: 2026-07-24
parent_artifacts: [ROADMAP.md, REQUIREMENTS.md, "phases/107..111/*", SECURITY-REVIEW-v19.md]
---

# Milestone Audit — v19.0 evolutionary undocumented-operation discovery

**Refinement question (does the concrete system satisfy the abstract intent?):** v19.0's
milestone intent (co-driver FORK-0 lock): *reuse the shipped evolutionary GA engine to actively
SEARCH for undocumented operations / parameters / schema-fields on the recovered OpenAPI/REST +
GraphQL surface — a new candidate/gene-source + a fitness term + a Confirmed-only-on-differential
-witness oracle steering the EXISTING populations; NOT a second search engine.* The built system
**refines that intent faithfully** — reuse-not-rebuild held (zero new search engine, zero new
`[dependencies]`, zero new lattice variant, DEFAULT dep-graph sha unchanged), and the honesty
spine (quarantine → calibrated oracle → confirmed-only reward/fold-back) is real and gate-enforced.

**Grounding = HIGH.** This audit rests on the driver's own per-phase re-verification against CODE
REALITY (not the phase SUMMARYs): dep-graph sha re-computed, the load-bearing tests re-run, the
musl release binary inspected (`file`/`ldd`), and the independent security review executed. cargo
is authoritative (OMP `agents_installed:false`).

## Requirement traceability (100% mapped, evidence driver-verified)

| Req | Intent | Phase | Shipped evidence (driver-verified) | Status |
|---|---|---|---|---|
| UNDOC-01 | opt-in undocumented gene-source, quarantined | 107 | `seed_undoc_op_genes` mints REST+GraphQL guessed genes; `--undoc-discovery` OFF by default; ✎RT-B1 quarantine (non-canary bindings + executor guard) — `discover_undoc_quarantine` 5/5 (+ discriminating control) | ✅ |
| UNDOC-03 | REST Confirmed-witness calibrated differential | 108 | `undoc_oracle_confirm` (K≥3 miss-set variance; ≥2-of-3 param reflection + non-param control; 405-vs-404 method) — `discover_undoc_oracle` 7/7 (paired positive + firing negatives + discrimination); `confirm_reachable`/`status!=404` spec path untouched | ✅ |
| UNDOC-04a | GraphQL field-existence → Confirmed | 109 | type-error differential (D107-U1 suggestion-independent set); first-ever GraphQL query-field `Confirmed`; `parse_field_suggestions` source-only — `discover_undoc_graphql` 9/9; `discover_witness` 4/4 (v15 unregressed) | ✅ |
| UNDOC-04b | GraphQL argument binding + reflection | 109 | `graphql_synthesize` now renders arg VALUES (was discarded); arg-reflection Confirmed when discovered, honestly `Degraded` when thin — never conflated with 04a | ✅ |
| UNDOC-02 | novel-surface fitness steering | 110 | `#[cfg(discover)] w_novel_ops` appended via `let-f` rebind (never `let mut f`); default fitness PROVEN byte-stable (`evo_value_gate` 7/7 + `evo::fitness` lib 5/5); only-confirmed-rewarded; in-phase ablation Δ=24.0 attributable | ✅ |
| UNDOC-05 | cooperative fold-back into frontier + detect surface | 110 | confirmed-only fold-back, `Guessed`-tagged, `(method,path)` non-collision with spec ops; unconfirmed never fold — `discover_novel_fitness` 5/5 | ✅ |
| OUT-21 | honest two-axis output round-trip | 111 | Confirmed/Unconfirmed(→NotObserved)/Degraded/PolicyBlocked + `Guessed` provenance round-trip JSON/NDJSON/SARIF 2.1.0 (surface facts, not results); honest per-family ceiling; zero new lattice variant — `discover_output` 12/12 | ✅ |
| SEC-20 | send-monopoly / read-safe / scope-SSRF / budget partition | 107, 111 | ONE gated chokepoint; all probes ride `replay_as_metered`/`inject_json_read_metered`; reserved `DiscoveryBudget`, detect budget untouched — `sec_regression` 17/17 (GATE) + FIRES under `test-bypass`; independent review PASSED | ✅ |
| BUILD-35 | dep-graph-unchanged default + nm cfg-coverage + banned-dep | 107, 111 | DEFAULT `cargo tree -e no-dev` sha256 == `a7753795b130…c6f34` unchanged; `discover_cfg_coverage` 2/2 (zero discover-only symbol leak); `banned_dep_gate` 16/16 | ✅ |
| BUILD-36 | comprehensive E2E witness | 111 | `discover_undocumented` 9/9 — production adapters over real `*_metered` doors; ON reaches op C + field Confirmed (=2), OFF=0 (attributable ablation isolating `w_novel_ops` from D110-DOUBLE-CREDIT); full firing controls; reserved-budget-spent + detect-untouched; fixed-seed byte-identical | ✅ |

## Locked invariants — held (driver-verified)

- DEFAULT dep-graph sha `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` **unchanged**; `Cargo.lock`/`Cargo.toml` diff **empty** (zero new dependency).
- **Zero new lattice variant** — `DiscoveryProvenance::Guessed` is a `#[cfg(discover)]` VALUE, not a `CapabilityStatus` variant.
- **ONE gated send chokepoint** — send-monopoly GREEN (17/17) and non-vacuous (fires over the new `src/evo/**` + `src/protocol/**` files under `test-bypass`).
- **Black-box / read-safe** — undoc probes GET/read-classified; discovered mutating ops + GraphQL mutation/subscription `PolicyBlocked` by construction.
- **Quarantine** — unconfirmed guessed candidates never confirm/reward/fold/become findings (security-lens verified).
- Full suites: **default 401 / 0 failures; discover 684 / 0 failures**. `debt=0`.
- musl static-PIE release (default + discover) — binary inspected: `ELF static-pie linked, stripped, ldd: statically linked` (reproducible-hash leg = documented CI-only carried caveat).

## Ratified deviations (co-driver approved 2026-07-24, both toward honesty)

- **D108-METHOD** — method-widening confirmed via a **405-vs-404 STATUS differential**, not the roadmap-drafted 405/`Allow`-header (the shipped observation retains no headers; `retain_headers` excludes `Allow`). More conservative; Allow-header would expand the narrow `retain_headers` harness mechanism. OUT-21 output ceiling states this truthfully. **Ratified as-is.**
- **D110-DOUBLE-CREDIT** — a confirmed undoc op is rewarded by both `w_discover` (via `calibrated_ops`) and `w_novel_ops`; emergent from two individually-roadmap-specified paths, fires only under opt-in `--undoc-discovery`. `w_novel_ops` contribution isolable (Δ=24 of the 48 ON-vs-OFF advantage). **Ratified as-is.**

## Security posture

Independent security review (`.planning/SECURITY-REVIEW-v19.md`) = **PASSED** — no finding ≥ medium;
all 7 locked invariants upheld (HIGH grounding: source read + cargo/git executed). Two **INFO-level
defense-in-depth notes**, accepted (non-blocking, not v19 regressions):
1. GraphQL 04b arg NAME rendered unquoted — but the VALUE is JSON-escaped and the arg name is the
   tool's own constant (`GRAPHQL_ARG_PREFIX+"filter"`), never attacker-derived; same class as the
   accepted v18 LOW-01. Optional hardening if ever server-sourced.
2. Unlimited reserved budget bounds undoc egress by candidate-cap × generations when
   `--evo-max-requests=0` — mirrors pre-existing unlimited-detect-budget operator semantics; hard
   bound when `>0`, never starves detect. Documented in README RoE guidance.

## Carried caveats (non-blocking)

- Ledger-witness typed records partial (OMP `agents_installed:false` ⇒ VERIFICATION.md verdicts on
  disk are the record; machine-typed `gate_result` not emitted).
- musl reproducible-hash leg CI-only.
- Pre-existing record-schema drift in historical audits (MILESTONE-AUDIT-v14, SECURITY-REVIEW-v18
  records) surfaced by `anvil-cc integrity` — **prior-milestone**, not v19, non-blocking.
- Pre-existing clippy `manual_contains` in `src/detect/sarif.rs:171` — untouched by v19 (0 NEW).

## Verdict: PASS

The built v19.0 system refines the milestone intent: it reuses the shipped GA to search for
undocumented REST + GraphQL surface, confirms only on FP-guarded differential witnesses with firing
negative controls per family, steers via a byte-stable opt-in fitness term, folds back only confirmed
surface, and renders honest two-axis coverage — all under the unchanged default dependency graph, one
gated send chokepoint, and a passed independent security review. Honest ceilings (D108-METHOD status
differential; calibration-GUARDED-not-immune WAF; 04b Degraded-when-thin) are stated truthfully in
code, output, and docs. No open finding ≥ medium.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-v19-audit
  kind: release_gate
  gates_subject: milestone-v19.0
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - per-phase driver gate re-verification against code reality
    - 5x VERIFICATION.md passed (phases 107-111)
    - independent security review PASSED (no finding >= medium)
    - musl release binary inspected (file/ldd static-pie)
```

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: D108-METHOD
  subject_ref: src/evo/discover.rs
  statement: method-widening witness is a 405-vs-404 status differential, not an Allow-header enumeration
  author: architect
  chosen: 405-vs-404 status differential
  why: the shipped observation retains no headers (retain_headers excludes Allow); more conservative and avoids expanding the narrow retain_headers harness mechanism
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: 405/Allow-header enumeration (roadmap draft)
      reason: requires expanding retain_headers to capture Allow; a larger harness change
```

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: D110-DOUBLE-CREDIT
  subject_ref: src/evo/fitness.rs
  statement: a confirmed undoc op is rewarded by both w_discover and w_novel_ops (additive)
  author: architect
  chosen: keep both reward paths for confirmed undoc ops
  why: emergent from two individually-roadmap-specified paths; fires only under opt-in --undoc-discovery where extra undoc-steering is the goal; w_novel_ops contribution is isolable (delta=24 of 48)
  status: locked
  dependency_scope: local_only
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-v19-1
  subject_ref: src/protocol/graphql.rs
  finder: security-engineer
  kind: security_finding
  severity: informational
  statement: GraphQL 04b arg name rendered unquoted; the value is JSON-escaped and the arg name is a tool constant, never attacker-derived (same class as accepted v18 LOW-01)
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-v19-2
  subject_ref: src/crawl.rs
  finder: security-engineer
  kind: security_finding
  severity: informational
  statement: unlimited reserved budget bounds undoc egress by candidate-cap x generations when evo-max-requests=0; mirrors pre-existing unlimited-detect-budget operator semantics; documented in README RoE
  disposition: accepted
```

---
*MILESTONE-AUDIT v19.0 — PASS (HIGH grounding). 10 requirements 100% mapped + driver-verified; all locked invariants held (dep-graph sha unchanged, zero new dep/lattice, one gated chokepoint, quarantine intact); independent security review PASSED (2 info notes accepted); 2 deviations ratified (D108-METHOD, D110-DOUBLE-CREDIT). default 401/0, discover 684/0, debt=0. Authored 2026-07-24.*
