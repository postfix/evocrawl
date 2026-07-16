---
author: Phase21BOLA
responsible: Phase21BOLA
phase: 21
phase_type: implementation
status: complete
hard_bar: true
security_relevant: true
design_fork: true
parent_artifacts: .planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/20/SUMMARY.md
---

# Phase 21 Context — Cross-object IDOR / object-enumeration BOLA

## Requirements
BOLA-01 (cross-object pass: parse id at a `PathSegment`/id-like `QueryParam` locus; enumerate a
pure-function delta window `W(base)=base±k ∪ {1,2}`; numeric + numeric-suffixed composites
enumerable, UUID/opaque non-enumerable; report A-reads-B's-private-object High/CWE-639),
BOLA-02 (every enumerated read is a gated GET through `Harness::inject_as`/replay; no new send path;
never writes), BOLA-03 (per-enumerated-id FP guards: public/soft-404/generic-template/enforcement-
exists + owner-evidence match; STRUCTURAL honesty contract — High/Firm ONLY with userC triad
noise-subtraction AND an enforcement witness), BOLA-04 (bounded, non-starving BY MECHANISM: reserved
budget partition separate from the shared detect budget; `--idor-enum-window`/`--idor-enum-max`;
deterministic under seed; `seen` dedup one finding per endpoint × identity-pair).

## What this phase delivers
The shipped v2 same-object IDOR detector (`src/detect/idor.rs`) gains a **cross-object BOLA pass**
that enumerates sibling object ids under a **reserved request-budget partition** and detects
cross-identity private-object reads (CWE-639), with the false-positive guards the EvoCrawl paper's
own §V-C eval proves are load-bearing (public-resource misclassification is the dominant FP).

## Verifiable bar
- **Q established**: a bounded, deterministic, gated cross-object enumeration pass that reports
  A-reads-B's-different-private-object (High/CWE-639) ONLY when the paper's userC triad + an
  enforcement witness confirm it; otherwise capped at Medium/Tentative; never writes; never starves
  other detectors.
- **P assumed**: the v2 gated primitives exist and are unchanged in contract — `Harness::inject_as`
  (GET-only), the five-gate send monopoly, `idor::normalize`/`similarity` (0.85/0.98 thresholds),
  `Locus::PathSegment`/id-like `QueryParam`, and `EvoEgressConfig::budget_max` as the mirror pattern
  for a separate budget atomic.

## Design forks (resolved, per ROADMAP "Plan note")
1. **userC is a first-class CLI identity** (recommended): a third `--idor-userc-*` flag set mirrors
   the second-identity `--idor-*` wiring, so Firm/High is achievable when supplied; without userC,
   cross-object caps at Medium/Tentative (RT:BLOCKER-2 honesty contract).
2. **Built-in access-denied keyword set** complements 401/403 status detection for the
   enforcement-exists witness.
3. **No sibling-id harvesting from index/list endpoints** in v4 (explicitly deferred).
