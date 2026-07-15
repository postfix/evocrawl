---
author: architect
responsible: architect
phase: 16
phase_type: implementation
status: planned
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: .planning/ROADMAP.md, .planning/phases/15/SUMMARY.md, .planning/research/v3-METHOD.md
---

# Phase 16 Context — Black-box fitness, R_submit calibration gate & dependency tracking

## Requirements
EVO-05 (five black-box proxy rewards + down-weighted `R_submit` + calibration GATE on ≥2 fixture
apps with a quantitative pass bar + fallback), EVO-06 (dependency tracking → reveal-map driving
dependency-ordered mutation + gene elimination).

## What this phase delivers
The milestone's **highest-risk piece, isolated** — honest black-box fitness computed from the
retained response signals P15 produces, with a real **calibration gate** (not a measurement), plus
the paper's #1 coverage lever (dependency tracking + gene elimination). Fitness only reads
**black-box** signals — never the target DB/coverage (locked out-of-scope).

## The verifiable bar (ROADMAP Phase 16 success criteria)
1. Fitness computes **five black-box proxies** over the executor outcome (research §2c):
   - `R_submit` — **primary signal = canary-echo**: a high-entropy per-input marker (the P15
     unique tag) reflected post-submit, matched as a **full token, not a substring**; PLUS
     POST→3xx / 2xx-without-validation-error / created-surface indicators. Labelled *inferred*.
   - `R_fill` — filled-input count (client-side action; **uploads OUT of scope**, RT:MAJOR-11).
   - `R_surface` — new URLs/endpoints/params/forms/interactable elements produced.
   - `R_state` — response novelty / state transition, deduped via **`idor::normalize`**
     (strip UUID/epoch/CSRF nonces) so novelty isn't fooled by nonces.
   - `P_invalid` — invalid-interaction penalty (element not currently reachable in the model).
2. **Default weights DOWN-WEIGHT `R_submit`** relative to `R_surface`/`R_state` (our submission
   proxy is the noisiest) — NOT the paper's literal w1=40; documented decision, seeded config
   (RT:MAJOR-5). (P14 already down-weighted submission in the skeleton `Weights` — extend faithfully.)
3. **`R_submit` calibration is a GATE, not a measurement:** run on **≥2 fixture apps** (built here)
   against **manually-observed** ground truth (we cannot read the DB), with a **quantitative pass
   bar (precision ≥ target)** and an explicit **fallback** — if the bar isn't met, `R_submit` is
   down-weighted/gated and `R_surface`+`R_state` carry the search; FP/FN modes documented; all
   results labelled *inferred* (RT:MAJOR-4).
4. **Dependency tracking** builds a reveal-map (from executor side-effects: newly-appearing
   handlers/endpoints/DOM nodes after a trigger gene) driving dependency-ordered mutation;
   **gene elimination** removes navigating genes (recording the new URL to the frontier) — the
   paper's cheapest big win, faithful even on the default path — unit-verified (EVO-06).
5. Standing invariants incl. the evo send-monopoly spec + seeded determinism hold.

## Settled contracts / constraints (architect — do not relitigate)
- **Black-box only.** No target instrumentation, DB/binlog, or coverage — ever. `R_submit` is
  *inferred*; the honesty label is a hard requirement, not a footnote.
- **Canary-echo reuses the P15 unique per-input tag** as the reflection marker; full-token match
  (never substring — avoids partial-echo false positives).
- **Determinism preserved:** all five rewards + the reveal-map + gene elimination must be pure
  functions of (seed + canned/stub responses). Calibration fixtures drive off canned responses so
  the calibration run itself is reproducible.
- **`R_state` dedup uses the existing `idor::normalize`** (reuse, no second normalizer).
- Fitness plugs into the P14 `trait Fitness`/`WeightedFitness` linear-sum shape (`f = Σ oᵢ·wᵢ`);
  this phase replaces the skeleton proxy values with the real ones — no new fitness architecture.

## Calibration gate design (the highest-risk deliverable)
- Two fixture apps built here (in-process, canned-response driven) with a KNOWN, manually-observed
  submission ground truth per form (which submits "take", which don't).
- Metric: **precision** of `R_submit`'s inferred-submission decision against ground truth, with a
  documented target bar. A calibration test asserts precision ≥ bar OR asserts the fallback path
  engages (R_submit gated/down-weighted, search carried by R_surface+R_state). Either outcome is a
  PASS of the *gate* — the gate's job is to force an honest, measured decision, not to guarantee a
  number. FP/FN modes documented in the SUMMARY.

## Locked standing invariants (verified every phase)
Single static musl (`ldd` clean); rustls-only; zero new default C/OpenSSL/native-tls/`*-sys`/
browser deps; evo send-monopoly SMTC spec (extended P15) re-run + passes; seeded determinism
(byte-identical decision log); two-pass seam preserved (evo still emits nothing into detect — that
is P17).

## Baseline (entering Phase 16) — reconciled to landed P15 (`6713f4c`)
P15 shipped: async `Executor` (boxed-future, mirrors `detect::Detector`); `DefaultExecutor`
(`src/evo/default_executor.rs`) with `gene_pool` (forms + feature-gated captures), `ValueGen`
minting **unique per-input canary tags** (the R_submit reflection marker), and `evaluate` issuing
one `Harness::submit_form_multi`; `RetainedResponse{status,headers,final_url}` stash +
`last_response()`; extended `HarnessResult{…,headers,final_url}`; the evo send-monopoly spec +
fireable source-scan control. Present but STUBBED for P16 to replace: `SequenceOutcome{applied_genes,
submitted,revealed(=[]),invalid_genes}`; `fitness::Weights{w_submit,w_fill,w_surface,p_invalid}` +
`WeightedFitness` (skeleton; defaults already down-weight submission); `deps::RevealMap` trait +
`NoReveal`/`StaticRevealMap` (real build-up is P16). `idor::normalize` exists but is **private** —
P16 makes it `pub(crate)` for R_state dedup (no second normalizer). 176 tests baseline; cargo
authoritative (SMTC LSP down, claims capped Structural).

## External validation (out-of-band, NOT in the cargo gate)
Per the `architect-testing-infra` KB note: security-crawl-maze (crawler coverage) and the Juice
Shop podman container (functional e2e) are manual targets used at P17/P18, not the P16 deterministic
gate. Any Python helper runs via `uv`/`uvx` in a virtualenv.

## Non-goals (later phases)
Crawl-coordinator wiring + scored frontier + PM↔ESM loop (P17); enriched `AttackSurface` into detect
(P17); detector wiring + CLI + fidelity output (P18); Tier-5 sidecar (P19); full determinism suite +
nodt ablation as the release gate (P20 — a *mini* nodt ablation is P17's value gate).
