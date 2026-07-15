---
author: architect
responsible: architect
phase: 16
phase_type: implementation
status: planned
parent_artifacts: .planning/phases/16/CONTEXT.md
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 16 Plan — Black-box fitness, R_submit calibration gate & dependency tracking

Ordered so the crate compiles at each step. cargo is ground truth (SMTC LSP down). All new signals
MUST be pure functions of (seed + canned/stub responses) — determinism is a gate.

## Step 1 — `idor::normalize` reuse (src/detect/idor.rs)
Make `fn normalize` (idor.rs:269) `pub(crate)` (and `similarity` if evo needs it) so `evo` reuses
the exact UUID/epoch/CSRF-stripping normalizer — NO second normalizer. Doc-comment the reuse.
Acceptance: existing idor tests still pass; `crate::detect::idor::normalize` callable from evo.

## Step 2 — Enrich the observation vector (src/evo/execute.rs)
`SequenceOutcome` becomes the paper's objective vector `oᵢ` (the five proxies' RAW observations;
fitness weights them in Step 3). Keep it `Serialize`/`Default`. Fields:
- `filled: usize` — filled inputs (R_fill; = current `applied_genes` fill count).
- `submitted: bool` — a submit was actually sent (gate-passed).
- `submit_signals: SubmitSignals { canary_echo: bool, redirect_3xx: bool, success_2xx: bool,
  created_surface: bool }` — the R_submit evidence bag; `R_submit` fires (inferred) when ≥1 holds,
  **canary_echo is the primary** signal.
- `new_surface: usize` — count of novel URLs/forms/endpoints in the response not seen earlier this
  run (R_surface).
- `state_novel: bool` — the normalized response body was never seen before this run (R_state).
- `invalid: usize` — invalid interactions (P_invalid; = current `invalid_genes`).
- keep `revealed: Vec<ElementRef>` (now populated — Step 5).
Keep names stable where P14/P15 tests reference them or migrate those tests. `RetainedResponse`
gains `body: String` (needed for canary-echo + novelty).

## Step 3 — Five-proxy weighted fitness (src/evo/fitness.rs)
- `Weights` gains `w_state: f64`. Keep the linear-sum shape `f = Σ oᵢ·wᵢ`.
  `f = w_submit·[R_submit inferred?1:0] + w_fill·filled + w_surface·new_surface + w_state·[state_novel?1:0]
     − p_invalid·invalid`.
- **Default weights DOWN-WEIGHT `w_submit`** below BOTH `w_surface` and `w_state` (submission proxy
  is noisiest, RT:MAJOR-5). Documented rationale in the doc-comment; seeded via `EngineConfig`.
- `WeightedFitness::score` computes `R_submit = canary_echo || redirect_3xx || success_2xx ||
  created_surface` (inferred). Unit tests: linear sum matches weights; submit down-weighted vs
  surface+state; canary-echo alone fires R_submit; zero signal → zero (minus penalties).

## Step 4 — R_submit oracle in the executor (src/evo/default_executor.rs)
Enrich `evaluate` to populate the Step-2 observation vector from the submit response:
- **canary-echo (PRIMARY):** track the exact unique tags `ValueGen` minted for the fields sent
  this sequence; after submit, `canary_echo = any tag reflected as a FULL TOKEN in the response
  body` (tokenized match — split on non-alnum/`_`/`@`/`.`; never a raw substring — avoids
  partial-echo FPs). Keep the sent tags on the executor (extend `ValueGen`/`gene_pool` to expose
  the per-field tag, or record `field→tag` when building fields).
- `redirect_3xx = (300..400).contains(status)` OR a `location` header present.
- `success_2xx = (200..300).contains(status)` AND body has no validation-error marker (reuse a
  small marker list; document it).
- `created_surface = new_surface > 0`.
- **R_surface:** extract URLs/forms from the response body (reuse `extract`/`surface` helpers —
  do NOT write a second extractor) and count those not in a run-scoped `seen_surface` set on the
  executor.
- **R_state:** `state_novel = seen_bodies.insert(idor::normalize(&body))` (run-scoped
  `HashSet<String>`; novelty = first time this normalized body appears).
- Novelty sets are run-scoped executor state → deterministic under canned responses (no external
  baseline GET; keeps egress minimal). On ANY gate `Err` → still `SequenceOutcome::default()`
  (NEUTRAL; RT:BLOCKER-3 preserved).
- Acceptance (integration, in-process fixture w/ canned responses): a form whose response reflects
  the canary → `canary_echo=true`, `R_submit` inferred; a 302+Location response → `redirect_3xx`;
  a repeated identical (nonce-only-differing) body → `state_novel=false` after first; a new form in
  the response → `new_surface>0`. Gate-denied → all-default.

## Step 5 — Dependency tracking (reveal-map build-up) + dependency-ordered mutation (src/evo/deps.rs, mod.rs)
- Add a concrete `ObservedRevealMap` (impl `RevealMap`) that accumulates `trigger → revealed`
  observations from executor side-effects: when executing a sequence reveals new interactable
  elements (new form fields/endpoints in the response) after a trigger gene, record the edge.
  Populate `SequenceOutcome::revealed` from these observations in `evaluate`.
- The P14 `dependency_ordered`/`mutate` operators already consume a `RevealMap`; verify they now
  work over `ObservedRevealMap`. Unit tests: an observed reveal edge drives an inserted gene after
  its trigger; deterministic.

## Step 6 — Gene elimination (src/evo/mod.rs)
Paper §III-B3: a gene that navigates (yields a 3xx / new-document / URL change) resets state →
remove that gene AND every sequence containing it from the current page's search space; **record
the discovered URL** (to a frontier-feed sink — a `Vec<String>` here; the live frontier is P17).
- Implement `eliminate_navigating_genes(pool, outcomes) -> EliminationResult { pruned_pool,
  discovered_urls }` (or integrate into the generation loop). Deterministic ordering.
- Unit tests: a navigating gene is pruned from the pool + its URL recorded; sequences containing it
  are dropped; non-navigating genes retained.

## Step 7 — R_submit calibration GATE (tests/evo_calibration.rs, fixtures)
The highest-risk deliverable. Build **≥2 in-process fixture apps** (canned-response driven, like
tests/common) with KNOWN, manually-asserted per-form submission ground truth (label each form
submit as "takes"/"doesn't take"). Then:
- Run the R_submit oracle across the fixtures' forms; compute **precision** of inferred-submission
  vs ground truth.
- A test asserts precision ≥ a documented **target bar** (e.g. ≥ 0.8 — pick + justify in SUMMARY)
  OR asserts the **fallback engages**: R_submit gated/down-weighted so `w_surface`+`w_state` carry
  the search (both outcomes PASS the *gate* — its job is to force an honest measured decision).
- Document FP/FN modes + the chosen bar + which branch fired, in SUMMARY (all results labelled
  *inferred*). Deterministic (canned responses).

## Step 8 — Standing invariants
- Re-run the evo send-monopoly source-scan + spec (must still pass; bypass still fireable).
- Determinism: fixed seed + stub/canned ⇒ byte-identical `RunLog` (extend/keep the regression).
- `cargo build` (default + jstier4_qjs) clean; `cargo clippy --lib --tests` zero NEW warnings in
  touched code; `cargo test` green (176 baseline + new, zero regressions).
- Static musl `ldd`-clean; `cargo tree -e no-dev` zero new deps; Cargo.toml/lock unchanged.

## Verification (phase gate)
All of Step 8, plus every ROADMAP Phase-16 criterion (five proxies; down-weighted R_submit;
calibration gate + fallback on ≥2 fixtures; dependency tracking + gene elimination unit-verified).
Report REAL command output + test counts + the calibration precision number and which branch fired.

## Non-goals (reaffirmed)
No crawl-coordinator wiring / scored frontier / PM↔ESM loop (P17); no enriched surface into detect
(P17); no CLI/fidelity output (P18); no sidecar (P19). Gene-elimination's discovered-URL sink is a
`Vec` here — the live frontier feed is P17.
