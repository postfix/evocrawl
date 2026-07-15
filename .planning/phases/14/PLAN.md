---
author: Phase14Runner
responsible: architect
phase: 14
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/14/CONTEXT.md
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 14 Plan — Evo foundation & GA core

## Module layout (`src/evo/`, registered in `src/lib.rs`)
- **`gene.rs`** — `ElementRef` (opaque field/selector identity), `Action`
  {TypeText, Click, Select, Submit}, `Gene {element_ref, action, value: Option<String>}`,
  `Sequence` (owns `Vec<Gene>`, enforces submit-genes-last on every mutating entry via a
  **stable** partition), `Scored<T> {item, fitness: f64}`, `type Population = Vec<Scored<Sequence>>`.
- **`execute.rs`** — `SequenceOutcome {applied_genes, submitted, revealed, invalid_genes}`;
  `trait Executor { fn evaluate(&mut self, seq: &Sequence) -> SequenceOutcome; }` (the ESM's
  only view of a backend); `EchoExecutor` — deterministic, network-free stub whose outcome is a
  pure function of the sequence (mirrors `detect::test_detector::EchoDetector`).
- **`fitness.rs`** — `Weights {w_submit, w_fill, w_surface, p_invalid}` (tunable, seeded-config
  carried; defaults **down-weight submission vs surface**, RT:MAJOR-5); `trait Fitness`;
  `WeightedFitness` = the paper's linear sum `f = Σ oᵢ·wᵢ` over the stub outcome. NO real proxies.
- **`deps.rs`** — `trait RevealMap { fn revealed_by(&self, trigger: &Gene) -> Vec<ElementRef>; }`
  (injected dependency source for dependency-ordered mutation); `NoReveal` stub + `StaticRevealMap`
  test table. Real reveal-map build-up = Phase 16 (EVO-06).
- **`mod.rs`** — GA core: `EngineConfig {seed, population_size, generations, max_sequence_len,
  top_k, mutation_rate, random_combo_rate, weights}`, `Engine {cfg, rng: ChaCha8Rng}`, `RunLog` /
  `GenerationLog` (the deterministic decision/population record), and standalone operators.

## Operators (paper §III-B faithful, all unit-testable in isolation)
- **`crossover(a, b)`** — concat first half of A + last half of B; `Sequence::new` re-enforces
  submit-last so a submit gene lands last.
- **`dependency_ordered(seq, reveal)`** — insert each revealed element's gene immediately AFTER
  its trigger (RNG-free half of mutation).
- **`mutate(seq, pool, reveal, rng)`** — `dependency_ordered` + one random point insertion.
- **`random_combination(pool, max_len, rng)`** — fresh 1..=max_len sequence from the pool.
- **`sort_population(pop)`** — the **sorted-generation barrier**: fitness desc, tie broken by a
  deterministic canonical key ⇒ order-independent (neutralizes scheduling nondeterminism).
- **`select_top_k(pop, k)`** — elitist top-k after the barrier.

## Determinism strategy (EVO-03)
Single `ChaCha8Rng::seed_from_u64(cfg.seed)` owned by `Engine`, threaded through every
RNG-driven op. Sorted-generation barrier before every stochastic step. `RunLog` (per-gen scores
+ decision strings + final population) is the artifact the regression test compares — asserting
both structural equality AND byte-identical `serde_json` serialization across two runs.

## Generation loop
Init population = random combinations → per generation {evaluate via `Executor` → fitness →
barrier-sort → log scores → select top-k (elitism) → breed to fill (RNG picks crossover(+mutate)
vs random_combination, each logged)} → final evaluate + barrier → `RunLog`.

## Test plan
- gene: submit-last enforced (new/push/multiple/empty).
- execute: echo outcome pure + deterministic; counts applied/submitted/invalid/revealed.
- fitness: linear sum matches weights; defaults down-weight submission; zero signal → zero.
- deps: NoReveal empty; StaticRevealMap returns recorded reveals.
- mod: crossover shape + submit-last; dependency-ordered inserts-after-trigger + skips-present;
  mutate preserves submit-last; random_combination bounds/pool/empty; select_top_k; barrier
  order-independence; **determinism** (byte-identical run log, fixed seed) + seeds-diverge +
  full-population/log shape.

## Non-goals (phases 15+)
DefaultExecutor / sidecar executor; real fitness proxies; real dependency-tracking build; crawl
wiring; harness/egress; async executor (revisit if Phase 15 egress needs it).
