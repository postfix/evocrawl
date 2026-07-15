---
author: Phase14Runner
responsible: architect
phase: 14
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/14/PLAN.md
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 14 Summary — Evo foundation & GA core

**Verdict: passed.** EVO-01 ✓, EVO-02 ✓, EVO-03 ✓. Standing invariants held (single static
musl binary confirmed by a real `ldd`; rustls-only; deterministic network-free tests;
two-pass seam untouched — evo emits nothing into detect this phase).

## What shipped (`src/evo/`, registered in `src/lib.rs`)
- **`gene.rs`** — `ElementRef` (opaque field/selector identity), `Action`
  {TypeText, Click, Select, Submit}, `Gene {element_ref, action, value: Option<String>}`,
  `Sequence` (submit-genes-last enforced via a stable partition on every mutating entry),
  `Scored<T> {item, fitness: f64}`, `type Population = Vec<Scored<Sequence>>` (EVO-01).
- **`execute.rs`** — `SequenceOutcome`, `trait Executor { fn evaluate(&mut self, &Sequence) ->
  SequenceOutcome }` (the ESM's sole backend view), and `EchoExecutor` — a deterministic,
  network-free stub whose outcome is a pure function of the sequence (mirrors
  `detect::test_detector::EchoDetector`) (EVO-01).
- **`fitness.rs`** — `Weights` (tunable, seeded-config carried; **defaults down-weight
  submission vs surface**, RT:MAJOR-5), `trait Fitness`, `WeightedFitness` = the paper's linear
  sum `f = Σ oᵢ·wᵢ` over the stub outcome. No real proxy signals (those are Phase 16).
- **`deps.rs`** — `trait RevealMap` (injected dependency source for dependency-ordered mutation)
  + `NoReveal` stub + `StaticRevealMap` test table. Real reveal-map build-up = Phase 16 (EVO-06).
- **`mod.rs`** — GA core: `EngineConfig`, `Engine {cfg, rng: ChaCha8Rng}`, `RunLog`/
  `GenerationLog`, and standalone operators `crossover` / `dependency_ordered` / `mutate` /
  `random_combination` / `sort_population` (the sorted-generation barrier) / `select_top_k`,
  plus the generation loop (EVO-02, EVO-03).

## Key decisions
- **RNG = `rand_chacha::ChaCha8Rng::seed_from_u64(seed)`, never `StdRng`** — StdRng is documented
  non-portable, unfit for reproducible security-tool runs. One RNG owned by `Engine`, threaded
  through every stochastic op.
- **Sorted-generation barrier** (`sort_population`: fitness desc, tie broken by a deterministic
  canonical key) runs before every RNG-driven step ⇒ results are order-independent (EVO-03).
- **`Executor` is synchronous** (`fn evaluate(&mut self, &Sequence) -> SequenceOutcome`) per the
  phase contract; Phase 14 has no egress. Follow-up flagged for Phase 15 (below).
- **Crossover = concatenation** (first half A + last half B) with submit-last re-enforced;
  **mutation = dependency-ordered insertion (deterministic) + one random point insertion**;
  **random combination** for diversity; **selection = elitist top-k**. All match paper §III-B.
- `rand 0.9` + `rand_chacha 0.9` promoted from transitive to **direct** deps — pins intent, does
  NOT grow the graph (both already resolved in `Cargo.lock`; pure-Rust, musl-clean).

## Verification (Rust compiler = ground truth)
- `cargo build` (default features): clean.
- `cargo clippy --lib --tests`: **zero warnings in `src/evo/`** (remaining crate warnings are
  all pre-existing, none in evo).
- `cargo test` (default): **160 passed / 0 failed** = 137 baseline + **23 new evo tests**, zero
  regressions. New evo tests: gene 4, execute 2, fitness 3, deps 2, mod 12 (operator shapes,
  submit-last invariant, top-k selection, barrier order-independence, **determinism regression**:
  fixed seed + StubExecutor ⇒ byte-identical `RunLog` across two runs; seeds-diverge; full
  population/log shape).
- **Single static musl binary**: `cargo zigbuild --release --target x86_64-unknown-linux-musl`
  built `target/x86_64-unknown-linux-musl/release/evocrawl`; `ldd` → **"not a dynamic
  executable"**; `file` → "statically linked, stripped".
- **No new default crate**: `cargo tree -e no-dev` — `rand 0.9.5` / `rand_chacha 0.9.0` present
  (already transitive, `(*)`), zero OpenSSL/native-tls/`*-sys`/browser additions.

## Follow-ups for Phase 15
- **`Executor` sync vs async.** Phase 15's `DefaultExecutor` issues real HTTP (async). Decide:
  make the trait async (boxed-future return, as `detect::Detector` does) OR block inside the
  executor. The GA core is agnostic — it only calls `evaluate`.
- `SequenceOutcome` is intentionally minimal — Phase 16 enriches it (retained response
  headers/final URL, canary-echo) for the real black-box proxies.
- `RevealMap` interface is ready; Phase 16 populates the real reveal-map from executor
  side-effects (EVO-06) and adds gene elimination.
- Input-value heuristics (`value`/`placeholder`/URL/email/`esm{i}`) are Phase 15 (EVO-04);
  Phase 14 uses a placeholder default value on dependency-inserted genes.

## Standing invariants preserved
- Single static musl binary (ldd-clean, stripped); rustls+ring only; no new C/TLS/browser dep.
- Deterministic, network-free tests (stub executor; no egress in this phase).
- Two-pass seam (ENGINE-04a) untouched — evo produces no surface into detect yet.
