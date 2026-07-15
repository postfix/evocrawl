---
author: Phase14Runner
responsible: architect
phase: 14
phase_type: implementation
status: complete
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 14 Context — Evo foundation & GA core

## Requirements
EVO-01 (genetic representation over an abstract `Executor`), EVO-02 (paper §III-B operators,
unit-tested shapes), EVO-03 (seeded-ChaCha determinism, byte-identical run log).

## What this phase delivers
The v3 **stochastic engine + its shared contract**, built and proven **in isolation** against
a stub executor — the paper's genetic representation and operators, deterministic under a seed —
before it touches the live crawl. New module `src/evo/` (registered in `src/lib.rs`). This is the
non-delegable foundation contract every later evo phase (15+) builds against.

## The verifiable bar (ROADMAP Phase 14 success criteria)
1. `evo::Gene {element_ref, action, value}`, `Sequence` (submit genes last), `Population =
   Vec<Scored<Sequence>>` exist; the GA runs over an **abstract `Executor` trait** with a
   stub/echo executor mirroring `detect::test_detector::EchoDetector` — no backend yet.
2. Crossover (concat high-fitness parents), mutation (dependency-ordered), random combination
   per paper §III-B, unit-tested for the documented shapes; submit-last invariant holds;
   selection keeps top-k.
3. **Determinism (scoped):** fixed seed + StubExecutor ⇒ byte-identical sequence/decision log
   across runs — a regression test asserts it. RNG = `ChaCha8Rng::seed_from_u64` (portable,
   NOT `StdRng`) threaded through config, with a sorted-generation barrier.
4. Standing invariants hold (single static musl binary; rustls only; deterministic network-free
   tests; two-pass seam untouched — evo emits nothing into detect this phase).

## Locked constraints (respected, not relitigated)
- Zero new default C/OpenSSL/native-tls/`*-sys`/browser deps. `rand 0.9` + `rand_chacha 0.9`
  were ALREADY in `Cargo.lock` (transitive); promoted to direct deps — no graph growth.
- Determinism reproducible under fixed seed + canned/stub inputs.
- Phase 14 issues **no** network requests (runs against the stub/echo executor); no egress here.
- Out of scope (phases 15+): DefaultExecutor, fitness proxies, dependency-tracking build-up,
  crawl wiring, harness/egress changes.

## Baseline (entering Phase 14)
- Phases 1–13 complete/green: `cargo test` (default) = **137** tests.
- Idioms mirrored: `detect::mod` (trait + registry), `detect::test_detector::EchoDetector`
  (stub-executor model), `ladder` (Tier/Ladder trait+registry), `surface::{Form,Input}`.
