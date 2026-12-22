# Evolution engine

## Overview

Defines sequence and outcome types, a seeded search engine, and an executor interface for evaluating sequences. The in-memory executor supports deterministic testing.

## Interface

- `Engine` accepts `EngineConfig` and returns a `RunLog` from a run. [mod.rs:Engine::new] [mod.rs:Engine::run]
- `Executor` evaluates a `Sequence` and returns a `SequenceOutcome`. `Fitness` scores that outcome. [execute.rs:Executor::evaluate] [gene.rs:Sequence] [fitness.rs:Fitness]

## Invariants

- The RNG starts from the configured seed. The engine awaits evaluations sequentially before scoring them. [mod.rs:Engine::new] [mod.rs:Engine::evaluate]

## Side Effects

- Evaluation is delegated to the executor. The in-memory executor increments its call count without network access. [mod.rs:Engine::evaluate] [execute.rs:EchoExecutor]

## Verification

Run `cargo test --lib evo::` from the repository root.
