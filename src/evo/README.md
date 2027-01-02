# Evolution engine

## Overview

Defines sequence and outcome types, a seeded search engine, and an executor interface for evaluating sequences. The in-memory executor supports deterministic testing. With `discover`, the module also holds the model of the API operations that a crawl learns.

## Interface

- `Engine` accepts `EngineConfig` and returns a `RunLog` from a run. [mod.rs:Engine::new] [mod.rs:Engine::run]
- `Executor` evaluates a `Sequence` and returns a `SequenceOutcome`. `Fitness` scores that outcome. [execute.rs:Executor::evaluate] [gene.rs:Sequence] [fitness.rs:Fitness]
- With `discover`: `ApiModel` takes script calls (`add_call`), forms (`add_form`) and answer shapes (`add_answer`), and `project` lists the operations as `RestOperation`s. Each operation also carries the names and types of the fields its JSON answers show (`answer_fields`), never their values, so a scan can probe a field the API only ever returns. [api_model.rs:ApiModel] [api_model.rs:shape_of]

## Invariants

- The RNG starts from the configured seed. The engine awaits evaluations sequentially before scoring them. [mod.rs:Engine::new] [mod.rs:Engine::evaluate]
- The learned model holds names, types and counts, never values; id-like path segments are stored as `{id}`. It keeps at most 1,000 reading and 1,000 writing operations, those with the smallest keys, and sets `truncated` when it drops one. [api_model.rs:Shape] [api_model.rs:ApiModel::operation]

## Side Effects

- Evaluation is delegated to the executor. The in-memory executor increments its call count without network access. [mod.rs:Engine::evaluate] [execute.rs:EchoExecutor]

## Verification

Run `cargo test --lib evo::` from the repository root.
