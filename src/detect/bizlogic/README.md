# Business invariants

## Overview

This module represents declared business rules and shares the capability coverage model.

## Interface

- `parse_declarations` converts a JSON object with a top-level `invariants` array into typed invariant declarations. `Dec` provides exact decimal comparison and addition. [invariants.rs:parse_declarations] [dec.rs:Dec] [dec.rs:cmp_exact] [dec.rs:add]
- Coverage uses the shared `FamilyCoverage` and `honest_status` exports. [coverage.rs:FamilyCoverage] [coverage.rs:honest_status]

## Invariants

- Declarations sort by method, path, field and kind rank. The parser sets each accepted entry’s provenance to `Declared`. [invariants.rs:parse_declarations] [invariants.rs:parse_one]

## Side Effects

- Declaration parsing reads the supplied string and returns the validated vector or a parse error. [invariants.rs:parse_declarations]

## Verification

- Run `cargo test --lib --features bizlogic detect::bizlogic::` from the repository root.
