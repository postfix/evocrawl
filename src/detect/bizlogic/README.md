# Business invariants

## Overview

This module represents declared business rules and shares the capability coverage model.

## Interface

- `parse_declarations` converts a JSON object with a top-level `invariants` array into typed invariant declarations. `Dec` provides exact decimal comparison and addition. [invariants.rs:parse_declarations] [dec.rs:Dec] [dec.rs:cmp_exact] [dec.rs:add]
- Coverage uses the shared `FamilyCoverage` and `honest_status` exports. [coverage.rs:FamilyCoverage] [coverage.rs:honest_status]
- `plan_bounds` reads a numeric rule exactly. It returns a valid whole number with two values outside the range, or says that no such number exists, that a limit cannot be read, or that no limit is declared. [numeric_bounds.rs:plan_bounds] [numeric_bounds.rs:BoundsPlan]
- `FamilyBudgets::for_operations` raises the default request limits when there are more candidates. A candidate sends at most 6 probes and 2 readbacks. [budget.rs:for_operations] [budget.rs:PROBES_PER_CANDIDATE] [budget.rs:WITNESSES_PER_CANDIDATE]

## Invariants

- Declarations sort by method, path, field and kind rank. The parser sets each accepted entry’s provenance to `Declared`. [invariants.rs:parse_declarations] [invariants.rs:parse_one]
- A rule taken from an API description is not tested with a state-changing request on a money-moving address. A user-declared rule is the consent to test it. [probe.rs:money_blocked]
- A rule that names a server matches only the operation at that server. A rule without one prefers the operation that a description names. [op_index.rs:find]
- An inconclusive, cut-off or refused probe is never counted as an enforced rule. Without a finding, refused candidates make the row `Degraded`, `PolicyBlocked` or `Unassessed`. [probe.rs:tested] [probe.rs:refusal_status]

## Side Effects

- Declaration parsing reads the supplied string and returns the validated vector or a parse error. [invariants.rs:parse_declarations]
- Detectors send probes and readbacks through the harness; state-changing methods need `--allow-destructive`. [probe.rs:differential_probe]

## Verification

- Run `cargo test --lib --features bizlogic detect::bizlogic::` from the repository root.
