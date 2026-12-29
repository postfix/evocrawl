# HTTP/2 observations

## Overview

This module reports HTTP/2 discovery and protocol comparison evidence.

## Interface

- `DowngradeSignals` and `DowngradeVerdict` represent comparison inputs and outcomes. `ProbeOutcome` and `RapidResetVerdict` model recorded resilience evidence. [downgrade.rs:DowngradeSignals] [downgrade.rs:DowngradeVerdict] [contract.rs:ProbeOutcome] [contract.rs:RapidResetVerdict]

## Invariants

- HTTP/2 discovery reports `DiscoveryOnly` when HTTP/2 is observed and `NotObserved` otherwise. A comparison reports `DiscoveryOnly` for clear divergence, `Degraded` when the comparison is inconclusive or a leg is missing, and `NotObserved` when both legs complete without divergence. [coverage.rs:hidden_h2_status] [coverage.rs:downgrade_status]
- With a rate limit on, the rapid-reset detector sends no burst and reports `Unassessed`. [rapid_reset.rs:run] [rapid_reset.rs:family_coverage]

## Side Effects

- The coverage helpers convert supplied observations into in-memory status values. [coverage.rs:hidden_h2_status] [coverage.rs:downgrade_status]

## Verification

- Run `cargo test --lib --features h2probe detect::h2desync::` from the repository root.
