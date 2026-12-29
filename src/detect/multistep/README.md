# Workflow declarations and evidence

## Overview

This module models declared flows and holds pending evidence for correlation.

## Interface

- `parse_flows` consumes a JSON object with a top-level `flows` array and returns typed declarations or a parse error. `TaintChainRegistry` stores pending evidence records. [flows.rs:parse_flows] [reserved.rs:TaintChainRegistry]

## Invariants

- Parsed flows sort by ID, and duplicate IDs produce an error. [flows.rs:parse_flows]
- A successful registry lookup by exact key consumes the pending entry. [reserved.rs:take]
- A plant request that fails after it may have left keeps its registry entry, and the sink is still read within the witness budget. An entry whose plant was refused or never built is removed. [chain.rs:run]
- Without a finding, an unread sink or a failed plant makes the chain row `Unassessed`. The notes of both detectors count and name refused requests. [chain.rs:family_coverage] [workflow.rs:family_coverage]

## Side Effects

- Recording inserts into the in-memory registry. Taking an entry removes it from the same registry. [reserved.rs:record] [reserved.rs:take]

## Verification

- Run `cargo test --lib --features multistep detect::multistep::` from the repository root.
