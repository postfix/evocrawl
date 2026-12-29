# Concurrency assessment evidence

## Overview

This module classifies recorded concurrency outcomes and redacts report evidence.

## Interface

- `Outcome` represents a recorded acceptance decision. `RaceContract` produces a `RaceVerdict` from recorded outcomes. [contract.rs:Outcome] [contract.rs:RaceContract] [contract.rs:RaceVerdict]
- `redact_evidence` prepares a response snippet for inclusion in a finding. [redact.rs:redact_evidence]
- `RaceBudgets::for_operations` sizes the burst budget from the number of candidates and keeps it at or below the given request limit; a limit of `0` means no cap. [budget.rs:for_operations]

## Invariants

- Verdict calculation is deterministic for the supplied outcome vectors. [contract.rs:verdict]
- Evidence snippets are limited to `EVIDENCE_MAX` characters, including after redaction. [redact.rs:redact_evidence] [redact.rs:EVIDENCE_MAX]
- A failed send or a 408, 429 or 5xx answer counts as no answer, not as a rejection. [mod.rs:classify]
- An address is not started when the remaining burst budget cannot pay for its whole test. [limit_overrun.rs:run] [duplicate_resource.rs:run]

## Side Effects

- Verdict calculation and snippet redaction operate on supplied in-memory inputs. [contract.rs:verdict] [redact.rs:redact_evidence]

## Verification

- Run `cargo test --lib --features race detect::race::` from the repository root.
