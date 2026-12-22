# Concurrency assessment evidence

## Overview

This module classifies recorded concurrency outcomes and redacts report evidence.

## Interface

- `Outcome` represents a recorded acceptance decision. `RaceContract` produces a `RaceVerdict` from recorded outcomes. [contract.rs:Outcome] [contract.rs:RaceContract] [contract.rs:RaceVerdict]
- `redact_evidence` prepares a response snippet for inclusion in a finding. [redact.rs:redact_evidence]

## Invariants

- Verdict calculation is deterministic for the supplied outcome vectors. [contract.rs:verdict]
- Evidence snippets are limited to `EVIDENCE_MAX` characters, including after redaction. [redact.rs:redact_evidence] [redact.rs:EVIDENCE_MAX]

## Side Effects

- Verdict calculation and snippet redaction operate on supplied in-memory inputs. [contract.rs:verdict] [redact.rs:redact_evidence]

## Verification

- Run `cargo test --lib --features race detect::race::` from the repository root.
