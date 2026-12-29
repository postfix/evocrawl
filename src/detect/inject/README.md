# Injection assessment support

## Overview

This module owns the shared detector family coverage row and response comparison helpers.

## Interface

- `FamilyCoverage` carries the family name, shared capability status and a human-readable note. [coverage.rs:FamilyCoverage]
- `is_stable` and `normalized` operate on supplied response strings. [differential.rs:is_stable] [differential.rs:normalized]
- With `proto` also enabled, `plan_graphql_injection` builds candidates for recovered GraphQL query operations that have a free-text argument, and names each operation it could not send with the reason. `protocol_plane_coverage_for` reports these counts. [synth.rs:plan_graphql_injection] [synth.rs:protocol_plane_coverage_for]

## Invariants

- Coverage rows serialize with `family`, `status` and `note` keys. Status uses the capability wire label, and deserialization rejects unknown labels. [coverage.rs:FamilyCoverage]
- GraphQL mutations and subscriptions are never planned. The payload goes into a declared variable, not into the query text. [synth.rs:plan_graphql_injection]

## Side Effects

- Coverage serialization emits fields through the caller’s serializer. [coverage.rs:serialize]

## Verification

- Run `cargo test --lib --features inject detect::inject::` from the repository root. Use `--features inject,proto` to include the protocol candidates.
