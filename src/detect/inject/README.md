# Injection assessment support

## Overview

This module owns the shared detector family coverage row and response comparison helpers.

## Interface

- `FamilyCoverage` carries the family name, shared capability status and a human-readable note. [coverage.rs:FamilyCoverage]
- `is_stable` and `normalized` operate on supplied response strings. [differential.rs:is_stable] [differential.rs:normalized]

## Invariants

- Coverage rows serialize with `family`, `status` and `note` keys. Status uses the capability wire label, and deserialization rejects unknown labels. [coverage.rs:FamilyCoverage]

## Side Effects

- Coverage serialization emits fields through the caller’s serializer. [coverage.rs:serialize]

## Verification

- Run `cargo test --lib --features inject detect::inject::` from the repository root.
