# Authentication-related detectors

## Overview

This module groups authentication and browser-policy detector implementations and their coverage reporting.

## Interface

- The module exports detector types for CORS, CSRF, session fixation, OAuth, JWT and mass assignment. [mod.rs:CorsDetector] [mod.rs:CsrfDetector] [mod.rs:SessionFixationDetector] [mod.rs:OAuthDetector] [mod.rs:JwtDetector] [mod.rs:MassAssignmentDetector]
- Coverage rows use the shared `FamilyCoverage` type. [coverage.rs:FamilyCoverage]

## Invariants

- The coverage mapper delegates to the shared capability status function. Missing preconditions take precedence over policy blocks, and partial observations map to degraded coverage. [coverage.rs:honest_status]

## Side Effects

- The coverage mapper returns an in-memory status. [coverage.rs:honest_status]

## Verification

- Run `cargo test --lib --features authvuln detect::authvuln::` from the repository root.
