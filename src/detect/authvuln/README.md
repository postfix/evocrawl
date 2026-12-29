# Authentication-related detectors

## Overview

This module groups authentication and browser-policy detector implementations and their coverage reporting.

## Interface

- The module exports detector types for CORS, CSRF, session fixation, OAuth, JWT and mass assignment. [mod.rs:CorsDetector] [mod.rs:CsrfDetector] [mod.rs:SessionFixationDetector] [mod.rs:OAuthDetector] [mod.rs:JwtDetector] [mod.rs:MassAssignmentDetector]
- `SessionFixationDetector::with_gate` sets the address rule that the login probe asks before each request. [session_fixation.rs:with_gate]
- Coverage rows use the shared `FamilyCoverage` type. [coverage.rs:FamilyCoverage]

## Invariants

- The coverage mapper delegates to the shared capability status function. Missing preconditions take precedence over policy blocks, and partial observations map to degraded coverage. [coverage.rs:honest_status]
- When requests were refused or not made, the JWT, OAuth and mass-assignment rows can report `Degraded`, `PolicyBlocked` or `Unassessed`, and the note gives the reasons. [jwt.rs:family_coverage] [oauth.rs:family_coverage] [mass_assignment.rs:family_coverage]
- Mass assignment does not write to a money-moving address unless a user-declared invariant names that operation. The JWT detector sends the owner's real token only where the owner's auth scope allows it. [mass_assignment.rs:declared_for] [jwt.rs:replay_token]

## Side Effects

- The coverage mapper returns an in-memory status. [coverage.rs:honest_status]
- Detectors send requests through the harness. The session-fixation probe uses the login module's own client. [mass_assignment.rs:run] [session_fixation.rs:run]

## Verification

- Run `cargo test --lib --features authvuln detect::authvuln::` from the repository root.
