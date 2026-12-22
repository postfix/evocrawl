# Out-of-band observation infrastructure

## Overview

Defines a feature-gated boundary for collaborator availability, observation records, and time. The mock implementations allow tests to exercise the boundary in memory.

## Interface

- `Collaborator` defines an object-safe lifecycle and status interface. `Interaction` carries an observation. [mod.rs:Collaborator] [mod.rs:Interaction]
- `MockCollaborator` supplies scripted observations. `Clock` provides an injectable time source. [mock.rs:MockCollaborator] [clock.rs:Clock]

## Invariants

- The mock can represent both supported and unavailable collaborator states. [mock.rs:MockCollaborator::new] [mock.rs:MockCollaborator::unavailable]
- Polling the mock drains its scripted inbox. [mock.rs:MockCollaborator::poll]

## Side Effects

- The mock updates its in-memory inbox and performs no network I/O. Other implementations may perform I/O as part of the collaborator lifecycle. [mock.rs:MockCollaborator::push_interaction] [mod.rs:Collaborator]

## Verification

Run `cargo test --lib --features oast oast::` from the repository root.
