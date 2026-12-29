# Out-of-band observation infrastructure

## Overview

Defines a feature-gated boundary for collaborator availability, observation records, and time. The mock implementations allow tests to exercise the boundary in memory.

## Interface

- `Collaborator` defines an object-safe lifecycle and status interface. `Interaction` carries an observation. [mod.rs:Collaborator] [mod.rs:Interaction]
- `MockCollaborator` supplies scripted observations. `Clock` provides an injectable time source. [mock.rs:MockCollaborator] [clock.rs:Clock]
- `Collaborator` also has default methods that report unreadable or missed callbacks, a limit to name in coverage notes, and whether callbacks may be unreachable. [mod.rs:undecodable] [mod.rs:undecodable_cause] [mod.rs:limits_note] [mod.rs:callbacks_may_be_unreachable]
- `drain_and_correlate` polls the collaborator, turns matching callbacks into findings and writes the coverage rows. `PendingRegistry::note_unprobed` records why an input was not probed. [drain.rs:drain_and_correlate] [pending.rs:note_unprobed] [pending.rs:Unprobed]
- `LocalCollaborator::start` (feature `oast-listener`) takes `<zone>` or `<zone>=<public IPv4>` and returns an error for any other form. `InteractshClient` (feature `oast-interactsh`) uses a remote server. [listener.rs:start] [listener.rs:parse_listen] [interactsh.rs:InteractshClient]

## Invariants

- The mock can represent both supported and unavailable collaborator states. [mock.rs:MockCollaborator::new] [mock.rs:MockCollaborator::unavailable]
- Polling the mock drains its scripted inbox. [mock.rs:MockCollaborator::poll]
- A failed poll is logged and does not stop the drain. When no poll succeeded while a probe is pending, or callbacks could not be read, a family with sent probes and no hit is `Unavailable`, not `NotObserved`. [drain.rs:drain_and_correlate] [drain.rs:reconcile]
- An interactsh request ends after 60 seconds, and a poll answer above 64 MiB is an error. The listener serves at most 256 HTTP connections at once and closes each after 5 seconds. [interactsh.rs:REQUEST_TIMEOUT] [interactsh.rs:MAX_POLL_BYTES] [listener.rs:MAX_CONNECTIONS] [listener.rs:IDLE_TIMEOUT]

## Side Effects

- The mock updates its in-memory inbox and performs no network I/O. Other implementations may perform I/O as part of the collaborator lifecycle. [mock.rs:MockCollaborator::push_interaction] [mod.rs:Collaborator]
- The listener binds UDP port 53 and TCP port 80. When one cannot be bound, it uses a random port and logs which port to forward. [listener.rs:start] [listener.rs:start_on]

## Verification

Run `cargo test --lib --features oast-interactsh,oast-listener oast::` from the repository root.
