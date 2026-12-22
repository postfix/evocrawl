# Protocol adapters

## Overview

Supplies optional protocol adapters and reports their capabilities through a shared interface.

## Interface

- `ProtocolAdapter` exposes capability reporting and converts supplied descriptions and observations into `RecoveredOperation` records. [mod.rs:ProtocolAdapter] [mod.rs:RecoveredOperation]
- Each adapter implements `capability_id` to return a stable identity used in capability reporting and operation provenance. [mod.rs:ProtocolAdapter::capability_id]
- `adapter_capability_table` reports capabilities across adapters. [mod.rs:adapter_capability_table]

## Invariants

- Capability reporting distinguishes unavailable features or dependencies from capabilities for which evidence has yet to be observed. [mod.rs:ProtocolAdapter::report_capability]
- Adapter I/O must flow through the shared harness boundary. [mod.rs:ProtocolAdapter::execute]

## Side Effects

- The default discovery, import, and normalization methods return empty results. The default execution method returns no observations and performs no I/O. [mod.rs:ProtocolAdapter::discover] [mod.rs:ProtocolAdapter::import] [mod.rs:ProtocolAdapter::normalize] [mod.rs:ProtocolAdapter::execute]

## Verification

Run `cargo test --lib --features proto-openapi protocol::` from the repository root.
