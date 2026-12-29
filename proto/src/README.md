# Sidecar wire types

## Overview

Serde structures define the data exchanged between the Rust core and the optional browser worker.

## Interface

- `SidecarRequest` and `SidecarResponse` are the request and response records. [lib.rs:SidecarRequest] [lib.rs:SidecarResponse]
- `WirePolicy` carries egress policy data. `WireRevealEdge`, `WireTaintFlow`, and `WireCapability` carry observations and capability status. [lib.rs:WirePolicy] [lib.rs:WireRevealEdge] [lib.rs:WireTaintFlow] [lib.rs:WireCapability]

## Invariants

- Marker equality uses source and marker only. The optional redacted provenance anchor carries offsets and a digest. [lib.rs:WireTaintMarker] [lib.rs:WireTaintAnchor]
- An absent request policy uses the derived defaults. The destructive-operation permission defaults to false. [lib.rs:SidecarRequest] [lib.rs:WirePolicy]

## Side Effects

- None. Serde derives describe the wire representation and leave transport to callers. [lib.rs:SidecarRequest] [lib.rs:SidecarResponse]

## Verification

- Run `cargo test -p evocrawl-sidecar-proto` from the workspace root.
