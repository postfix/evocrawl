# Protocol adapters

## Overview

Supplies optional protocol adapters and reports their capabilities through a shared interface.

## Interface

- `ProtocolAdapter` exposes capability reporting and converts supplied descriptions and observations into `RecoveredOperation` records. [mod.rs:ProtocolAdapter] [mod.rs:RecoveredOperation]
- Each adapter implements `capability_id` to return a stable identity used in capability reporting and operation provenance. [mod.rs:ProtocolAdapter::capability_id]
- `adapter_capability_table` reports capabilities across adapters. [mod.rs:adapter_capability_table]
- `OpenApiAdapter::enrich_surface` imports a description, merges it with observed operations and returns `OperationMoves`. `OperationMoves::follow` moves rules declared later to the merged paths. [openapi.rs:enrich_surface] [openapi.rs:OperationMoves] [openapi.rs:follow]
- With `proto-h2-reflect`, `native_reflect_capability` returns rows that say why a native HTTP/2 reflection was refused or failed. [grpcweb.rs:native_reflect_capability]

## Invariants

- Capability reporting distinguishes unavailable features or dependencies from capabilities for which evidence has yet to be observed. [mod.rs:ProtocolAdapter::report_capability]
- Adapter I/O must flow through the shared harness boundary. [mod.rs:ProtocolAdapter::execute]
- An OpenAPI description that would need too much memory, or a YAML one with a `%TAG` directive, is refused with an error before the main parser runs. Schemas, rules and copied text are also limited, and a cut is logged. [openapi.rs:refuse_heavy_description] [openapi.rs:refuse_yaml_before_the_walk] [openapi.rs:MAX_PARSE_WEIGHT] [openapi.rs:MAX_PARSE_OBJECTS] [openapi.rs:MAX_BODY_SCHEMA_NODES] [openapi.rs:MAX_COPIED_TEXT_BYTES]
- `import_spec` and `import_invariants` return an error for an unreadable description. `enrich_surface` logs a warning and continues without it. A cut-off WSDL or AsyncAPI document is not imported. [openapi.rs:import_spec] [openapi.rs:enrich_surface] [soap.rs:enrich_surface] [asyncapi.rs:enrich_surface]

## Side Effects

- The default discovery, import, and normalization methods return empty results. The default execution method returns no observations and performs no I/O. [mod.rs:ProtocolAdapter::discover] [mod.rs:ProtocolAdapter::import] [mod.rs:ProtocolAdapter::normalize] [mod.rs:ProtocolAdapter::execute]
- OpenAPI, SOAP and AsyncAPI enrichment can send read requests through the harness and update the attack surface. [openapi.rs:enrich_surface] [soap.rs:enrich_surface] [asyncapi.rs:enrich_surface]

## Verification

Run `cargo test --lib --features proto-openapi protocol::` from the repository root. It runs the OpenAPI unit tests; integration tests in `tests/` cover the other adapters.
