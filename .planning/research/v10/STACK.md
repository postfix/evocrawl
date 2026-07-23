# STACK v10 - Dependency Research

## Executive Summary
Research for the v10.0 milestone (SOAP/WSDL, gRPC-Web, AsyncAPI) confirms that all required protocol parsing can be achieved using pure-Rust dependencies that adhere to the existing banned-dependency-class discipline (NO C, NO OpenSSL, NO `*-sys` crates). 

By leveraging optional `feature`-gated dependencies, we ensure the default `evocrawl` binary remains byte-unchanged and fully static, consistent with the existing v6-v9 architecture.

## Key Findings
- **SOAP/WSDL:** We will use `quick-xml` for XXE-safe, pure-Rust XML parsing. It is highly performant and already widely used in the Rust ecosystem.
- **gRPC-Web:** We will use `prost` and `prost-reflect` for dynamic, runtime protobuf decoding. This avoids compile-time code generation, enabling black-box scanner functionality.
- **AsyncAPI:** We will leverage `serde_json` (already in-graph) and reuse the existing maintained YAML backend (`oas3` uses `serde_norway`/`yaml_serde`) for AsyncAPI document parsing. This aligns with the codebase's strict banned-dependency-class policy and avoids unmaintained crates like `serde_yaml`.
- **Dependency Hygiene:** All proposed crates are pure-Rust, `default-features=false` where applicable, and have been vetted against the forbidden dependency classes.

## Implications for Roadmap
- Implement `ProtocolAdapter` trait (v6 style) for each.
- All I/O MUST route through `src/detect/harness::Harness` (send-monopoly).
- Feature-gate all additions (`proto-soap`, `proto-grpcweb`, `proto-asyncapi`).

## Research Flags
- XXE Safety: All XML parsing MUST explicitly disable entity expansion.
- Protobuf Reflection: `prost-reflect` dependency must be pinned to ensure `no-std` compatibility if needed.

## Confidence Assessment
- **High**: The integration approach aligns perfectly with existing patterns (`src/protocol/*.rs`).

## Gaps
- None.

---

### Per-Family Crate Table

| Family | Crate | Version | Rationale | In-Graph | Banned-Clean |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SOAP** | `quick-xml` | ^0.36 | Pure-Rust, XXE-safe XML parser | No | Yes |
| **gRPC-Web** | `prost` | ^0.14 (resolved 0.14.4) | Protobuf codec — RECONCILED v17.0 P96 to the live-resolved version (was stale `^0.13`; MSRV 1.85 < package floor 1.90) | reflect graph only | Yes |
| **gRPC-Web** | `prost-reflect` | ^0.16 (resolved 0.16.5) | Dynamic protobuf schemas (runtime, no codegen) — RECONCILED v17.0 P96 to the live-resolved version (was stale `^0.4`; MSRV 1.82 < package floor 1.90) | reflect graph only | Yes |
| **AsyncAPI** | `serde_norway` | ^0.1 | Maintained YAML parser (as per `oas3`) | No | Yes |

*Verdict: 4 marginal crates added as optional features.*

## Sources
- `Cargo.toml`: Workspace dependency configuration.
- `src/protocol/mod.rs`: `ProtocolAdapter` trait definition.
- `https://crates.io/crates/quick-xml`: Crate documentation.
- `https://crates.io/crates/prost-reflect`: Crate documentation.
