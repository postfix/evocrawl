---
author: architect
responsible: architect
phase: 60
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/research/v10/SUMMARY.md]
---

# Phase 60 — Foundation, module scaffold & shared send-door plumbing

**Goal (Hoare Q):** land all shared v10 substrate so families 61–63 are *additive* adapter impls,
and the default single-static-musl binary is provably (locally) byte-unchanged.

**Assumed (P):** the v6 `ProtocolAdapter` seam (`src/protocol/mod.rs`), the gated `Harness`
(`src/detect/harness.rs`), the 7-status `CapabilityStatus` lattice (`src/capability.rs`), and the
recursive `src/protocol/**` send-monopoly scan (`tests/sec_regression.rs`) are shipped and green.

**Requirements:** ADAPTER-03, ADAPTER-04, BUILD-19.

## Decisions (folded from ROADMAP red-team, authoritative)

- **[RT:door] — ONE generic door.** `Locus::ProtoBody { base, content_type, headers }` gated
  `any(proto-soap, proto-grpcweb)`, routed through `Harness::inject_proto` → `inject_as` (gate order
  `scope→method→destructive→budget→rate` inherited verbatim). Header allowlist
  (`SOAPAction`/`x-grpc-web`, never `te:trailers`) enforced at the door. Serves BOTH SOAP + gRPC-Web.
- **[RT:dep] / [FORK:grpcweb-crate deferred to P62].** `proto-grpcweb = ["proto", "dep:base64"]`
  (base64 already in lock ⇒ NO new crate); the protobuf-decode crate is the P62 design-fork call, so
  P60 scaffolds gRPC-Web with only the hand-rolled-frame dependency (base64).
- **[RT:asyncapi-yaml].** `proto-asyncapi = ["proto", "proto-ws", "dep:serde_norway"]` — serde_norway
  is AsyncAPI's own new crate (NOT via oas3). `proto-soap = ["proto", "dep:quick-xml"]`.
- Adapters registered in `adapter_capability_table()` in order soap→grpcweb→asyncapi (appended after
  websocket; the v6 golden order unchanged). Feature-off ⇒ a single `Unavailable` row, never omitted.

## Success criteria — all met (see SUMMARY.md)

ADAPTER-03 (features + scaffold + registry), ADAPTER-04 (generic gated door), BUILD-19 (nm
cfg-coverage gate + banned-dep matrix + byte-unchanged default).
