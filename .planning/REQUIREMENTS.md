# Requirements: EvoCrawl (Rust) — v6.0 Protocol reconstruction

Milestone type: **brownfield build** on the shipped v1.0–v5.0 foundation. Give the crawler/scanner
**protocol-aware reach** — recover and exercise **GraphQL** and **REST/OpenAPI** operations and adapt to
**WebSocket** surfaces — through a uniform **`ProtocolAdapter` contract** (§9.2) whose every send flows
through the one gated harness chokepoint, with an honest per-adapter **capability registry** (§9.3).
Next increment of the post-v4 DAST-platform trajectory (v3 evo + v5 model), governed by the **8 adoption
guardrails** (`docs/ideal_modern_dast_architecture_REVIEW.md`).

Grounded in `.planning/research/v6/` (SUMMARY + STACK + FEATURES + ARCHITECTURE + PITFALLS, all
source-cited + confidence-graded) and the north-star spec
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (§9.1–9.5, §6.8, §7, §19).

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All three protocol adapters are
   `dep:`-gated, OFF-by-default cargo features (`proto-graphql` / `proto-openapi` / `proto-ws`, mirroring
   `persist`/`jstier2`/`jstier4_qjs`). The default `x86_64-unknown-linux-musl` graph gains **no crate, no
   C/OpenSSL/native-tls/`aws-lc-sys`/`*-sys`**. `cargo tree -e no-dev` default graph unchanged; the
   banned-dep-class gate + firing negative control stay green and are **extended** to run the class
   detector against each adapter-feature graph. Every rustls-touching dep is `default-features=false`
   (ring only, never aws-lc-rs).
2. **Send-monopoly: ONE gated chokepoint (§9.2 "no adapter may bypass the universal execution service").**
   Every protocol send — JSON body (GraphQL/REST) and WebSocket frame — funnels through the harness
   `scope → method → destructive → budget → rate` gate chain in `src/detect/harness.rs`. No adapter has a
   send path outside the harness; the send-monopoly source-scan + `.smtc` spec are **extended** to cover
   every adapter module, with a firing `test-bypass` negative control.
3. **Black-box only.** No target instrumentation. Discovery, recovery, and exercise use only externally
   observable signals (introspection, observed traffic, JS call sites, error/negotiation behavior,
   bounded probing). Operator-supplied inputs (a spec file/URL, an endpoint override) are configuration.
4. **One increment; honesty first.** v6 recovers + exercises surface and **reuses the existing
   XSS/IDOR/BOLA detectors — no new vuln family** (that is v7). Every adapter ships a real
   `report_capability()` over the 7-status §9.3 lattice; **`NOT_OBSERVED` is never `NOT_PRESENT`**. The
   full typed §6.8 dependency **hypergraph** and the rest of the over-engineering cluster stay deferred
   until a finding earns it (guardrail 4).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: ADAPTER, SEND, OPENAPI, GRAPHQL, WS, DEPS. **Extended**
from v1–v5: OUT, SEC, BUILD (numbering continues).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) reqs — all VALIDATED and SHIPPED.** See
> `.planning/MILESTONES.md` / `MILESTONE-AUDIT.md`. Not re-listed here.

## v6.0 Requirements

### ADAPTER — uniform protocol-adapter contract + honest capability registry

- [ ] **ADAPTER-01**: A `ProtocolAdapter` trait (§9.2) exposes the 8 methods (`discover` / `import` /
  `normalize` / `synthesize` / `execute` / `mutate` / `correlate` / `report_capability`) + a
  `capability_id`; the GraphQL, OpenAPI, and WebSocket adapters each implement it. All adapter code is
  behind its `proto-*` feature, absent from the default build.
- [ ] **ADAPTER-02**: A capability registry (§9.3) models the 7 statuses (`SUPPORTED`, `DISCOVERY_ONLY`,
  `DEGRADED`, `POLICY_BLOCKED`, `UNAVAILABLE`, `NOT_OBSERVED`, `UNASSESSED`); each adapter reports
  per-capability status. A feature-disabled adapter reports `UNAVAILABLE` (present in the table), never
  omitted; `NOT_OBSERVED` is never rendered as `NOT_PRESENT` (test-enforced). Reuses the v5
  `CoverageStatus`/`RelationCoverage` honesty machinery where applicable.

### SEND — universal execution service extended (no bypass, §9.2)

- [ ] **SEND-01**: A new gated `Harness` method sends `application/json` request bodies (GraphQL POST +
  JSON-REST) through the identical gate chain (`scope → method → destructive → budget → rate`) and the sole
  `identity.auth_ctx.send()`. POST/PUT/PATCH/DELETE stay destructive-gated (`allow_destructive` required);
  a gate-denied send is neutral. No new reqwest client.
- [ ] **SEND-02**: A new `Locus::JsonBody{ path }` (or an adapter→`Candidate` bridge) lets recovered
  protocol operations be exercised as `Candidate`s by the existing XSS/IDOR/BOLA detectors **unchanged**.
  Back-compat: extending `Locus` does not break cross-version surface JSON (Candidates are not serialized
  into the surface).
- [ ] **SEND-03**: A new gated WebSocket send door in `harness.rs` performs a bounded one-shot
  connect → send → receive → close through the identity's client, re-applying `scope → destructive →
  budget → rate`. WS TLS uses the process **ring** provider (never a second crypto provider / aws-lc-rs).
- [ ] **SEND-04**: The send-monopoly enforcement is extended to the new egress: the cargo source-scan
  module list **and** the `.smtc/analyzers/send-monopoly.yaml` `sources` cover every `proto-*` adapter
  module, and a `#[cfg(feature="test-bypass")]` negative control **fires** on a direct reqwest/WS send
  inside an adapter. No protocol adapter has a send path outside the harness.

### OPENAPI — REST / OpenAPI recovery (§9.4)

- [ ] **OPENAPI-01**: The crawler imports an OpenAPI v3 description (JSON; YAML only via a musl-clean,
  maintained parser — never `serde_yml`) into typed REST operations (paths/methods/parameters/requestBody/
  security/servers), folded into the attack surface.
- [ ] **OPENAPI-02**: Description-free REST recovery reconstructs operations from observed traffic, route
  templates, and JS call sites; recovered endpoints enter the normalized endpoint inventory + surface.
- [ ] **OPENAPI-03**: Stale spec operations and live observed routes coexist as competing evidence with
  provenance (§9.1); an operation is promoted to confirmed-reachable only by a controlled discriminator
  probe — never by trusting the description.
- [ ] **OPENAPI-04**: Identifier producer-consumer relationships (create → read/delete-by-id) are
  correlated and feed the existing IDOR/BOLA differential; read-only GET operations are synthesized +
  executed through the harness. Mutating-operation exercise stays behind `allow_destructive` (default
  read-only; mutating validation reported `DISCOVERY_ONLY`/`POLICY_BLOCKED`, deferred to the §7 capsule).

### GRAPHQL — GraphQL recovery (§9.5)

- [ ] **GRAPHQL-01**: The crawler discovers a GraphQL endpoint and recovers the schema via introspection
  (the canonical introspection document), producing operation/field/input-type/output-type facts folded
  into the surface.
- [ ] **GRAPHQL-02**: When introspection is disabled, recovery **degrades honestly** (status `DEGRADED`)
  via the full §9.5 fallback ladder: observed operations, embedded documents (jstier2), persisted-query
  manifests, validation-error field-suggestion probing, and `__typename`/response-shape evidence — all
  bounded by a reserved enumeration budget (never starving the detect budget).
- [ ] **GRAPHQL-03**: Recovered GraphQL operations are exercised as `Candidate`s (via SEND-01/02) through
  the existing XSS/IDOR/BOLA detectors; the **schema-existence / operation-reachability / field-
  authorization / resource-authorization** distinction is preserved and never collapsed into a fabricated
  authorization finding.

### WS — WebSocket adapter

- [ ] **WS-01**: The crawler discovers WebSocket upgrade endpoints (HTML/JS, reusing the `qjs.rs` recorder
  shim) and normalizes observed messages (direction, frame type, envelope/subprotocol, correlation id)
  into the surface.
- [ ] **WS-02**: A gated WebSocket send (SEND-03) synthesizes + executes messages under the identity's
  **origin-scoped** credentials (AuthScope-honoring; no cross-origin credential leak), with a bounded,
  deterministic connection lifetime + read window.

### DEPS — producer-consumer edges for multi-step exercise (finding-gated, §6.8)

- [ ] **DEPS-01**: Producer-consumer id/value-flow edges recovered from protocol operations (a create
  returning an id consumed by a later read/delete) drive multi-step operation exercise for IDOR/BOLA,
  **without** extending the evo GA reveal-map. The full typed §6.8 dependency hypergraph stays deferred;
  v6 grows only the edges a recovered operation concretely demands.

### OUT — Honest v6 output (extends v1–v5 OUT)

- [ ] **OUT-09**: v6 recovered surface + per-adapter capability status serialize honestly across
  JSON / NDJSON / SARIF 2.1.0: GraphQL/REST operations + WS endpoints appear in the surface, and the
  capability table renders every adapter's §9.3 status rows (mirroring v5's coverage table). `NOT_OBSERVED`
  and `UNAVAILABLE` rows are present, never silently omitted (test-enforced string discipline).

### SEC — Isolation & credential-scoping hold for protocol egress (extends v1–v5 SEC)

- [ ] **SEC-07**: All protocol egress (JSON-body + WebSocket) obeys the origin-scoped credential model: a
  protocol identity/connection attaches credentials only within its `AuthScope` (`OriginScopedJar`), so a
  cross-origin protocol endpoint cannot leak the seed origin's cookies/tokens. Verified by source-scan +
  isolation tests + a firing negative control. (Pairs with SEND-04, which extends the send-monopoly gate.)

### BUILD — Packaging, determinism & release (extends v1–v5 BUILD)

- [ ] **BUILD-11**: The default musl static binary is byte-unchanged by v6 — all three `proto-*` features
  OFF by default; `cargo tree -e no-dev` default graph unchanged; the banned-dep-class gate + firing
  negative control stay green **and** are extended to assert `aws-lc-sys` / `native-tls` / `*-sys` absent
  in each adapter-feature graph (`--features proto-graphql`/`proto-openapi`/`proto-ws`).
- [ ] **BUILD-12**: A deterministic, network-free test suite covers every new stochastic/ordered path
  (GraphQL/REST bounded-probing order, WS message read window) against in-process fixture servers with
  seeded RNG + per-run state reset; each adapter feature builds + tests green; the release (default binary
  + feature-gated artifacts) is reproducible.

## Future Requirements (deferred to later milestones)

- Additional protocol families — gRPC/protobuf reflection, AsyncAPI/event metadata, WSDL/SOAP/XML — ship a
  family only when a real target demands it (§9.1 lists them; the §9.2 contract makes them additive).
- The full typed §6.8 dependency **hypergraph** (N-ary `DependencyHyperedge` with prerequisites/authority/
  validation_state) + the rest of the over-engineering cluster (belief-state IR, resource lineage,
  Pareto/QD archive) — deferred until a finding earns it (guardrail 4).
- REST/GraphQL **mutating**-operation exercise via the §9.4 request-bootstrap solver inside a §7 discovery
  capsule (declared effects + cleanup obligations) + operator-approved destructive mode.
- Protocol-specific **injection oracles** (GraphQL/REST SQLi/SSTI/etc.) — v7 injection-oracle suite (v6
  reuses the shipped XSS/IDOR/BOLA detectors only, no new vuln family).

## Out of Scope (v6.0, with reasoning)

- **New vuln families / injection oracles on recovered operations** — v7. v6 recovers + exercises surface
  and reuses existing detectors; shipping a new oracle would violate guardrail 3 without its own campaign.
- **Mutating/destructive protocol operations** (POST/PUT/DELETE synthesis, resource-factory bootstrap) —
  blocked by the send-monopoly method/destructive gate; needs `allow_destructive` + a §7 capsule with
  cleanup. v6 exercises read-only; mutating ops are reported honestly (DISCOVERY_ONLY/POLICY_BLOCKED).
- **gRPC / AsyncAPI / WSDL / SOAP adapters** — deferred; the contract is additive.
- **The full typed §6.8 hypergraph** — over-engineering-cluster; deferred (guardrail 4). v6 grows only the
  producer-consumer edges a recovered operation needs (DEPS-01).
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

## Traceability

| REQ-ID | Phase |
|---|---|
| ADAPTER-01, ADAPTER-02 | 33 |
| SEND-04 | 33 |
| SEND-01, SEND-02 | 34 |
| OPENAPI-01, OPENAPI-02, OPENAPI-03, OPENAPI-04 | 35 |
| DEPS-01 | 35 |
| GRAPHQL-01, GRAPHQL-02, GRAPHQL-03 | 36 |
| WS-01, WS-02 | 37 |
| SEND-03 | 37 |
| OUT-09 | 38 |
| SEC-07 | 38 |
| BUILD-11, BUILD-12 | 39 |

_v6.0 requirement count: 20 (ADAPTER 2, SEND 4, OPENAPI 4, GRAPHQL 3, WS 2, DEPS 1, OUT 1, SEC 1, BUILD 2)._
