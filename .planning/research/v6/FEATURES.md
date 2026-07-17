# v6.0 FEATURES — protocol-recovery capability inventory (§9)

_Author: architect (synthesized from FeaturesResearch/librarian), grounded in north-star `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` §9.1–9.5 + §6.8._

## Two structural facts (drive scope)

- **Fact A — no non-form-HTTP door.** `src/detect/harness.rs` sends only `x-www-form-urlencoded` / GET / `multipart/form-data`. There is **no `application/json` raw-body send and no WebSocket transport**. §9.2 ("no adapter may bypass the universal execution service") forces a new gated JSON-body harness send (GraphQL/JSON-REST) and, for WS, a gated WS send or WS stays DISCOVERY_ONLY.
- **Fact B — `Candidate::Locus` = QueryParam|PathSegment|FormField.** Protocol operation args have no locus; reusing XSS/IDOR/BOLA needs a new `Locus` arm (JSON-pointer/operation-arg) or an adapter→Candidate bridge.

## §9.2 ProtocolAdapter contract (8 methods + `capability_id`)

`discover(input,policy)->candidates` · `import(description)->candidates` · `normalize(observation)->operation/message facts` · `synthesize(operation,bindings)->executable message` · `execute(message,envelope)->observations` · `mutate(seed,campaign)->candidate messages` · `correlate(observations)->invocation/effect links` · `report_capability()->capability status`. Invariant: **no adapter bypasses the execution service.**

| Method | GraphQL | REST/OpenAPI | WebSocket |
|---|---|---|---|
| discover | probe `/graphql`,`/api/graphql`,`/query`; detect via `{__typename}`/error-shape; embedded `POST {query}` in JS | probe `/openapi.json`,`/swagger.json`,`/v3/api-docs`; observed routes; JS `fetch`/`axios`; `Allow`/`OPTIONS` | upgrade endpoints from HTML/JS (`new WebSocket()`); existing `qjs.rs` shim already records `websocket`/`eventsource` |
| import | introspection JSON or `.graphql` SDL | OpenAPI v3 / Swagger 2.0 (paths/methods/params/requestBody/securitySchemes/servers) | AsyncAPI (later); subprotocol registry |
| normalize | observed `{query,variables,operationName}` + `data`/`errors`/`__typename` → op-facts | observed req/resp → method, route template, param provenance, response schema | frames → direction, frame type, envelope (JSON/STOMP/socket.io), msg-type + correlation id |
| synthesize | minimal valid `{query,variables}` (smallest type-checking selection) | smallest valid request; body via §9.4 bootstrap solver | minimal valid frame for the subprotocol |
| execute | gated JSON-POST harness send (NEW door) | gated send (GET works today; JSON body = NEW door) | gated WS send (NEW) or DISCOVERY_ONLY |
| mutate | arg/field/alias variation; validation-error field probe → Candidates for XSS/IDOR/BOLA | param/body/route/method variation → Candidates | message-field variation (defer) |
| correlate | op→effect via `__typename` + id producer-consumer (§6.8) | id producer (POST create) → consumer (GET/DELETE by id) → IDOR/BOLA | request frame → async response by correlation id |
| report_capability | §9.3 status per capability | same | same — DISCOVERY_ONLY at minimal ship |

## GraphQL (§9.5)

**Introspection happy path** yields operations (root fields), fields (name+args+type), input types (arg construction), output types (selection/response shape). **Fallback ladder when introspection disabled** (by evidence strength): observed operations → embedded documents (JS bundles via `jstier2` oxc) → persisted-query manifests (Apollo APQ, Relay) → validation-error field suggestions ("Did you mean X?") → response shape + `__typename` → bounded field/arg probing (reserved `EnumBudget`).

**The four-way distinction (§9.5, non-negotiable, maps to §6.8 relation types):** schema existence ≠ operation reachability ≠ field authorization ≠ resource authorization. "A descriptive role/ownership dependency MUST NOT become expected authorization policy merely because it was observed."

**Verdicts** — Table-stakes: detect+discover; introspection import→facts (needs JSON-POST door); observed/embedded normalize; `report_capability` with the 4-way distinction; minimal read synthesize/execute + `__typename`/id correlation reusing IDOR/BOLA. Differentiators: introspection-off ladder (validation-error probe + persisted-query import); field-authz matrix via multi-identity replay; alias-batch mutate. Anti-features (→v7): subscriptions execution, DoS/complexity attacks, federation/stitching, batching-based rate-limit bypass.

## REST/OpenAPI (§9.4)

**Import:** `servers[]`, `paths.{route}.{method}` → operation; `parameters[]` (path/query/header/cookie + schema + required), `requestBody.content.{media}.schema`, `responses`, `security[]` → `components.securitySchemes`. Swagger 2.0 = bounded variant.

**Description-free signals (§9.4):** observed traffic · route templates · JS call sites (reuse `jstier2` oxc) · **identifier producer-consumer relationships** (the IDOR/BOLA backbone) · response schemas+examples · validation/error messages · method negotiation (`OPTIONS`/`Allow`/405) · content-type negotiation (415/`Accept`) · form semantics + labels · bounded route/method variants.

**Evidence fusion, not precedence (§9.1):** stale spec op + live route coexist as competing hypotheses (`confidence`+`evidence_refs`, `validation_state=candidate`); promote to confirmed only via a controlled discriminator (replay). Never a single source-of-truth import.

**Request-bootstrap solver (§9.4)** — the highest-complexity item: derive the smallest valid body inside a §7 discovery capsule with declared effects + cleanup. Minimal v6 ships READ-only synthesis; mutating-op validation = DEGRADED/DISCOVERY_ONLY until capsule+solver land.

**Verdicts** — Table-stakes: OpenAPI import→inventory; JS-callsite/observed normalize; id producer-consumer correlation → BOLA/IDOR; read-only GET synth/execute; stale-vs-live coexistence. Differentiators: request-bootstrap solver; method/content-type negotiation; bounded route/method enumeration; securityScheme→Identity binding. Anti-features (→v7): Schemathesis-grade stateful fuzzing; gRPC/WSDL/SOAP/AsyncAPI; mutating-op exploitation.

## WebSocket

Discovery + observed-message normalization are pure-Rust surface work → **table-stakes**. `synthesize`/`execute` need a WS transport absent from the harness → **differentiator** (gated `proto-ws` feature) or **DISCOVERY_ONLY** at minimal ship. Anti-features: message-mutation campaigns, subscription fuzzing, binary/protobuf frames.

## Capability registry (§9.3) — 7 statuses + honesty rule

| Status | Meaning | Typical v6 use |
|---|---|---|
| SUPPORTED | discovery+execution+mutation+oracle implemented | GraphQL/REST read + IDOR/BOLA reuse |
| DISCOVERY_ONLY | identified, not fully exercised | WS at ship; REST mutating pre-solver |
| DEGRADED | limited features | GraphQL with introspection off |
| POLICY_BLOCKED | implemented but policy disables | mutating ops without `allow_destructive` |
| UNAVAILABLE | adapter/dep absent | feature not compiled in |
| NOT_OBSERVED | no evidence it applies | no GraphQL endpoint seen |
| UNASSESSED | budget/reachability prevented assessment | endpoint found, `EnumBudget` exhausted |

**Load-bearing honesty rule (§9.3):** the report MUST NOT equate `NOT_OBSERVED` with `NOT_PRESENT`. Spec/test-enforced string discipline.

## Minimal-but-honest v6 line

MUST ship (SUPPORTED/DEGRADED): `ProtocolAdapter` trait (feature-gated) · new gated JSON-body harness send · GraphQL discover+introspection+normalize+minimal read+correlation (DEGRADED when introspection off) · REST OpenAPI import+JS/observed normalize+id correlation+read-only GET · capability registry (7 statuses, NOT_OBSERVED≠NOT_PRESENT). Honestly DISCOVERY_ONLY: WebSocket (discover+normalize), REST mutating validation, GraphQL mutations. Anti-features → v7+: any new vuln family, gRPC/WSDL/AsyncAPI, Schemathesis-grade fuzzing, subscription exploitation.
