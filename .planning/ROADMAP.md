# Roadmap: EvoCrawl (Rust) — v6.0 Protocol reconstruction

## Overview

Give the shipped v1–v5 crawler/scanner **protocol-aware reach** — recover and exercise **GraphQL** and
**REST/OpenAPI** operations and adapt to **WebSocket** surfaces — through a uniform **`ProtocolAdapter`
contract** (§9.2) whose every send flows through the one gated harness chokepoint, with an honest
per-adapter **capability registry** (§9.3). Next capability-dependency increment of the post-v4
DAST-platform trajectory (grounded on v3 evo + v5 model), under the three locked constraints
(single-static-musl default, one gated send chokepoint, black-box) and the 8 adoption guardrails.

**Why this is tractable to build.** Every adapter is a **feature-gated (`proto-graphql`/`proto-openapi`/
`proto-ws`), OFF-by-default** addition, so the default single-static-musl binary is **byte-unchanged** by
construction. GraphQL needs **no new crate** (reqwest + serde_json already in-tree; the introspection
query is a `const &str` + roll-your-own serde structs); OpenAPI adds one pure-Rust crate (`oas3`); WS adds
one that **upgrades the existing reqwest client** (`reqwest-websocket` → reuses rustls+ring, cookies, auth
→ no parallel client). Recovered operations reuse the shipped surface (`DiscoveredEndpoint`), the existing
XSS/IDOR/BOLA detectors (via a new `Locus::JsonBody`), and the v5 coverage-table output plumbing. `[RT:B1]`
Recovered schema/variables/body are stored as **owned `String`** (SDL string / canonical JSON string),
**not** `serde_json::Value`, so `AttackSurface` keeps its `derive(Eq)` (Value is not `Eq`).

**Dependency-forced, risk-first ordering.** The two highest-risk facts are front-loaded. Phase 33 lays the
**contract + capability registry + the guardrail extensions** (banned-dep-class matrix per adapter graph;
the **cargo source-scan** extended to reach the adapter modules — `[RT:M-A]` load-bearing, not the
2-source-capped `.smtc` spec — with a firing negative control) so the send-monopoly / banned-dep discipline
exists **before** any real adapter, especially before the WS non-reqwest egress (research C3). Phase 34
lands the **shared execution substrate** — the new gated JSON-body harness door + `Locus::JsonBody` — that
GraphQL execution hard-needs (`[RT:m1]` REST GET does not, but the conservative 34→35→36 order still
holds). Phases 35–37 add adapters in increasing transport risk: **REST** (GET works on today's harness),
**GraphQL** (JSON door), **WebSocket** (the first true non-reqwest egress, gated one-shot). `[RT:M-E]`
**P35 and P36 are the milestone risk peaks** (most reqs + nearly all novel recovery logic) — each is
planned as **multiple sub-plans**, not one. Phase 38 renders the honest capability table + verifies the
isolation invariant across all egress; Phase 39 hardens (net-free determinism suite + banned-dep matrix +
byte-hash + reproducible release) and closes the milestone (security review + audit).

> Grounded in `.planning/research/v6/SUMMARY.md` (+ STACK / FEATURES / ARCHITECTURE / PITFALLS, all
> source-cited + confidence-graded) and the north-star spec
> `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (§9.1–9.5, §6.8, §7, §19).
>
> **Red-team folds:** the independent pre-mortem (`.planning/ROADMAP-REDTEAM-v6.md`, verdict
> **SHIP-WITH-CHANGES**, coverage PASS — 2 blockers / 6 majors / 5 minors) is folded in full; see the
> `[RT:…]` tags in the standing invariants + phase success criteria. Key folds: owned-String surface
> types (B1); full `#[cfg(any(proto-*))]` gating of shared-file edits + a P39 byte-hash (B2);
> cargo-source-scan reaches `src/protocol/**` (M-A); reqwest-feature passthrough via `proto-ws` (M-B);
> WS-client-tuned bypass tokens (M-C); `proto-ws`-only static WS discovery (M-D); P35/P36 as multi-plan
> risk peaks (M-E); `serde_yml`/`serde_yaml` absence check (M-F).

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default:** the default-feature
  `x86_64-unknown-linux-musl` build stays fully static (`ldd` → "not a dynamic executable"); all three
  `proto-*` features are OFF by default so the default `cargo tree -e no-dev` graph is **unchanged**. No
  C / OpenSSL / native-tls / `aws-lc-sys` / `*-sys` in any graph; every rustls-touching dep is
  `default-features=false` (ring only). `[RT:B2]` **Every v6 edit to a shared/non-adapter file** (the
  `Detector` trait, `AttackSurface`, `main.rs` registration, `cli.rs`, `sarif.rs`) is wholly
  `#[cfg(any(feature="proto-graphql",feature="proto-openapi",feature="proto-ws"))]`-gated with **zero
  un-gated lines** — including any new trait method and its collection loop — so no default codegen changes
  (a proxy-passing but binary-changing edit like an unconditional trait method is forbidden).
- **Send-monopoly holds — ONE chokepoint (§9.2):** every protocol send (JSON body + WebSocket frame)
  funnels through `src/detect/harness.rs` and the shared `scope → method → destructive → budget → rate`
  gate chain. No adapter has a send path outside the harness. `[RT:M-A]` The **load-bearing** enforcement
  is the cargo source-scan (`tests/sec_regression.rs`); it is extended to recurse every tree that holds
  adapter code — either a new `src/protocol/**` recursion (mirroring `scan_evo_file`) **or** all
  adapter+recovery code lives under `src/detect/**` (already scanned) — with a firing `test-bypass`
  negative control. The `.smtc` spec is best-effort only (2-source-capped + non-load-bearing here).
- **Black-box only:** no target instrumentation. Discovery/recovery/exercise use only externally
  observable signals; a spec file/URL or endpoint override is operator configuration, not instrumentation.
- **Honesty contract (hard, §9.3):** every adapter ships a real `report_capability()` over the 7-status
  lattice; `NOT_OBSERVED` is **never** `NOT_PRESENT`; a feature-disabled adapter reports `UNAVAILABLE`
  (present in the table), never omitted; introspection-disabled ⇒ `DEGRADED`, never "clean". The
  schema-existence / operation-reachability / field-authz / resource-authz distinction is never collapsed
  into a fabricated authorization finding.
- **No new vuln family:** v6 recovers + exercises surface and reuses the shipped XSS/IDOR/BOLA detectors
  only. Mutating/destructive protocol ops stay behind the destructive gate (read-only default). The full
  typed §6.8 hypergraph + the over-engineering cluster stay DEFERRED until a finding earns it (guardrail 4).

## Phases

| # | Phase | Goal | Requirements | Success criteria |
|---|---|---|---|---|
| 33 | Adapter contract, capability registry & guardrail extension | The `ProtocolAdapter` seam + §9.3 registry + banned-dep/send-monopoly discipline extended before any real adapter | ADAPTER-01, ADAPTER-02, SEND-04 | 6 |
| 34 | Gated JSON-body execution substrate | The new gated `inject_json` harness door + `Locus::JsonBody` so recovered ops run through existing detectors | SEND-01, SEND-02 | 4 |
| 35 | REST / OpenAPI adapter **(risk peak — multi-plan)** | Import + description-free recovery + evidence fusion + id producer-consumer → BOLA/IDOR; read-only GET execute | OPENAPI-01..04, DEPS-01 | 6 |
| 36 | GraphQL adapter **(risk peak — multi-plan)** | Introspection + full §9.5 fallback ladder (DEGRADED) + exercise via JSON door; four-way distinction preserved | GRAPHQL-01..03 | 5 |
| 37 | WebSocket adapter | Discover + normalize + the gated one-shot WS send door, origin-scoped | WS-01, WS-02, SEND-03 | 6 |
| 38 | Honest output & isolation | Capability table + recovered surface across JSON/NDJSON/SARIF; credential-scoping invariant across all egress | OUT-09, SEC-07 | 4 |
| 39 | Determinism, release & close | Net-free determinism suite + banned-dep matrix + byte-hash + reproducible release; security review + milestone audit | BUILD-11, BUILD-12 | 5 |

### Phase 33 — Adapter contract, capability registry & guardrail extension

**Goal:** Establish the `ProtocolAdapter` trait + the §9.3 capability registry + the feature scaffolding,
and **extend the banned-dep-class and (cargo) send-monopoly discipline to cover the adapter modules** — so
the guardrails exist before any real adapter (especially the WS egress) lands.

**Requirements:** ADAPTER-01, ADAPTER-02, SEND-04.

**Success criteria (observable):**
1. A `ProtocolAdapter` trait exposes the 8 §9.2 methods + `capability_id`; `proto-graphql`/`proto-openapi`/
   `proto-ws` cargo features exist (OFF by default) and compile with stub adapters reporting
   `UNAVAILABLE`/`NOT_OBSERVED`. `[RT:B1]` `cargo build --features proto-graphql,proto-openapi,proto-ws`
   (all three together) compiles.
2. A **new** `CapabilityStatus` enum (7 §9.3 statuses) + `AdapterCapability` record exist; `[RT:m3]` they
   reuse the v5 **rendering / SARIF-PropertyBag / coverage-table plumbing** (not the 5-variant v5
   `CoverageStatus` type). `report_capability()` is exercised by a test; `NOT_OBSERVED` is provably
   distinct from any "not present" rendering.
3. `[RT:m2]` P33 establishes the banned-dep **mechanism**: the class gate is extended to also scan the
   `--features proto-*` graphs and PASSES (vacuously at P33, since `oas3`/`reqwest-websocket` are not deps
   until P35/P37), with a **synthetic** firing negative control (a deliberately bad TLS/`*-sys` wiring is
   detected). The substantive per-adapter-graph scans land in P35 SC1 / P37 SC4 / P39 SC2.
4. `[RT:M-A][RT:M-C]` The **cargo source-scan** (`tests/sec_regression.rs`) is extended so every tree that
   will hold adapter code is recursed (a `src/protocol/**` recursion mirroring `scan_evo_file`, or all
   adapter code kept under the already-scanned `src/detect/**`); a `#[cfg(feature="test-bypass")]` negative
   control **fires** on a direct reqwest send placed in an adapter module, and a `src/protocol` coverage
   assertion is added. The token list is **reqwest-tuned** at P33; WS-client-specific tokens are added in
   P37 once the fork is resolved.
5. `[RT:B2]` Every shared-file touch in this phase (the `Detector` trait if extended, `AttackSurface`,
   `main.rs`, `cli.rs`, `sarif.rs`) is fully `#[cfg(any(proto-*))]`-gated — verified by an
   unchanged-v5-behavior/output test on the default build.
6. Default binary behavior + output are byte-unchanged (`cargo tree -e no-dev` default graph == v5 HEAD).

**Notes / risk:** medium — the risk is *discipline coverage*, not code volume. Front-loading SEND-04
mitigates research C3 (WS as a hidden second send plane) before WS exists. No real protocol logic yet.

### Phase 34 — Gated JSON-body execution substrate

**Goal:** Add the one new gated harness send path for `application/json` bodies + the `Locus::JsonBody`
candidate arm — the shared substrate GraphQL execution requires — **without** a parallel client and
**without** changing the gate chain.

**Requirements:** SEND-01, SEND-02.

**Success criteria (observable):**
1. A new gated `Harness::inject_json` sends a JSON body through the identical `scope → method →
   destructive → budget → rate` chain and the sole `identity.auth_ctx.send()`; a fixture JSON endpoint is
   exercised end-to-end via an in-process server test (uses reqwest's already-available `json`).
2. POST/PUT/PATCH/DELETE JSON sends are destructive-gated (`allow_destructive` required); a gate-denied
   JSON send returns a **neutral** result (no request leaves) — proven by test.
3. A new `Locus::JsonBody{ path }` lets a `Candidate` inject a payload into a nested JSON field; the
   existing XSS and IDOR oracles run unchanged on a JSON-body candidate.
4. Extending `Locus` does not break deserialization of a v5-era surface JSON (Candidates are not part of
   the surface contract) — regression test; the send-monopoly source-scan still PASSES for `harness.rs`.

**Notes / risk:** medium — the correctness risk is the destructive-gate + neutral-denial semantics on the
new path. `[RT:m1]` Hard dependency for P36 (GraphQL POST); P35's read-only GET does not need it, but the
conservative 34→35→36 order is kept.

### Phase 35 — REST / OpenAPI adapter (risk peak — plan as multiple sub-plans)

**Goal:** Recover REST operations from an OpenAPI v3 description **and** description-free from observed
signals, fold them into the surface with evidence provenance, and drive the existing IDOR/BOLA via id
producer-consumer edges — read-only, gated. `[RT:M-E]` Plan as ≥2 sub-plans (e.g. *spec-import + read-only
exec* | *description-free recovery + producer-consumer correlation*).

**Requirements:** OPENAPI-01, OPENAPI-02, OPENAPI-03, OPENAPI-04, DEPS-01.

**Success criteria (observable):**
1. Importing an OpenAPI v3 spec (JSON; YAML via the musl-clean `oas3 yaml-spec` backend) yields typed REST
   operations (paths/methods/params/requestBody/security/servers) in the surface; the `proto-openapi`
   graph is banned-dep-clean (`--features proto-openapi`: no `*-sys`/native-tls/aws-lc-rs).
2. `[RT:M-F]` `cargo tree --features proto-openapi` contains **neither `serde_yml` nor `serde_yaml`** (the
   supply-chain rule — pure-Rust, so invisible to the `*-sys` gate) — asserted by a test / cargo-deny check.
3. Description-free recovery reconstructs operations from observed traffic + route templates + JS call
   sites; recovered endpoints appear in the normalized endpoint inventory.
4. A stale spec operation and a live observed route for the same resource **coexist** as competing evidence
   with provenance; the operation is marked confirmed-reachable only after a controlled discriminator probe
   — never from the spec alone (§9.1) — proven by a stale-spec fixture test.
5. A create→read/delete-by-id producer-consumer edge (DEPS-01) drives a multi-step IDOR/BOLA differential
   through the existing detectors; read-only GET operations are synthesized + executed via the harness.
6. Mutating operations are **not** auto-fired: without `allow_destructive` they are reported
   `POLICY_BLOCKED`/`DISCOVERY_ONLY`, verified by a test asserting no POST/PUT/DELETE leaves.

**Notes / risk:** milestone risk peak (5 reqs, 4 subsystems). Lowest transport risk (GET on today's
harness; POST reuses Phase-34's door). Dominant risk H3 (trusting a stale spec) — mitigated by SC4.

### Phase 36 — GraphQL adapter (risk peak — plan as multiple sub-plans)

**Goal:** Discover a GraphQL endpoint, recover the schema (introspection **or** the full §9.5 fallback
ladder when introspection is disabled), and exercise recovered operations through the existing detectors —
preserving the four-way authz distinction. `[RT:M-E]` Plan as ≥2 sub-plans (e.g. *introspection import +
exercise* | *the DEGRADED fallback ladder*).

**Requirements:** GRAPHQL-01, GRAPHQL-02, GRAPHQL-03.

**Success criteria (observable):**
1. Against an introspection-open fixture, the canonical introspection document recovers
   operation/field/input-type/output-type facts into the surface (no new crate; roll-your-own serde model;
   `[RT:B1]` schema/variables stored as owned `String`).
2. Against an introspection-**disabled** fixture, recovery reports `DEGRADED` and still recovers operations
   via the fallback ladder: observed ops, embedded documents (jstier2), persisted-query manifests,
   validation-error field-suggestion probing, and `__typename` — bounded by a reserved enumeration budget
   that never decrements the detect budget.
3. `[RT:m4]` Bounded probing treats a server rejection (400/429/complexity limit) as **signal, not error**;
   query batching/aliasing stays within the reserved budget and never trips a DoS-shaped amplification
   (deterministic, bounded).
4. A recovered GraphQL operation with a string argument is exercised as a `Candidate` (via the Phase-34
   JSON door) through the existing XSS/IDOR/BOLA detectors — no new vuln family.
5. The schema-existence / operation-reachability / field-authz / resource-authz layers are tracked as
   distinct evidence; a field present-for-owner / forbidden-for-peer does **not** by itself emit a
   fabricated authz finding (four-way distinction preserved) — proven by test.

**Notes / risk:** milestone risk peak. FP risk M1 (four-authz confusion) + H2 (introspection-off honesty),
both folded into explicit criteria. Depends on Phase 34's JSON door.

### Phase 37 — WebSocket adapter

**Goal:** Discover + normalize WebSocket surfaces and add the gated one-shot WS send door — the first true
non-reqwest egress — under the send-monopoly discipline extended in Phase 33.

**Requirements:** WS-01, WS-02, SEND-03.

**Success criteria (observable):**
1. `[RT:M-D]` WebSocket upgrade endpoints are discovered from HTML/JS via the always-on `jstier2` oxc
   analysis (static `ws://|wss://` literal + `new WebSocket(...)` recovery, a `proto-ws`-only path); the
   dynamic `qjs.rs` `websocket`/`eventsource` recorder shim additionally applies under `--features
   proto-ws,jstier4_qjs`. Observed messages are normalized (direction, frame type, envelope/subprotocol,
   correlation id) into the surface.
2. A new gated `Harness` WS send performs a bounded one-shot connect → send → receive → close through the
   identity's client, re-applying `scope → destructive → budget → rate`; WS TLS uses the process ring
   provider (no second crypto provider). `[RT:M-B]` Any reqwest feature `RequestBuilder::upgrade()` needs
   is enabled via `proto-ws = ["dep:reqwest-websocket", "reqwest/<feature>"]` — the **base** reqwest
   feature set (default graph) stays unchanged; `upgrade()` compiles under the unchanged base set.
   Exercised against an in-process fixture WS server.
3. WS credentials are **origin-scoped**: a cross-origin WS endpoint does not receive the seed origin's
   cookies/tokens (AuthScope honored) — proven by an isolation test. `[RT:m4]` Cookie + header auth carriers
   are supported via the reqwest-client upgrade; `?access_token=` query and first-message auth are handled
   or explicitly reported `DEGRADED`/`DISCOVERY_ONLY` (scoped honestly).
4. `[RT:M-C]` The `proto-ws` graph is banned-dep-clean (no `*-sys`/native-tls/aws-lc-rs); the send-monopoly
   negative control is extended to the chosen WS client's connect/send surface (per the design-fork
   outcome) and **fires** on a direct WS connect placed inside the adapter.
5. **Design-fork (resolve at this phase's discuss/plan with `anvil-design-options`):** `reqwest-websocket`
   (preferred, send-monopoly-clean — upgrades the reqwest client, no parallel plane) vs `tokio-tungstenite`
   (standalone; would need the scan-token + duplicate-roots handling). `[RT:gate_result recorded here]`
6. Default binary byte-unchanged; `proto-ws` off ⇒ WS types/fields absent from output.

**Notes / risk:** highest transport risk (C3 second send plane, H1 crypto provider, M2 WS auth) — all
front-loaded into Phase 33's discipline + the `reqwest-websocket` upgrade path.

### Phase 38 — Honest output & isolation

**Goal:** Render the recovered surface + per-adapter capability table across all output formats, and verify
the credential-scoping/isolation invariant across every protocol egress.

**Requirements:** OUT-09, SEC-07.

**Success criteria (observable):**
1. GraphQL/REST operations + WS endpoints appear in JSON/NDJSON surface output; the per-adapter capability
   table renders all §9.3 status rows (including `NOT_OBSERVED`/`UNAVAILABLE`) — none silently omitted —
   mirroring v5's coverage-table pattern.
2. v6 findings + the capability table serialize into valid SARIF 2.1.0 (schema-validated).
3. `NOT_OBSERVED` never renders as `NOT_PRESENT` and a feature-disabled adapter renders `UNAVAILABLE` — a
   test asserts the string discipline across all three formats.
4. SEC-07: an isolation test proves no protocol identity/connection leaks credentials cross-origin, with a
   firing negative control; all protocol egress is confirmed to route through the harness (source-scan).

**Notes / risk:** low-medium — reuses the v5 coverage-table + SARIF plumbing. Consolidates the honesty +
isolation invariants once all adapters produce data.

### Phase 39 — Determinism, release & close

**Goal:** Prove determinism + net-free testability over every new path, verify the byte-unchanged default
release + clean adapter graphs, refresh docs, and close the milestone.

**Requirements:** BUILD-11, BUILD-12.

**Success criteria (observable):**
1. A deterministic, network-free suite covers every new stochastic/ordered path (GraphQL/REST bounded-
   probing order, WS read window) against in-process fixture servers with seeded RNG + per-run state reset;
   byte-identical decision logs across runs.
2. BUILD-11: the default `cargo tree -e no-dev` graph == v5; the banned-dep-class gate + firing negative
   control PASS across the default and all three `--features proto-*` graphs (`aws-lc-sys`/`native-tls`/
   `*-sys` absent). `[RT:B2]` The v6 default musl release binary is **byte-hashed** against the pinned v5
   release hash under the reproducible-build toolchain (CI, where the musl toolchain is present); locally,
   the honest claim is "default dep-graph + behavior + output unchanged" (the musl-link/ldd/reproducible
   legs are CI-only, per the v4/v5 caveat).
3. Each adapter feature builds; the default binary + feature-gated artifacts release reproducibly.
4. Docs (`docs/`, MAP) refreshed by the archaeologist.
5. Independent **security review** (no High/Critical) + **MILESTONE-AUDIT** (built system re-read against
   v6 intent) run at close.

**Notes / risk:** low — hardening + close. The CI-only musl-link/ldd/reproducible legs carry the v4/v5
environment caveat (toolchain absent locally; banned-dep-class half runs anywhere via `cargo tree`).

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

_All 20 v6.0 requirements mapped (ADAPTER 2, SEND 4, OPENAPI 4, GRAPHQL 3, WS 2, DEPS 1, OUT 1, SEC 1,
BUILD 2). Coverage: 100% (red-team-verified 1:1)._

## Post-v5 trajectory toward the DAST platform (north-star)

Honestly-scoped, non-committal sketch of how the shipped product grows into
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`, governed by the eight adoption
guardrails. Each milestone is **one grounded increment**; scope/phases are set at that milestone's kickoff.
Ordering is capability-dependency, not a promise of dates.

| Milestone | Theme | Adds (north-star capability) | Grounded on | Stays opt-in |
|---|---|---|---|---|
| **v5.0** (SHIPPED) | State-aware model | control-state vs actor-overlay (§3.2/§6.3) + target-revision pinning (§6.1); relational-authz matrix widened (§13.3) | v4 authz + surface | — |
| **v6.0** (in flight) | Protocol reconstruction | uniform `ProtocolAdapter` (§9.2) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) + WebSocket adapter + honest capability registry (§9.3); producer-consumer edges grown finding-gated | v3 evo + v5 model | GraphQL/OpenAPI/WS adapters (feature-gated) |
| **v7.0** | Injection oracle suite | Per-class black-box oracles, each shipped only when real: reflected/stored/DOM XSS (have), SQLi/NoSQLi/cmd/SSTI, path traversal/LFI, open redirect, header/host injection — now over the v6-recovered protocol surface | v2 detect engine + v6 protocol | destructive families |
| **v8.0** | Out-of-band + opt-in collaborator | An OAST collaborator as an opt-in out-of-process capability unlocking SSRF, blind SQLi/cmd, OOB XXE, RFI | v7 oracles | OAST (always opt-in) |
| **v9.0** | Auth & session depth | JWT (alg/none) + OAuth-flow abuse, session fixation, CSRF, CORS, mass-assignment write-oracle, secret-in-JS + info-disclosure | v1 auth + v5 actors | — |
| **v10.0** | Business logic & workflow | Typed invariants + stateful scenarios (§14, incrementally), workflow/state-machine bypass, source-to-sink chains (§16); races/smuggling explicit opt-in | v5 model + v6 protocol | dangerous families |

**Cross-cutting, every milestone (the guardrails, restated as gates):**
- Single-static-musl **default** binary held (`ldd`-clean, no C/OpenSSL/`*-sys`/browser); browser, OAST,
  redb, and any protocol adapter are **opt-in / separate artifact**, never in the default graph.
- **One** gated send chokepoint — every new executor/OAST/adapter extends the harness gate chain + the
  send-monopoly source-scan; no parallel unpoliced send plane.
- **No vuln family ships without a real black-box oracle** + a normative per-family capability declaration
  + an honest vuln-class → coverage-status entry (§22). "Not assessed" is never "clean".
- The unified semantic model grows **one primitive at a time, each justified by a finding it unlocks** —
  never the 21-crate / big-bang rewrite. The over-engineering cluster stays **deferred** until earned.
- Product-conformance gates (semantic, per-milestone) are kept **separate** from the research-scale
  benchmark (§25), which is optional/paper-track, not a product gate.

## Records

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: decision/v6-protocol-reconstruction
  status: accepted
  title: "v6.0 = protocol reconstruction (GraphQL + OpenAPI/REST + WebSocket) via a uniform ProtocolAdapter contract"
  context: >
    Next capability-dependency increment on the north-star trajectory (v3 evo + v5 model). The crawler
    reaches relational/state surface but is blind to the API/WS surface a modern app exposes. Confirmed by
    co-driver 2026-07-17. Full scope (WS gated execute + full GraphQL fallback ladder) selected.
  decision: >
    Add GraphQL, REST/OpenAPI, and WebSocket adapters behind a uniform §9.2 ProtocolAdapter contract, all
    feature-gated OFF by default so the single-static-musl default binary is byte-unchanged. Every send
    stays behind the one gated harness chokepoint (a new gated JSON-body door + a gated WS door). Honest
    §9.3 capability registry; reuse the existing XSS/IDOR/BOLA detectors (no new vuln family). Grow only
    the producer-consumer dependency edges a recovered operation demands (full §6.8 hypergraph deferred).
  consequences:
    - "New gated JSON-body harness send + Locus::JsonBody is the shared execution substrate (Phase 34)."
    - "Recovered surface types store owned String, not serde_json::Value, to keep AttackSurface: Eq (RT:B1)."
    - "WebSocket is the first true non-reqwest egress; the cargo send-monopoly source-scan is extended to reach adapter modules in Phase 33 before it lands (research C3 / RT:M-A)."
    - "reqwest-websocket (upgrades the reqwest client) preferred over tokio-tungstenite for §9.2 cleanliness — WS-client design-fork resolved at Phase 37."

gate_result:
  record_author: architect
  accountable_owner: architect
  evaluator: anvil-roadmap-red-team
  id: gate_result/v6-roadmap-redteam
  gate: roadmap-pre-mortem
  status: pass
  verdict: ship-with-changes
  title: "v6.0 roadmap independent red-team — SHIP-WITH-CHANGES (coverage PASS)"
  detail: >
    Independent pre-mortem (.planning/ROADMAP-REDTEAM-v6.md): requirement coverage 100% 1:1; grounding
    verified accurate against shipped code; risk-first ordering sound. 2 blockers + 6 majors + 5 minors,
    ALL folded into this ROADMAP (see [RT:...] tags) before approval.
  folds:
    - "B1: owned-String surface types (AttackSurface keeps Eq)."
    - "B2: full cfg(any(proto-*)) gating of shared-file edits + P39 byte-hash of the default binary."
    - "M-A: cargo source-scan extended to reach src/protocol/** (load-bearing); .smtc best-effort only."
    - "M-B: reqwest-feature passthrough via proto-ws, base graph unchanged."
    - "M-C: WS-client-tuned bypass tokens added at P37 per the fork."
    - "M-D: proto-ws-only static WS discovery via jstier2; qjs shim scoped to jstier4_qjs."
    - "M-E: P35/P36 flagged risk peaks, planned as multiple sub-plans."
    - "M-F: serde_yml/serde_yaml absence check added to P35."
    - "m1-m5: dependency-note softening, P33 scan-wording, CoverageStatus-plumbing clarification, GraphQL batch/alias + WS auth-carrier criteria, REQUIREMENTS traceability filled."
```
