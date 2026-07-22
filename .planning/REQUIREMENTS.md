# Requirements: EvoCrawl (Rust) — v15.0 Evolutionary discovery: runtime loop closure + protocol-family parity

> **STATUS: DRAFT — kickoff 2026-07-21.** Requirements for the v15.0 milestone. Both independence gates
> run at kickoff; the requirements-interrogator (code-verified) reshaped the milestone at intake — see
> "Reshape". Roadmap-red-team runs after the roadmap is drafted; findings folded before lock.

Milestone type: **brownfield build** on the shipped v1.0–v14.0 foundation.

## Reshape (requirements-interrogator BLOCKER F1 — code-verified, co-driver-ratified)

The kickoff premise was **"extend v13's evolutionary discovery loop (wired for openapi/graphql/ws) to the
three v10 families."** The independent interrogation REFUTED that premise against HEAD: **v13's evolutionary
active-discovery loop is DORMANT at runtime for every family.**
- `default_executor.rs:594` `Action::Invoke => {}` (no-op; its own comment defers realization to "the crawl
  coordinator (P77 wiring)"); `sidecar_executor` likewise does not realize Invoke.
- `Engine::run`'s op-level pass (`evo/mod.rs:380-432`) reads `executor.observed_op_reveal()`, but the trait
  default returns `None` (`evo/execute.rs:139`) and **no runtime executor overrides it** — so the op-level
  dependency-ordered insertion never fires in a real scan.
- `realize_invoke` / `discover_active` / `probe_with_token` (`evo/discover.rs`) are adapter-agnostic library
  helpers with **zero runtime callers** (only `discover.rs` internals + tests).
- `recovered_ops` / `inferred_schemas` / `calibrated_ops` are hardcoded `0` in every runtime executor
  (`default_executor.rs:699-705`, `execute.rs:235-241`, `sidecar_executor.rs:321-327`), so the `w_discover`
  fitness term (`fitness.rs:113 = calibrated_ops * w_discover`) contributes **0 at runtime**.
- `crawl.rs` (the coordinator) has **zero discovery dispatch**.

What v13 actually shipped: **static** operation recovery that DOES run (`enrich_surface` in `main.rs`) + the
pure discovery helpers + trait methods for the trio + the `Engine::run` op-pass **scaffold** + unit tests.
The evolutionary **active** loop (realize→synthesize→probe→reachability→`w_discover`) was never wired into a
scan. (The `discovery_coverage_table` already honestly marks soap/grpcweb/asyncapi discovery `Unavailable` —
`discover.rs:1144-1170`.)

**Co-driver ruling (kickoff, 2026-07-21): "Make the loop real, then reach parity (all six families)."** So
v15.0's PRIMARY goal is to **wire v13's runtime loop closure** — realize `Action::Invoke`, feed
`observed_op_reveal`, dispatch discovery from the coordinator — proven **end-to-end on the v13 trio first**
(a real net-free-fixture scan yields `calibrated_ops > 0` and a non-zero `w_discover` term: the acceptance
witness the loop is real), and THEN bring **SOAP / gRPC-Web / AsyncAPI** to parity on that now-real loop,
honest at each family's ceiling. This also closes v13's latent runtime gap for the trio.

## Scope ceilings (research-locked — the milestone's defining honesty constraints)

- **gRPC-Web has no message descriptor** and the protobuf crate class (`protobuf`/`prost`/`prost-build`/
  `protoc`) is BANNED (v10 lock). No valid protobuf body can be `synthesize`d ⇒ gRPC-Web **synthesis +
  active-probe reachability is honestly `Degraded`** (co-driver, FORK 2): discovery = service/method/path
  observation + `normalize` of observed grpc-web frames + `correlate` where observable. NO gRPC-Web message
  is synthesized or sent. Descriptor-optional import was considered + rejected (a FileDescriptorSet is itself
  protobuf wire format; hand-rolled decoding under the banned-crate constraint — deferred, not earned).
- **AsyncAPI broker bindings** (Kafka/MQTT/AMQP/NATS) have no transport in a black-box HTTP/WS crawler ⇒
  first-class **`Unavailable`** — never synthesized, probed, or faked.
- **AsyncAPI `ws://` publish is fire-and-forget** (interrogator BLOCKER F2, code-verified): a genuine
  pub/sub publish fans out to subscribers on OTHER sockets; the publisher socket receives **no echo of its
  own payload**, and `ws_send` reads only a bounded window on the SAME socket. So the ≥2-of-3
  discriminator-echo model (`reachability_verdict`, `discover.rs:960`) **structurally CANNOT confirm a
  publish** — a ws-publish op is retained `Unconfirmed`/`NotObserved`, **NEVER `Confirmed`/`Supported`, even
  under `--allow-destructive`**. Only the **`http`/`https` channel leg** (`inject_json`, request/response) is
  echo-observable and eligible for ≥2-of-3.
- **SOAP + AsyncAPI-http active probes are destructive-gated.** The SOAP door `inject_proto` (POST,
  `harness.rs:593` gate-2 denies without `allow_destructive`) and the AsyncAPI ws-publish / http-channel
  sends are write-shaped and cannot be read-classified. A family's active loop therefore requires
  `--allow-destructive`; read-safe default = static discovery + `normalize` + `correlate`, active leg
  reported **`PolicyBlocked`** (never a false clean). (v13's trio openapi-GET / graphql-query legs WERE
  read-classified — the v15 families structurally are not.)
- **Anti-inference hard rule carries (v11/v12/v13).** Operations / parameter schema / producer-consumer
  dependencies ALLOWED; **state-machine / sub-state probing NOT**. `DiscoveryProvenance` (`protocol/mod.rs:
  152-166`) is a closed enum — `{Declared, SpecDerived, Observed, Inferred, Probed}`, **NO `TraceInferred`
  variant** (a trace-inferred probe target is unconstructable at the type boundary).

**Explicitly OUT of v15.0 (co-driver, LOCKED at kickoff):**
- gRPC-Web message synthesis / active-probe / descriptor import (Degraded by construction).
- AsyncAPI broker-transport discovery (first-class `Unavailable`) + AsyncAPI ws-publish active reachability
  (structurally unconfirmable — F2).
- Protocol mutation / fuzzing (the `mutate` seam stays `PolicyBlocked`, unchanged from v10).
- Spec-free grammar inference (full RESTler-style grammar) — v15 extends v13's per-operation schema +
  dependency-edge shape, not a grammar engine.
- New protocol families beyond the shipped six adapters; non-Linux release engineering.

## Resolved design forks (recorded — not deferred)

```yaml
# FORK 0 — milestone shape, resolved after the interrogation BLOCKER (co-driver kickoff ruling)
decision:
  id: FORK:milestone-shape
  resolved_to: wire-runtime-loop-closure-then-family-parity (all six)
  evaluator: co-driver (on requirements-interrogator F1, code-verified)
  basis: |
    v13's active-discovery loop is dormant at runtime for ALL families (default_executor Action::Invoke is a
    no-op; observed_op_reveal never overridden in src; calibrated_ops hardcoded 0; crawl.rs has no discovery
    dispatch). 'Discovery parity' cannot extend a loop that does not run. v15 first makes the loop real
    (realize Invoke + feed observed_op_reveal + coordinator dispatch), proven end-to-end on the trio
    (calibrated_ops>0 in a real scan), THEN rides it for the three v10 families at honest ceilings.
  rejected:
    - library-parity-only (bring the three families to v13's dormant baseline): delivers code no scan
      exercises; leaves the same latent debt v13 left; not the co-driver's "full loop where achievable".
    - re-scope to a different milestone theme.

# FORK 1 — depth (co-driver kickoff)
decision:
  id: FORK:discovery-depth
  resolved_to: full-v13-loop-where-achievable-else-honest-degraded
  evaluator: co-driver
  basis: |
    Each family gets normalize + correlate + (where its ceiling allows) the full active loop on the
    now-real runtime path. SOAP + AsyncAPI-http can close the loop (under --allow-destructive); gRPC-Web
    synthesis + AsyncAPI-ws-publish + AsyncAPI-broker cannot and are honestly Degraded / Unconfirmable /
    Unavailable.
  rejected:
    - static-parity-only: leaves reachability inferred, not probe-confirmed — not parity.

# FORK 2 — gRPC-Web ceiling (co-driver kickoff)
decision:
  id: FORK:grpcweb-ceiling
  resolved_to: honest-degraded-observe-only (no message synthesis)
  evaluator: co-driver
  basis: no descriptor + protobuf crate banned => no valid protobuf body synthesizable.
  rejected:
    - descriptor-optional (--grpc-descriptor): FileDescriptorSet is protobuf wire format => hand-rolled
      decoding under the banned-crate constraint; heavy, deferred.

# FORK 3 — metered discovery doors (architect, v13-precedent fold; interrogator F6 refinement)
decision:
  id: FORK:metered-discovery-door
  resolved_to: metered-variant-through-the-existing-gated-chain (no new egress)
  evaluator: architect
  basis: |
    SOAP active probe needs Harness::inject_proto_metered; AsyncAPI-http/ws needs ws_send_metered. NOT a
    pure one-arg swap (interrogator F6): inject_proto currently calls inject_as (not inject_as_gated), and
    ws_send hand-rolls its own gate chain with no budget param. The metered variants must thread the
    reserved DiscoveryBudget into gate 4 while routing through the SAME gated chain / SAME client — no new
    egress, no new send-class. SEC-17's door-body-scoped assertion confirms no new token is added.
  rejected:
    - reuse execute_for_discovery default (delegates to execute): charges the SHARED detect budget (the v13
      P76-SC4 bug) => could starve XSS/IDOR/BOLA detection.
```

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary; ZERO new crate DECLARATIONS.** All
   v15 code sits behind the OFF-by-default `discover` feature (extended). **No new line is added to
   `Cargo.toml` `[dependencies]`** — the three families' deps (`quick-xml` / `base64` / `serde_norway`)
   already exist as v10 optional deps under `proto-soap` / `proto-grpcweb` / `proto-asyncapi`. `default =
   ["jstier2"]` compiles NONE of it. **Honesty distinction from v13/v14 (stated, not hidden):** v13's
   `discover` composed only over already-`discover`-gated crates ⇒ zero new crate in ANY graph. v15 EXTENDS
   `discover` to compose `proto-soap` + `proto-grpcweb` + `proto-asyncapi`, so the **`discover` feature graph
   now pulls `quick-xml` / `base64` / `serde_norway`** (already shipped + banned-dep-class-clean + musl-clean
   since v10). "Zero new crate in ANY graph" NO LONGER holds; "zero new crate declaration + default binary
   byte-unchanged + extended `discover` graph banned-dep-class-clean" DOES.
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every v15 send funnels through the
   existing gated doors + the two NEW metered variants (`inject_proto_metered`, `ws_send_metered`) which
   route through the SAME gated chain / SAME client (FORK 3). No adapter or executor constructs an HTTP/WS
   client; no new `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token. The recursive
   `tests/sec_regression.rs` scan covers `src/protocol/**` + `src/evo/discover.rs` + the runtime realization
   path path-aware and FIRES under `test-bypass` (each adapter's `_bypass_direct_send` control:
   `soap.rs:1038`, `grpcweb.rs:343`, `asyncapi.rs:467`).
3. **Black-box only; destructive is opt-in.** No target instrumentation. Active probes that are POST/publish-
   shaped (SOAP `inject_proto`; AsyncAPI ws/http send) are method-gated ⇒ `PolicyBlocked` without
   `--allow-destructive`, never a false clean. Reserved `DiscoveryBudget` partition bounds probe volume;
   retries disabled on the probe path.
4. **Discovery honesty — two axes, closed provenance, no false Firm.** SOURCING (`DiscoveryProvenance` ∈
   {`Declared`, `SpecDerived`, `Observed`, `Inferred`, `Probed`}; **NO `TraceInferred`**) rendered SEPARATELY
   from EVIDENCE-STATUS. Reachability reaches `Probed`/`Confirmed` ONLY via an actually-executed ≥2-of-3
   discriminator probe (`reachability_verdict`, `discover.rs:960` — 1-of-1 < 2 ⇒ `Probed`, never
   `Confirmed`), never surface-inferred, never from a unit-test fixture; an unprobed op stays `Unconfirmed`
   (ghost-op retained, never dropped/faked). State-machine probing rejected at construction.
5. **Coverage lattice reuse — no new status.** The §9.3 7-status `CapabilityStatus` covers v15: feature off /
   no adapter surface ⇒ `Unavailable` (incl. AsyncAPI broker channels); `--allow-destructive` absent for a
   POST/publish active leg ⇒ `PolicyBlocked`; gRPC-Web synthesis (no descriptor) ⇒ `Degraded`; AsyncAPI
   ws-publish (unconfirmable) ⇒ `NotObserved`; probe sent, no confirmation ⇒ `NotObserved`; ≥2-of-3 confirmed
   ⇒ `Supported`; reserved budget exhausted ⇒ `Unassessed`. Every applicable status renders per family.
6. **Determinism — pure/logical; wall-clock never asserted.** `normalize` / `correlate` / `synthesize` are
   pure over recorded observation vectors; `reachability_verdict` + the runtime realization decision are
   deterministic over recorded outcomes; seeded `ChaCha` for probe labels; the op-level insertion is
   RNG-free (does not advance the ChaCha stream — determinism preserved); net-free suite; per-family firing
   negative control.
7. **Non-starvation preserved (DISCOVER-03 / RT-13, now at runtime).** Every realized `Action::Invoke`
   routes through a metered door spending the reserved `DiscoveryBudget` partition — discovery probes can
   NEVER deduct from the shared detect budget (a real-path invariant test, extending v13 P76-SC4 from the
   library helper to the actual executor).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **Extended** categories (continue prior numbering): DISCOVER (from
DISCOVER-07, v13), FIT (from FIT-01, v13), SOAP (from SOAP-02, v10), GRPCWEB (from GRPCWEB-02, v10),
ASYNCAPI (from ASYNCAPI-02, v10), OUT (from OUT-17, v14), SEC (from SEC-16, v14), BUILD (from BUILD-28, v14).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) + v10.0 (13) + v11.0 (12) + v12.0 (12) + v13.0 (12) + v14.0 (10) reqs — all VALIDATED and
> SHIPPED.** See `.planning/MILESTONES.md`. Not re-listed here.

---

## Milestone v15.0 Requirements

### DISCOVER — runtime loop closure (the primary goal; extends v13 DISCOVER-01..07) (4)

- [x] **DISCOVER-08** (realize `Action::Invoke` at runtime — executor foundation): the real executors
  (`default_executor`, and `sidecar_executor` where applicable) gain an **adapter-registry field** (they
  hold only `{harness, forms}` today — `default_executor.rs:374-406`) + `recovered_ops` / `inferred_schemas`
  / `correlated_links` / `calibrated_ops` **counting logic** (no longer hardcoded `0`,
  `default_executor.rs:594,699-705`), and realize an `Action::Invoke` gene — `realize_invoke` → the
  adapter's **TRAIT** `synthesize(&RecoveredOperation, &bindings)` → a **METERED** door → `Harness`.
  **BLOCKER B1 fix (interrogator-adjacent, red-team-found):** the shipped `realize_invoke` (`discover.rs:441`)
  calls the UNMETERED `adapter.execute` (⇒ `replay_as`, shared detect budget) — v15 MUST route runtime
  realization through `execute_for_discovery` / `probe_with_token` (already metered, spending the reserved
  `DiscoveryBudget`); the trait-default `execute_for_discovery` (`mod.rs:359`, delegates to unmetered
  `execute`) is NOT relied upon for any family that probes. **Real-path non-starvation invariant test
  written against the ACTUAL executor realization path** (not the library helper — else it passes on
  `probe_with_token` while `realize_invoke` quietly starves detect): realized discovery spends ONLY the
  reserved partition. Coordinator-independent — provable at the executor/`Engine::run` level. Tests
  (net-free): a fixture Invoke realization sets `calibrated_ops > 0`; a gate denial yields a NEUTRAL outcome.
- [x] **DISCOVER-09** (feed the op-level loop — engine level): the real executor overrides
  `observed_op_reveal()` (`execute.rs:139`, default `None`) to return the `ObservedOpRevealMap` accumulated
  from `correlate` → `EffectLink`s during `evaluate`, so `Engine::run`'s cfg-gated op-level
  dependency-ordered pass (`evo/mod.rs:380-432`) is FED and emits a consumer `Action::Invoke` gene in the
  next generation — closing the PM↔ESM loop. **Proven at `Engine::run` level (coordinator-independent):** a
  hand-built pool containing a PRODUCER `Invoke` gene + a test executor returning a non-empty
  `ObservedOpRevealMap` yields a consumer Invoke next generation; absent an edge, the population is
  byte-identical to the no-op-reveal run (determinism; op-insertion RNG-free, ChaCha stream unadvanced).
  NB (red-team M3): `dependency_ordered_op` inserts a consumer Invoke ONLY when a producer op gene is already
  present — the "emitted during a real scan" claim (which needs op-seeding into `gene_pool`) belongs to
  DISCOVER-10, not here.
- [x] **DISCOVER-10** (coordinator dispatch + scan-scoped budget + end-to-end witness): the discovery loop
  runs inside an actual scan (`crawl.rs run_esm`, which today builds `DefaultExecutor::new(harness, forms)`
  with `gene_pool(&[])` per page in a concurrent `JoinSet` — `crawl.rs:564,1003`). The coordinator (a)
  builds + owns the adapter registry and hands it to the per-page executors; (b) **seeds producer `Invoke`
  genes** from recovered ops into `gene_pool` (so the op-pass can fire — red-team M3); (c) plumbs
  `DiscoveryPolicy` + a **SCAN-SCOPED shared reserved `DiscoveryBudget`** (red-team M5 — the per-`discover_active`-call
  partition, `discover.rs:857`, does NOT bound probe volume across concurrent pages) with a scan-scale
  non-starvation test; (d) folds discovered/reachable ops into the frontier + the v2 detect-engine surface
  (`rest_operations` / `concrete_get_endpoints`). **End-to-end runtime witness on the trio** (the acceptance
  proof the loop is no longer dormant): a real **net-free loopback-fixture** scan (`tests/common` raw-tokio
  FixtureServer reflecting the `_disc` token; the **production `OpenApiAdapter`** over the real gated door,
  NOT a stub — red-team m8) reaches `Confirmed` reachability via an actually-executed ≥2-of-3 probe and
  yields `calibrated_ops > 0`; a paired non-reflecting fixture stays `Unconfirmed`. The openapi GET leg is
  read-classified (`classify_probe` → `Idempotent`, no `--allow-destructive`) so the witness runs net-free
  in the default gate; the graphql leg counts toward the witness ONLY if `synthesize` embeds `_disc` into
  the query (red-team m7 — else openapi-alone satisfies `calibrated_ops > 0`, graphql dropped from the
  Confirmed-leg claim).
- [x] **DISCOVER-11** (two-axis honesty at runtime): reachability reaches `Probed`/`Confirmed` ONLY via an
  actually-executed ≥2-of-3 probe (never surface-inferred, never a fixture short-circuit); unprobed ops
  retained `Unconfirmed`; SOURCING (`DiscoveryProvenance`, closed enum incl. `Inferred`/`Probed`, NO
  `TraceInferred`) rendered SEPARATELY from EVIDENCE-STATUS; anti-inference guard holds (a `TraceInferred`
  provenance is unconstructable); ghost-ops retained, never faked. Tests: a discovered-but-unprobed op
  renders `Unconfirmed`; the closed-enum guard is exhaustive (no trace-inferred path); every §9.3 status a
  family can hold renders.

### FIT — discovery fitness effective at runtime (extends v13 FIT-01) (1)

- [x] **FIT-02**: `w_discover` contributes a NON-ZERO fitness term in a real scan (`fitness.rs:113`,
  `calibrated_ops > 0`), closing the v13 gap where it was moot. Proven by a **pre-registered ablation** —
  discovery-on vs discovery-off delta > 0 — over a net-free fixture with a discoverable operation; seeded,
  single-reading gate. Test asserts the fitness contribution is attributable to realized discoveries, not to
  fixture noise.

### SOAP — discovery parity on the real loop (extends v10 SOAP-01/02) (2)

- [x] **SOAP-03** (TRAIT normalize + correlate): implement `SoapAdapter::normalize(&ProtocolObservation) ->
  Vec<RecoveredOperation>` (fold an observed SOAP 1.1/1.2 response/fault into op facts; `Observed` on a
  successful response, NOT on a fault) and `SoapAdapter::correlate(&[ProtocolObservation]) -> Vec<EffectLink>`
  (producer-consumer edges) as **TRAIT** overrides (the op-loop calls the trait, not the inherent
  `synthesize@211`/etc — interrogator F3). Pure (XXE-safe quick-xml). Net-free tests on the TRAIT methods:
  response confirms `Observed`; fault does not; a returned id → downstream-param yields one `EffectLink`.
- [x] **SOAP-04** (TRAIT synthesize + active loop under `--allow-destructive`): add a TRAIT
  `synthesize(&self, &RecoveredOperation, &bindings) -> Option<ExecutableMessage>` override bridging to the
  inherent envelope builder (`soap.rs:211`, which has the WRONG signature for the trait — F3) + an
  `execute_for_discovery` override routing through NEW **`Harness::inject_proto_metered`** (FORK 3 —
  reserved-budget variant routing through `inject_as_gated`, NOT a new egress). SOAP method is `POST` ⇒
  `classify_probe` maps it `Mutating` (`discover.rs:940`) ⇒ probeable under `--allow-destructive`,
  `PolicyBlocked` without it. Tests: the TRAIT synthesize builds an envelope from a RecoveredOperation +
  bindings (not the inherent method); real-path non-starvation (reserved partition); `PolicyBlocked` without
  the flag.

### GRPCWEB — honest-Degraded discovery (extends v10 GRPCWEB-01/02) (2)

- [ ] **GRPCWEB-03** (TRAIT normalize + correlate, observe-only): implement
  `GrpcWebAdapter::normalize(&ProtocolObservation) -> Vec<RecoveredOperation>` folding an observed grpc-web
  frame (via `normalize_response@131`: service/method/path + `grpc-status`) into op facts, and `correlate`
  where an observed frame exposes an id binding — both TRAIT overrides (F3), pure, bounds-checked, no
  protobuf crate. Tests: `grpc-status:0` confirms `Observed`; non-zero does not; malformed framing yields no
  op (panic-free).
- [ ] **GRPCWEB-04** (honest ceiling — synthesis/active `Degraded`): NO TRAIT `synthesize` override — the
  op-loop gets `None` ⇒ no protobuf message is built or sent for gRPC-Web; the §9.3 row reports `Degraded`
  (descriptor-absent reason); gRPC-Web reachability derives ONLY from incidentally observed frames
  (`normalize`), never an active probe. Test: capability renders `Degraded` for gRPC-Web synth/discover-
  active; a source-scoped assertion that no discovery-path code constructs a gRPC-Web message body.

### ASYNCAPI — discovery parity split by leg (extends v10 ASYNCAPI-01/02) (2)

- [ ] **ASYNCAPI-03** (TRAIT normalize + real correlate): implement
  `AsyncApiAdapter::normalize(&ProtocolObservation) -> Vec<RecoveredOperation>` (fold an observed ws/http
  channel message into channel/op facts) and REPLACE the empty stub `correlate` (`asyncapi.rs:396`) with the
  real producer-consumer implementation (lift the static `correlate(channels)@228` to observations) — both
  TRAIT overrides (F3). Pure. Broker-bound channels yield NO op (`Unavailable`, not faked). Net-free tests
  on the TRAIT methods.
- [ ] **ASYNCAPI-04** (active loop split by leg + broker Unavailable — interrogator BLOCKER F2): the
  **`http`/`https` channel leg** (`inject_json`, request/response) IS echo-observable ⇒ eligible for ≥2-of-3
  reachability (`Probed`/`Confirmed` under `--allow-destructive`; requires a `classify_probe` `"http"` arm —
  today `http` falls to `Unknown`→`PolicyBlocked`, `discover.rs:946`). The **`ws://` publish leg is
  fire-and-forget** — no same-socket echo ⇒ reachability structurally UNCONFIRMABLE ⇒ retained
  `Unconfirmed`/`NotObserved`, **NEVER `Confirmed`/`Supported`, even under `--allow-destructive`**.
  **Broker channels first-class `Unavailable`** (never probed). Active sends route through NEW
  **`Harness::ws_send_metered`** (FORK 3, reserved-budget variant). Tests (net-free): the http leg reaches
  ≥2-of-3 deterministically under the flag; **a ws-publish op NEVER renders `Confirmed`/`Supported`** (the
  discriminating negative control for F2); a broker channel is never probed (`Unavailable`); `PolicyBlocked`
  without the flag; real-path non-starvation.

### OUT — honest discovery output & coverage (1)

- [ ] **OUT-18**: cross-format serialization + honest rendering of the v15 discovered-op surface (adapter,
  id, method, endpoint, `DiscoveryProvenance`, reachability) + the per-family two-axis coverage table
  (SOURCING × EVIDENCE-STATUS) across **JSON / NDJSON / SARIF 2.1.0**. **The per-family §9.3
  `discovery_coverage_table` ROW edits (`discover.rs:1147`, today trio-hardcoded + a comment marking
  soap/grpcweb/asyncapi `Unavailable` — F4) land in each family's OWN phase** (red-team M4 — else a family's
  coverage SC is unverifiable inside its phase); OUT-18 owns the cross-format serialization + round-trip over
  the now-complete table. **Run-level reachability is populated ONLY by an actually-executed probe** (else
  `Unconfirmed`) — kept SEPARATE from the static build-capability table (Part-C honesty). Documented notes:
  gRPC-Web synthesis `Degraded`; AsyncAPI broker `Unavailable` + ws-publish unconfirmable; SOAP/AsyncAPI-http
  active leg destructive-gated. `Unavailable` when `discover`/the family feature is not compiled. Net-free
  round-trip test.

### SEC — send-monopoly, hygiene & destructive honesty (1)

- [ ] **SEC-17**: (a) the recursive `tests/sec_regression.rs` scan covers the three adapters' discovery
  paths + the runtime realization path (`default_executor` Invoke) + `src/evo/discover.rs` path-aware and
  FIRES under `test-bypass` (adapters' `_bypass_direct_send` controls); (b) **door-body-scoped no-new-egress
  assertion** for BOTH new metered doors (interrogator F6 — `inject_proto_metered` must route through
  `inject_as_gated`; `ws_send_metered` threads the reserved partition into `ws_send`'s existing gate chain;
  neither adds a `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token beyond the delegated chain);
  (c) credential/PII hygiene — no captured secret/cookie/token reaches any discovered-op output or
  `EffectLink` (dedicated redaction test); (d) every discovery probe passes the per-request gate — an
  out-of-scope / destructive-blocklisted URL is fully denied; origin-scoped.

### BUILD — feature gating, byte-unchanged default, determinism & release (2)

- [ ] **BUILD-29**: `discover` extended to `["proto-openapi","proto-graphql","proto-ws","proto-soap",
  "proto-grpcweb","proto-asyncapi"]` with **zero new crate declarations** (`quick-xml`/`base64`/
  `serde_norway` already v10 optional deps); the byte-unchanged gate runs the EXACT command **`cargo tree -e
  no-dev`** (no features) and asserts the **FULL** sha256 ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — a mismatch is a HARD failure
  (interrogator F8 — full hash, not a truncated prefix); the extended `discover` graph is
  banned-dep-class-clean (no C / OpenSSL / native-tls / `aws-lc*` / `*-sys` / `h2` / protobuf-class);
  `scripts/banned-dep-gate.sh` extended (extended-`discover` block) + firing control; `discover_cfg_coverage`
  `nm` gate 2/2 (default rlib has no discover-only symbols); clippy == HEAD baseline (0 new). **A POSITIVE
  discover-graph membership assertion** (red-team m9): the `discover` graph contains EXACTLY the 6 expected
  proto-* features / the 3 added crates (`quick-xml`/`base64`/`serde_norway`) — a silent 4th crate creeping
  into `discover` fails the gate (the full-hash byte gate is deliberately blind to the discover graph, so the
  negative banned-class guard alone is insufficient). The honesty distinction (constraint 1 — discover graph
  gains 3 already-vetted crates) is documented.
- [ ] **BUILD-30**: net-free deterministic suite over every new path (pure `normalize`/`correlate`/
  `synthesize` byte-identical under fixed observation vectors; `reachability_verdict` + runtime realization
  deterministic over recorded outcomes; the DISCOVER-10 end-to-end witness `calibrated_ops>0` deterministic
  on the fixture; seeded `ChaCha`). **Per-family firing negative controls ship in each family's OWN phase**
  (red-team m10 — positive self-test fires on a known-discoverable fixture, negative control does not);
  BUILD-30 owns only the aggregate re-run + the composition gate. Release verification — `cargo build
  --release --target x86_64-unknown-linux-musl` (default AND `--features discover`) ldd-clean static-PIE
  (musl reproducible-hash leg CI-only if toolchain absent locally, carried v4–v14 caveat). Docs (README +
  ARCHITECTURE) refreshed with the **runtime loop closure**, the three families' parity, the per-family
  ceilings (gRPC-Web Degraded, broker Unavailable, ws-publish unconfirmable, SOAP/AsyncAPI-http active leg
  destructive-gated), and the `discover`-graph dep note.

---

## Traceability

| REQ-ID | Phase | Success criterion |
|---|---|---|
| See `.planning/ROADMAP.md` traceability — phases 84–90 (both independence gates folded). | | |

**Requirement count: 15** (DISCOVER ×4, FIT ×1, SOAP ×2, GRPCWEB ×2, ASYNCAPI ×2, OUT ×1, SEC ×1,
BUILD ×2).

---
*v15.0 Evolutionary discovery: runtime loop closure + protocol-family parity — REQUIREMENTS (DRAFT).
Grounded in-band against v13 `src/evo/{mod,discover,default_executor,execute,fitness}.rs` + the v10
`src/protocol/{soap,grpcweb,asyncapi}.rs` adapters. Requirements-interrogator ran at intake (code-verified):
BLOCKER F1 (dormant runtime loop) reshaped the milestone [co-driver ruling FORK 0]; BLOCKER F2 (AsyncAPI
publish unconfirmable) → ASYNCAPI-04 leg split; F3 (trait-vs-inherent signatures) → SOAP-03/04 +
GRPCWEB-03 + ASYNCAPI-03 all specify TRAIT overrides; F4 (trio-hardcoded coverage table + classify_probe) →
OUT-18 + ASYNCAPI-04 name the edit sites; F5 (parity overclaim) → resolved by making the loop real; F6
(metered-door plumbing) → SEC-17 door-body-scoped test; F7 (enum listing) → corrected (5 variants); F8 (sha
gate) → BUILD-29 full-hash hard-fail. **Roadmap-red-team ran on the drafted roadmap (code-verified):** B1
(`realize_invoke` bypasses the metered door → detect-budget starvation) → DISCOVER-08 metered-realization
fix + real-path test; M2 (executor adapter-registry + counting are the hidden 84/85 seam) → DISCOVER-08
foundation; M3 (op-pass needs seeded Invoke genes) → DISCOVER-09 engine-level SC + seeding moved to
DISCOVER-10; M4 (per-family coverage rows) + m10 (per-family negative controls) → moved into each family
phase (OUT-18/BUILD-30 keep serialization + aggregate); M5 (coordinator iceberg + scan-scoped budget) →
P85 split (dispatch vs witness) + scan-scale non-starvation SC; M6 (risk gradient) → P85 relabeled top
risk; m7 (graphql echo asymmetry) + m8 (production-adapter-over-loopback witness, no stub short-circuit) →
DISCOVER-10; m9 (positive discover-graph membership) → BUILD-29. Phases 84–90 (7). Co-driver-approved.*
