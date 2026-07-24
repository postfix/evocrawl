---
title: "v19.0 Internal Reuse Map — GA Engine + Adapters + Gated Door"
author: V19ReuseMap
date: 2026-07-24
confidence_key: |
  HIGH = read directly from real source code at cited file:line.
  MEDIUM = inferred from code shape / doc-comments without reading full body.
  LOW = guess / extrapolation.
---

# v19.0 Internal Reuse Map

## Purpose

Intake research for v19.0 (evolutionary undocumented-operation discovery). Answers
"exactly what do we EXTEND and WHERE does the new candidate-source / fitness term / oracle
plug in?" for each of the 6 areas in the assignment, with file:line citations and explicit
reuse hazard flags.

---

## 1. GA Core (`src/evo/gene.rs`)

### 1.1 Key types (HIGH)

| Type | File:line | Role |
|---|---|---|
| `ElementRef(pub String)` | `gene.rs:19` | Opaque element identity. GA never interprets it; adapter owns the naming convention. |
| `enum Action` | `gene.rs:37-64` | Interaction vocabulary: `TypeText`, `Click`, `Select`, `Upload`, `Submit`, `#[cfg(feature="discover")] Invoke`. |
| `struct Gene { element_ref, action, value: Option<String> }` | `gene.rs:69-83` | The (element, action, value) triple. |
| `struct Sequence { genes: Vec<Gene> }` | `gene.rs:88-162` | Chromosome. Enforces submit-genes-last via stable `sort_by_key(is_submit)` on every mutation. |
| `Scored<T> { item: T, fitness: f64 }` | `gene.rs:165-182` | Population element. |
| `type Population = Vec<Scored<Sequence>>` | `gene.rs:184` | The GA population. |

### 1.2 `Action::Invoke` gene — what it carries (HIGH)

```
gene.element_ref  = "op:<adapter_id>:<op_id>"
                    e.g. "op:openapi:GET /users/{id}"
                         "op:graphql:query users"
gene.action       = Action::Invoke
gene.value        = Some(r#"{"id":"42"}"#)   // flat JSON object of bindings
```

- `adapter_id` is `ProtocolAdapter::capability_id()` (`"openapi"`, `"graphql"`, `"websocket"`, …).
- `op_id` is everything after the second colon and may contain colons, slashes, spaces.
- The binding value is a flat JSON object; `discover::parse_bindings()` (`discover.rs:196`) hand-rolls the parse without serde_json dependency.
- `Action::Invoke` is **submit-class** (`is_submit() → true`) so it sorts to the END of every sequence alongside `Submit` genes (`gene.rs:57-60`). This invariant is load-bearing: it guarantees the forms fill (TypeText/Select/Upload) run before any Invoke dispatch.

**Source:** `gene.rs:40-64` (HIGH), `discover.rs:127-155` (HIGH, `parse_op_ref` + `parse_bindings`).

### 1.3 Where a NEW candidate/gene-source plugs in (HIGH)

There are **two** current plug-in points for Invoke genes:

**A) `seed_op_genes(ops: &[RecoveredOperation]) -> Vec<Gene>`** (`discover.rs:1181`)  
Converts `RecoveredOperation` records (from `adapter.discover()`) into schema-blind
`"op:<adapter>:<op-id>"` Invoke genes with empty `{}` bindings. Called in `crawl.rs::run_esm()` at
line 639. This is where v19 adds UNDOCUMENTED candidate ops (paths/methods not present in the spec /
introspection) as additional Invoke genes. The coordinator calls this BEFORE `engine.run()`, so the
new genes enter the initial pool.

**B) `DefaultExecutor::gene_pool(&mut self, captures: &[CapturedEndpoint]) -> Vec<Gene>`** (`default_executor.rs:560`)  
Builds the per-page gene pool from form inputs. Does NOT generate Invoke genes itself; they come
from `seed_op_genes` above (wired in `run_esm`). A v19 source that generates undocumented Invoke
candidates does NOT extend `gene_pool()` — it extends the `seed_op_genes` caller-side, or adds a
parallel `seed_undoc_op_genes()` function.

**v19 plug-in action (MEDIUM)**:
Add `seed_undoc_op_genes(known_ops: &[RecoveredOperation], strategy: &UndocStrategy) -> Vec<Gene>`
in `src/evo/discover.rs`, called alongside `seed_op_genes()` inside `run_esm()`. Each undocumented
candidate becomes an Invoke gene whose op-id encodes the mutated path/method/param-name, and whose
value carries a discriminator binding. The `DefaultExecutor::register_adapter()` path already
threads the right adapter through to `realize_invoke_metered`, so undocumented candidates ride the
same realization path with zero structural change.

---

## 2. Fitness (`src/evo/fitness.rs`)

### 2.1 Complete fitness contract (HIGH)

```rust
// Weights (fitness.rs:24-46)
pub struct Weights {
    pub w_submit:   f64,   // default 10.0 — R_submit proxy (noisiest; down-weighted per RT:MAJOR-5)
    pub w_fill:     f64,   // default  5.0 — R_fill (filled + uploaded)
    pub w_surface:  f64,   // default 20.0 — R_surface (novel URLs/forms/endpoints)
    pub w_state:    f64,   // default 15.0 — R_state (normalized-body novelty)
    pub p_invalid:  f64,   // default -2.0 — P_invalid (penalty per bad interaction)
    #[cfg(feature = "discover")]
    pub w_discover: f64,   // default 12.0 — calibrated discovery reward (FIT-01)
}
```

Score function (`fitness.rs:90-112`):
```
f = w_submit·[R_submit?1]
  + w_fill·(filled + uploaded)
  + w_surface·new_surface
  + w_state·[state_novel?1]
  + p_invalid·invalid
  + [#cfg(discover)] w_discover·calibrated_ops
```

The `w_discover` term is ADDITIVE, compiled to nothing under `default`, and rewards only
`SequenceOutcome::calibrated_ops` — the Firm (canary-echo-witnessed) subset of recovered ops.
Ghost-ops (recovered but not echoed) contribute `calibrated_ops=0` ⇒ zero reward (no false Firm).

**The v13 ablation discipline (`fitness.rs:35-44`, `discover.rs` FIT-01):**
- `w_discover` is `#[cfg(feature="discover")]` on the struct AND in `score()`.
- Under `default` the `score()` body is byte-identical: `let f = expr; #[cfg(discover)] let f = f + …; f`.
- The `Default::default()` on `Weights` is cfg-aware; 5-field vs 6-field struct under the two builds.

### 2.2 Where a new novel-surface-reveal fitness term attaches WITHOUT destabilizing the contract (HIGH)

Pattern established by `w_discover` (FIT-01):

1. Add `pub w_novel_ops: f64` adjacent to `w_discover` in `Weights`, behind `#[cfg(feature="discover")]`.
2. Add a carrier field `novel_ops: usize` to `SequenceOutcome` behind `#[cfg(feature="discover")]` with `#[serde(default, skip_serializing_if="usize_is_default")]` (RT-03 pattern, `execute.rs:50-70`).
3. In `WeightedFitness::score()`, add one line after the `w_discover` line:
   `#[cfg(feature="discover")] let f = f + (o.novel_ops as f64) * w.w_novel_ops;`
4. Populate `novel_ops` in `DefaultExecutor::realize_invokes()` at `default_executor.rs:619-670` by counting ops whose id was NOT in the adapter's pre-discovered set.
5. Pre-register the ablation (FIT-02 template): single reading, delta attributable to `novel_ops` contribution.

**Reuse hazard — fitness contract fragility (MEDIUM):**  
The two `let f = …` reassignment lines must stay adjacent and in order to remain dead-code-clean
under `default`. Adding a THIRD `#[cfg(discover)] let f = f + …` line works if placed at the END
of the chain. The fragility is: a future restructuring into `let mut f = expr` would break the
dead-code-under-default guarantee for ALL discover terms at once. The v19 author must NOT convert
to `let mut f` — keep the chain of `let f = f + …` rebinds.

A separate (and safer) option is a single composite discover term that rolls `calibrated_ops +
novel_ops` under one existing `w_discover` scalar — no new field, no new line. This only works if
the calibration oracle and the novel-surface oracle share the same weight, which they may not (novel
undocumented ops may deserve a HIGHER reward than calibrated-but-known ops). Separate fields are
cleaner.

---

## 3. Runtime Discovery Loop

### 3.1 `realize_invoke_metered` execution path (HIGH)

```
src/evo/discover.rs:461-510  realize_invoke_metered(gene, adapter, harness, budget)
  ├─ parse_op_ref(gene.element_ref) → (adapter_id, op_id)
  ├─ parse_bindings(gene) → Vec<(name, value)>
  ├─ build RecoveredOperation stub for op_id
  ├─ adapter.synthesize(&op, &bindings) → Option<ExecutableMessage>
  └─ if Some(msg):
       adapter.execute_for_discovery(&msg, harness, budget.inner) → Vec<ProtocolObservation>
```

The `budget.inner` is an `EnumBudget` (`harness.rs:343`). Gate 4 of the metered Harness door
(`inject_as_gated`, `harness.rs:490-497`) calls `try_spend(&eb.budget, eb.budget_max)` — the SAME
atomic fetch_update used by the v4 BOLA enum partition. One unit is spent per probe send, from the
RESERVED partition, NEVER the shared `ScanConfig::budget`.

**No new send class, no new Harness door** — this path rides `replay_as_metered` (OpenAPI GET) or
`inject_json_read_metered` (GraphQL POST, read-classified) already.

### 3.2 `DiscoveryBudget` (`discover.rs:317-352`) (HIGH)

```rust
pub struct DiscoveryBudget { inner: crate::detect::harness::EnumBudget }
// Wraps Arc<AtomicUsize> under the hood.
// clone() shares the counter across all executors on the same JoinSet (RT-13).
// is_exhausted() → true when budget_max > 0 && remaining() == 0.
// DiscoveryBudget::new(0) ⇒ unlimited.
```

Built once in `crawl.rs:1123` per scan: `DiscoveryBudget::new(evo_cfg.egress.max_requests)`.
Cloned into every per-page `DefaultExecutor` via `exec.set_discovery_budget(evo.discovery_budget.clone())` (`crawl.rs:641` range). Because `Arc` is shared, ALL executors decrement the SAME counter — probe volume is bounded across the concurrent `JoinSet` (red-team M5, explicitly documented).

### 3.3 `observed_op_reveal` / `ObservedOpRevealMap` (HIGH)

- `DefaultExecutor` holds `op_reveal_map: ObservedOpRevealMap` (`default_executor.rs:411-413`).
- In `realize_invokes()`, after `adapter.correlate()`, `op_reveal_map.observe_links(adapter_id, &links)` is called (`default_executor.rs:663-665`).
- `Executor::observed_op_reveal()` returns `Option<ObservedOpRevealMap>` (`default_executor.rs:908-913`).
- In `Engine::run()` (`mod.rs:388-431`), before breeding each generation: read `executor.observed_op_reveal()`. If non-empty, in the mutation step for each child: call `dependency_ordered_op(&child, op_map)` which inserts consumer Invoke genes after their producer Invoke genes.

### 3.4 `calibrated_ops` — the canary echo path (HIGH)

In `DefaultExecutor::realize_invokes()` (`default_executor.rs:662-669`):
```rust
let bindings = super::discover::parse_bindings(gene);
let sent: Vec<&str> = bindings.iter().map(|(_, v)| v.as_str()).collect();
if observations.iter().any(|o| canary_echo(&sent, &o.body)) {
    tally.calibrated_ops += 1;
}
```
`canary_echo()` (`default_executor.rs:1200+`) requires the sent binding VALUE to appear as a FULL
TOKEN (split on non-alnum boundaries) in the response body. This is the Firm confirmation oracle;
a ghost-op with no echo contributes `calibrated_ops=0`.

### 3.5 How discovered ops fold back into the frontier and detect surface (HIGH)

```
run_esm() → engine.run() → exec.recovered_operations() → EsmOutput.discovered_ops
  ↓
apply_esm_batch() (crawl.rs:708)
  ├─ sort_by(page_url) — determinism barrier
  └─ fold_ops_into_surface(&esm.discovered_ops, &mut report.rest_operations) (crawl.rs:803-808)
       → returns reachable non-mutating GET endpoint URLs
       → each enqueued to frontier as a scored seed
```

`fold_ops_into_surface()` (`discover.rs:1194+`) deduplicates by `(method, path)` when merging into
`report.rest_operations`. v19's undocumented ops that get confirmed fold through this exact path —
no new wiring needed; their `RecoveredOperation` records just need `reachable=true` set by the
oracle (same as the v15 openapi Confirmed path).

---

## 4. Adapters (`src/protocol/openapi.rs`, `src/protocol/graphql.rs`)

### 4.1 `ProtocolAdapter` trait (HIGH, `protocol/mod.rs:299-387`)

| Method | Sig | Role |
|---|---|---|
| `capability_id()` | `&str` | Stable adapter id (`"openapi"`, `"graphql"`, …). Keys the `DefaultExecutor::adapters` hashmap. |
| `discover(surface, policy)` | `Vec<RecoveredOperation>` | Recover candidate ops from observed surface (pure, no I/O). CURRENT source: heuristic surface scan or spec import. **v19 undoc-op-widening target.** |
| `import(description)` | `Vec<RecoveredOperation>` | Recover from spec/introspection doc (pure). |
| `normalize(observation)` | `Vec<RecoveredOperation>` | Fold one response observation into op + schema facts (DISCOVER-01). |
| `synthesize(op, bindings)` | `Option<ExecutableMessage>` | Build a concrete message from a recovered op + bindings (DISCOVER-04; pure). |
| `execute(msg, harness)` | `async Vec<ProtocolObservation>` | I/O method; routes through Harness doors. |
| `execute_for_discovery(msg, harness, budget)` | `async Vec<ProtocolObservation>` | Metered variant; gate 4 spends RESERVED partition. The default impl delegates to `execute()` (no metered routing). |
| `mutate(seed)` | `Vec<ExecutableMessage>` | Derive mutant messages (pure). NOT yet used in the v15 discovery loop (reserved). |
| `correlate(observations)` | `Vec<EffectLink>` | RESTler-style producer-consumer inference (DISCOVER-02; pure). |

### 4.2 OpenAPI adapter — current recovery, synthesize, execute_for_discovery (HIGH)

**`discover()`** (`openapi.rs:663-680`): calls `Self::recover_from_surface(surface)` which does heuristic surface-URL pattern matching + spec-import fusion. Produces `RecoveredOperation` records from the KNOWN surface only. Does NOT probe undocumented paths.

**`synthesize()`** (`openapi.rs:700-715`; body `openapi_synthesize`): builds a JSON body from explicit bindings + schema-derived required-field placeholders. For GET methods, the body is attached; `execute()` then threads the `_disc` binding as `?_disc=<token>` query param before calling `replay_as_metered`.

**`execute_for_discovery()`** (`openapi.rs:761-803`): identical to `execute()` except routes through `harness.replay_as_metered(harness.owner(), &candidate, budget)` instead of `replay_as`. This is how the `_disc` token reaches the server as a query param for GET endpoints, and the server CAN echo it back in the response body.

**WHERE UNDOC-OP WIDENING GOES for OpenAPI (HIGH):**  
Option A (preferred by reuse mandate): extend `discover()` to also emit `RecoveredOperation` records
for undocumented candidate paths derived by:
- Path-segment mutation (replace `{id}` with guessed resource names; try `GET /api/v1/admin`,
  `/api/v1/debug`, etc.).
- Method widening (for each known path, also try methods NOT in the spec: a spec with only `GET
  /users` → also probe `POST /users`, `DELETE /users`).
- Param widening (add `?format=json`, `?debug=1`, common hidden query-params).

These are new `RecoveredOperation` records with `provenance = DiscoveryProvenance::Observed`
(since they have not been observed — v19 may need a new provenance variant like
`Candidate` or they ship as `Unconfirmed` until confirmed). The key field:
`evidence_status: DiscoveryEvidence::Unconfirmed` until the `discover_active` ≥2-of-3 probe
confirms them.

The actual mutation logic can live in a new `src/evo/undoc_candidates.rs` (or in `discover.rs`)
and produce `Vec<RecoveredOperation>` fed to `seed_op_genes()` (not into the adapter's `discover()`
itself, since adapters are immutable shared references). The coordinator in `run_esm()` is the
natural injection point.

### 4.3 GraphQL adapter — current recovery, synthesize, execute_for_discovery, and the field-name-binding limitation (HIGH)

**`discover()`** (`graphql.rs:555-577`): calls `recover_from_surface()` which scans for observed
`{"query":"..."}` bodies + embedded `query {`/`mutation {` literals. Known fields only.

**`synthesize()`** (`graphql.rs:744-776`; body `graphql_synthesize`):
```rust
let field = op.id.strip_prefix("query ").unwrap_or(&op.id);
let selection: Vec<&str> = final_bindings.iter().map(|(k, _)| k.as_str()).collect();
let sel = format!("{} {{ {} }}", field, selection.join(" "));
let doc = format!("query {{ {sel} }}");
```
The bindings' KEYS become selection-set FIELD NAMES. So the discriminator binding
`("_disc", "esmtaintdisc0<32hex>")` becomes `query { users { _disc } }` — the token appears as a
FIELD NAME, not a value.

**Field-name binding limitation — the reason v15 dropped GraphQL to `Unconfirmed` (HIGH):**
A GraphQL server that doesn't have a `_disc` field on the `users` type will:
- Return an error: `{"errors": [{"message": "Cannot query field '_disc' on type 'User'."}]}`, OR
- Silently ignore unknown fields.
Either way, the response body does NOT echo the discriminator token value. `reachability_verdict()`
(`discover.rs:1008-1027`) counts 0 hits of the 32-hex token → `Unconfirmed`. This is structurally
uncorrectable without changing `graphql_synthesize` to embed the token as a VALUE.

**WHERE GRAPHQL FIELD-NAME FIX GOES FOR v19 (HIGH):**  
Fix `graphql_synthesize` (`graphql.rs:744-776`) to pass `_disc` as an ARGUMENT VALUE on a
introspected field's argument, NOT as a field name. Two approaches:
1. **Argument injection**: if the op has known args (from introspection), embed `_disc` as the
   value of the first string-typed arg: `query { users(search: "_disc_token") { id } }`. The
   server echoes the search term back in the response → `canary_echo` fires.
2. **Variable injection**: use a GraphQL variable: `query Q($v: String) { users(filter: $v) { id } }`
   with `variables: {"v": "_disc_token"}`. The JSON body includes the token as a VALUE; a server
   that reflects the variable in the response body (e.g., echo-style APIs) can echo it.

Both require `graphql_synthesize` to know what args are available (from `RecoveredOperation::inferred_schema`
or from introspection data stored in `GraphQlOperation`). The introspection import already captures
`args` per field (`graphql.rs:120`, `GraphQlArg`); the adapter must thread them into the synthesize
body.

**Reuse hazard — no clean existing hook for GraphQL arg-value binding (HIGH):**  
`graphql_synthesize` currently uses `final_bindings` keys as selection fields, ignoring their values
entirely. This is a design mismatch: the binding `(key, value)` model was designed for REST (key =
query param name, value = param value). For GraphQL, the key is a SELECTION FIELD (not an
arg name). To embed the discriminator as an arg value, `graphql_synthesize` needs either (a) a
separate `args` map passed alongside `bindings`, or (b) a convention where `_disc` binding is
treated as an arg value rather than a field name. The safest v19 path is a new `synthesize_with_args`
method or an extended `RecoveredOperation` field that carries known-arg names.

**WHERE UNDOC-OP WIDENING GOES for GraphQL (MEDIUM):**  
Undocumented GraphQL fields are fields NOT in the introspection schema (or with introspection off).
Discovery approach: send `query { <candidate_field> }` for common field names (`admin`, `debug`,
`__rawSQL`, etc.), or use the `Did you mean X?` error suggestion ladder already implemented in
`parse_field_suggestions()` (`graphql.rs:286-314`) to discover additional field names. New
`RecoveredOperation` records with those field names as `id = "query <candidate_field>"` feed
`seed_op_genes()` → `realize_invoke_metered` → `graphql_synthesize` → `execute_for_discovery`.
The confirm oracle for undocumented fields requires the arg-value fix above to work.

---

## 5. Gated Door (`src/detect/harness.rs`)

### 5.1 The inject_* metered read doors used for discovery (HIGH)

**`replay_as_metered(identity, candidate, enum_budget)`** (`harness.rs:1250`):
- GET-only verbatim replay with reserved-budget gate 4.
- Gate order: scope → method(GET-only enforced: `DESTRUCTIVE_METHODS` check still applies to deny
  non-GET) → destructive_url → `try_spend(&eb.budget, eb.budget_max)` [RESERVED] → rate → send.
- Used by OpenAPI's `execute_for_discovery`.

**`inject_json_read_metered(identity, url, payload, path, value, enum_budget)`** (`harness.rs:603`):
- POST, read-classified (method gate skipped, `enforce_method_gate = false`).
- Gate order: scope → [method gate SKIPPED] → destructive_url → `try_spend(RESERVED)` → rate → send.
- Used by GraphQL's `execute_for_discovery`.

**`inject_proto_metered(identity, url, body, enum_budget)`** (`harness.rs:772`):
- SOAP/proto POST, full method gate applies.
- Used by SOAP's `execute_for_discovery`.

**`ws_send_metered(identity, url, message, enum_budget)`** (`harness.rs:845`):
- WebSocket, full method gate applies.
- Used by AsyncAPI.

All four are `#[cfg(feature = "discover")]` or `#[cfg(feature = "proto")]` gated, and all route
through the private `inject_as_gated(…, metered: Some(enum_budget))` method — ONE gated send
implementation, multiple public entry points. No new door is needed for v19 unless a new SEND CLASS
(beyond GET, POST-read-classified, WS) is required.

### 5.2 The 5-gate chain (HIGH)

```
Gate 1  Scope          (SEC-01/03): URL must be in-scope (Url::parse + Scope::in_scope).
Gate 2  Method         (SEC-04): deny DESTRUCTIVE_METHODS unless allow_destructive.
         Bypassed for read-classified POST (GraphQL query, inject_json_read path).
Gate 3  Destructive URL (SEC-04): is_destructive() check even for GET.
Gate 4  Budget         (ENGINE-03): try_spend().
         Normal:  try_spend(&self.config.budget, …) — shared detect budget.
         Metered: try_spend(&eb.budget, …)           — RESERVED DiscoveryBudget.
Gate 5  Rate           (CRAWL-05): per-host GCRA wait.
```

`try_spend()` is a single `fetch_update` on the `Arc<AtomicUsize>`, race-free (`harness.rs:400+`).

### 5.3 How a discovery probe rides the DiscoveryBudget (HIGH)

```
crawl.rs:1123  DiscoveryBudget::new(evo_cfg.egress.max_requests)  // scan-scoped
crawl.rs:641   exec.set_discovery_budget(evo.discovery_budget.clone())  // Arc clone, shared counter
default_executor.rs:630  realize_invoke_metered(gene, adapter, &self.harness, &self.discovery_budget)
discover.rs:461  realize_invoke_metered → adapter.execute_for_discovery(&msg, harness, budget.inner)
harness.rs:603   inject_json_read_metered / replay_as_metered
                   → inject_as_gated(…, metered: Some(&budget.inner))
harness.rs:493     → try_spend(&eb.budget, eb.budget_max)  // RESERVED, never ScanConfig.budget
```

**v19 must NOT add any new Harness door** for undocumented REST/GraphQL probes. Both existing doors
(`replay_as_metered` for REST GET, `inject_json_read_metered` for GraphQL query POST) are already
the correct doors. POST-mutating ops (REST PUT/POST/DELETE, GraphQL mutations) remain `PolicyBlocked`
without `--allow-destructive` via gate 2 — this invariant carries.

---

## 6. Gates v19 Must Extend, Never Bypass

### 6.1 Send-monopoly (`tests/sec_regression.rs`) (HIGH)

**Three scan functions, all must continue to pass with zero real violations:**

| Scan function | Covers | Token banned | Fired by |
|---|---|---|---|
| `scan_detect_file` | `src/detect/**` (except harness.rs) | `reqwest` + `.send(` + `.execute(` | `review03_send_monopoly_no_direct_reqwest_in_detect` |
| `scan_evo_file` | `src/evo/**` | `reqwest` only (`.execute(` exempt: collides with `ProtocolAdapter::execute` method call) | `evo_send_monopoly_no_direct_reqwest_in_evo` |
| `scan_protocol_file` | `src/protocol/**` | `reqwest` only (same reason) | `protocol_send_monopoly_no_direct_reqwest_in_protocol` |

**v19 rule:** Any new Rust files placed in `src/evo/`, `src/protocol/`, or `src/detect/` must NOT
import `reqwest` (except harness.rs). The negative controls
`_discover_bypass_direct_send` (discover.rs), `_evo_bypass_direct_send` (execute.rs), and
`_bypass_direct_send` (openapi.rs, graphql.rs) are `#[cfg(feature="test-bypass")]` guards that
prove the scans FIRE.

**Body-scoped assertions** (also in sec_regression.rs): for each new metered Harness door that is
NOT covered by the recursive scan (harness.rs is exempt), a body-scoped assertion must be added
(pattern: `inject_proto_metered_body_no_direct_egress`, `ws_send_metered_body_no_direct_egress`).
v19 does NOT add new Harness doors (REST GET and GraphQL POST-read already exist), so no new
body-scoped assertion is needed — UNLESS v19 adds a new Harness method.

### 6.2 `nm` cfg-coverage gate (`tests/discover_cfg_coverage.rs`) (HIGH)

Proves the DEFAULT rlib contains NONE of the `discover`-only symbols and the `--features discover`
rlib contains ALL of them. `DISCOVER_MARKERS` list (`discover_cfg_coverage.rs:19-56`) includes:
`OpRevealMap`, `realize_invoke_metered`, `dependency_ordered_op`, `DiscoveryBudget`,
`classify_probe`, `discover_active`, etc.

**v19 rule:** Every new symbol introduced for undocumented-op discovery must be behind
`#[cfg(feature="discover")]`. New fields added to `SequenceOutcome`, `Weights`, or
`DefaultExecutor` for v19 MUST be cfg-gated. Add the new v19-specific symbols to
`DISCOVER_MARKERS` so the gate remains non-vacuous.

### 6.3 Banned-dep gate (`tests/banned_dep_gate.rs`) (HIGH)

**`build25_discover_graph_carries_no_banned_dependency_class`** (`banned_dep_gate.rs:347-390`):
- Asserts NO grammar-codegen crates (pest, lalrpop, etc.) in the `--features discover` graph.
- Asserts NO protobuf class (prost, protobuf, tonic, etc.) in the `--features discover` graph.
- Asserts NO redb/browser/OpenSSL/native-tls/*-sys in the `--features discover` graph.
- Asserts ZERO crate delta: `discover` is composition-only over `proto-openapi + proto-graphql +
  proto-ws + proto-soap + proto-asyncapi + proto-grpcweb`.

**v19 rule:** ZERO new `[dependencies]` declarations. The locked constraint (PROJECT.md) is
"ZERO new default-graph crate". For the discover graph, the additional constraint is no banned
class and no crate delta over the proto composition. Hand-roll everything or reuse existing serde_json
(already a dep).

### 6.4 Discover-graph membership assertion (`tests/banned_dep_gate.rs:351-368`) (HIGH)

The `build25_...` test additionally checks specific banned grammar-codegen crates by name (a slice
of `GRAMMAR` crates). The composition assertion is implicit: `crate_names(["--features","discover"])`
must equal the union of the individually-vetted proto feature graphs. Any new crate that appears ONLY
in the discover graph would fail this effectively (the banned-class check would need to accept it,
which requires an explicit allowlist extension — see `GRAMMAR` + explicit blocks).

### 6.5 Per-family firing controls (HIGH)

Per `tests/sec_regression.rs` pattern: every new Harness door body must have a
`#[cfg(feature="test-bypass")]` inline `reqwest::Client::new()` or similar negative-control line
that the body-scoped assertion detects. See:

- `inject_proto_metered_body_no_direct_egress` (sec_regression.rs) — fires under `discover,test-bypass`.
- `ws_send_metered_body_no_direct_egress` (sec_regression.rs) — fires under `discover,test-bypass`.

v19's undoc-op oracle must ship a per-oracle net-free firing negative control (the "every family
ships a real oracle + a FIRING negative control" locked invariant). This is a `tests/undoc_*.rs`
test file with a fixture that (a) confirms an undocumented op when the server echoes the discriminator
and (b) keeps a non-reflecting fixture at `Unconfirmed`.

---

## 7. Architecture Summary: v19 Extension Points

```
src/evo/discover.rs
  seed_undoc_op_genes()        ← NEW: generate Invoke genes for undocumented REST paths / GQL fields
  UndocStrategy                ← NEW: configuration for mutation strategy (path-prefix list, field-name list)

src/evo/discover.rs (or new undoc_oracle.rs)
  undoc_differential_witness() ← NEW: behavioral/status-delta oracle (Confirmed only on diff witness)
  UndocFinding { op_id, evidence, delta_evidence }  ← NEW: v19 output type

src/evo/execute.rs  (SequenceOutcome, #[cfg(feature="discover")])
  + novel_undoc_ops: usize     ← NEW field (behind cfg+serde skip); count of ops NOT in spec/introspection
  + confirmed_undoc_ops: usize ← NEW field; subset confirmed by differential witness

src/evo/fitness.rs  (Weights, #[cfg(feature="discover")])
  + w_novel_ops: f64           ← NEW weight for novel undocumented ops (additive, ablation-registered)

src/protocol/openapi.rs
  discover()                   ← EXTEND: widen candidate set beyond recover_from_surface()
  synthesize()                 ← UNCHANGED (already correct for REST GET)
  execute_for_discovery()      ← UNCHANGED (replay_as_metered already correct)

src/protocol/graphql.rs
  graphql_synthesize()         ← FIX: embed _disc as argument VALUE, not field NAME
  discover()                   ← EXTEND: try undocumented field names from suggestion ladder / wordlist

src/detect/harness.rs
  inject_json_read_metered()   ← UNCHANGED (already correct for GraphQL)
  replay_as_metered()          ← UNCHANGED (already correct for OpenAPI GET)
  NO NEW DOOR                  ← REST and GraphQL probes already covered

src/crawl.rs  run_esm()
  + call seed_undoc_op_genes() alongside seed_op_genes()
  + pass UndocStrategy from DiscoveryPolicy (or a new cfg field)
  NO new adapter registration  ← same adapters, same coordinator wiring

tests/
  tests/undoc_rest.rs          ← new: net-free fixture confirming undoc REST op + non-reflecting control
  tests/undoc_graphql.rs       ← new: net-free fixture confirming undoc GQL field + non-reflecting control
  discover_cfg_coverage.rs     ← EXTEND: add new v19 symbol names to DISCOVER_MARKERS
  banned_dep_gate.rs           ← unchanged (zero new crate)
  sec_regression.rs            ← unchanged unless a NEW Harness door is added (it is not)
```

---

## 8. Reuse Hazards Inventory

| # | Hazard | Severity | Mitigation |
|---|---|---|---|
| H1 | **GraphQL field-name binding** (`graphql_synthesize` embeds `_disc` as selection-set FIELD NAME, not value) | **HIGH** (blocks GraphQL Confirmed; root cause of v15 drop) | Fix `graphql_synthesize` to embed discriminator token as argument VALUE or variable. Requires knowing available arg names from introspection data already in `GraphQlOperation::args`. |
| H2 | **fitness contract `let f = …` chain** — adding a 3rd `#[cfg(discover)] let f = f + …` line must stay at the END of the `score()` body; converting to `let mut f` would break dead-code-under-default for all discover terms. | MEDIUM | Keep the chain pattern strictly; document in the PR. The alternative (rolling into the existing `w_discover` scalar) avoids the struct-field addition but ties two orthogonal signals to one weight. |
| H3 | **`DiscoveryEvidence` closed enum** — no `TraceInferred` variant, no `Candidate` variant. An undocumented op candidate BEFORE confirmation has no correct status (`Unconfirmed` is closest but is a VERDICT, not a PRE-PROBE state). | MEDIUM | Use `Unconfirmed` for pre-probe candidates and `Confirmed` post-differential-witness. Do NOT add a `Candidate` variant — it would imply the anti-inference guard is relaxed. The SOURCING axis (`DiscoveryProvenance`) may need a new variant (`Candidate` or `Probed`), but the EVIDENCE-STATUS axis must stay as-is. |
| H4 | **`discover()` returning only KNOWN-surface ops** — the current `OpenApiAdapter::discover()` and `GraphQlAdapter::discover()` methods produce ops from the already-recovered surface. Extending them to emit undocumented candidates changes their semantics. | LOW | Keep the distinction: `discover()` = known-surface recovery; new `widen_candidates()` (or the coordinator-side `seed_undoc_op_genes()`) = speculative widening. Do NOT conflate the two. `RecoveredOperation.evidence` should tag widened candidates clearly (e.g., `evidence: vec!["widened:path-mutation"]`). |
| H5 | **scan-scoped `DiscoveryBudget` is SHARED** — all per-page executors decrement the SAME counter. Undocumented op widening produces MORE Invoke genes per page ⇒ budget exhausts faster across pages. | MEDIUM | The budget ceiling `evo_cfg.egress.max_requests` must be sized to cover the WIDER probe set. Expose this as a separate `--undoc-budget` knob or extend `DiscoveryPolicy::enum_budget` with a second field. If the same budget is reused, document the tradeoff explicitly. |
| H6 | **`fold_ops_into_surface` deduplicates by `(method, path)`** — undocumented ops that get confirmed via differential witness would need to fold into `report.rest_operations`. But the dedup key assumes a known method+path. Path-mutated undoc ops will be NEW keys and fold correctly; BUT if a mutated path normalizes to the same `normalize_path()` output as a known spec path, it would silently collide. | LOW | Add `evidence` tag to distinguish undoc-confirmed from spec-import ops. The dedup is by `(method, normalize_path(path))`; a genuinely different path (e.g., `/api/v1/admin` vs `/api/v1/users`) will not collide. |
| H7 | **GraphQL subscription + mutation ops are always `PolicyBlocked`** — `classify_probe()` (`discover.rs:970`) marks them `Mutating`. The undoc-field search for GraphQL will only work for `query` operations (read-safe). Undocumented mutations are structurally never confirmed. | LOW (known) | Document: undocumented GraphQL field discovery applies to `query` type only. Mutations remain `PolicyBlocked` without `--allow-destructive`. This is correct and consistent with the existing honest-coverage discipline. |

---

## 9. Files Essential for v19 Understanding

In priority order for a v19 implementer:

1. `src/evo/gene.rs` — Action::Invoke definition, Sequence invariant, gene model
2. `src/evo/discover.rs` — the entire v13/v15 discovery substrate: realize_invoke_metered, DiscoveryBudget, discover_active, seed_op_genes, fold_ops_into_surface, schema-inference engine, correlate_observations
3. `src/evo/default_executor.rs` — realize_invokes(), register_adapter(), calibrated_ops oracle, gene_pool()
4. `src/evo/fitness.rs` — Weights struct, WeightedFitness::score(), w_discover pattern
5. `src/evo/execute.rs` — SequenceOutcome fields (especially the discover fields + serde skip pattern)
6. `src/protocol/mod.rs` — ProtocolAdapter trait + RecoveredOperation + ExecutableMessage + DiscoveryEvidence
7. `src/protocol/openapi.rs` — ProtocolAdapter impl (discover/synthesize/execute_for_discovery), openapi_synthesize, openapi_normalize
8. `src/protocol/graphql.rs` — ProtocolAdapter impl, graphql_synthesize (THE field-name-binding limitation), parse_field_suggestions, introspection import
9. `src/detect/harness.rs` — inject_as_gated gate chain, EnumBudget, replay_as_metered, inject_json_read_metered (the two discovery doors)
10. `src/crawl.rs` (lines 440-720) — run_esm() dispatch: adapter registry, seed_op_genes, engine.run, apply_esm_batch, fold_ops_into_surface
11. `src/evo/mod.rs` — Engine::run() generation loop, op-pass (cfg-gated dependency_ordered_op call)
12. `tests/sec_regression.rs` — all three send-monopoly scans + body-scoped assertions
13. `tests/discover_cfg_coverage.rs` — nm cfg-coverage gate for discover feature
14. `tests/banned_dep_gate.rs` (fn build25_...) — zero-crate-delta + banned-class gate
15. `.planning/phases/86/SUMMARY.md` — the trio witness design + graphql ceiling stated reason
16. `.planning/phases/86/CONTEXT.md` — D-02 (the field-name binding limitation, filed as a known fork)
