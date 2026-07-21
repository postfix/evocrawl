# Phase 76 — Plan (Active-probe + ≥2-of-3 reachability + ghost-op + idempotency-FP)

**Goal:** Ship the honesty spine for reachability — `discover_active` (K=3 ≥2-of-3 discriminator)
+ `DiscoveryBudget` (reserved partition, RT-13) + idempotency classification (DISCOVER-07) + the
typed `DiscoveryEvidence` axis (DISCOVER-06). All `#[cfg(feature="discover")]`-gated; default
byte-unchanged. No `Engine::run` touch.

## Requirements → tasks

| Req | Task |
|-----|------|
| DISCOVER-03 (statistical reachability) | `discover_active` async fn in `src/evo/discover.rs` + `probe_with_token` + `reachability_verdict` + `mint_discriminator_token` + `DiscoveryBudget`. K=3, ≥2-of-3 exact-token-containment ⇒ Confirmed. |
| DISCOVER-07 (idempotency-FP) | `classify_probe(op) -> ProbeClass` (RFC 7231 §4.2.2 safe-methods-only). Mutating/Unknown ⇒ PolicyBlocked (never probed). |
| DISCOVER-06 (full honesty matrix) | `DiscoveryEvidence` enum + cfg-gated `RecoveredOperation.evidence_status` field. P75 normalize ⇒ `Inferred`; discover_active stamps Confirmed/Probed/Unconfirmed/PolicyBlocked. |
| SEC-15 (destructive-gate + isolation) | Non-idempotent probes PolicyBlocked; `DiscoveryBudget` reserved (detect untouched — invariant test); token transient (hygiene test); fresh budget + seed per call (no cross-sequence contamination). |
| adapter completeness | openapi/graphql/ws `execute` overrides (cfg-gated) — turn an `ExecutableMessage` into a sanctioned Harness door call + observe the body. Completes the §9.2 contract for v13. |
| BUILD-25 (carries) | default sha256 == `a7753795…`; default tests stay 369; `--features discover` green; clippy zero-new; nm cfg-coverage markers extended. |

## The statistical bar + idempotency decisions (CONTEXT.md §recorded-decisions)

```yaml
P76-statistical-bar:     { K_TRIALS: 3, CONFIRM_THRESHOLD: 2, match: exact-token-containment }
P76-idempotency:         { safe: [GET,HEAD,OPTIONS,TRACE], gql_safe: query, ws: mutating, unknown: mutating }
P76-discovery-budget:    { type: reserved-Arc<AtomicUsize>, overdraw: PolicyBlocked, max0: unlimited }
```

## Grounded signatures + construction sites (verified at HEAD)

### `src/protocol/mod.rs` — new typed evidence-status axis (cfg-gated, RT-03)

```rust
/// The evidence-STATUS axis (DISCOVER-06) — HOW STRONG the evidence is. Orthogonal to SOURCING
/// (`DiscoveryProvenance`). Closed enum, NO TraceInferred variant (anti-inference guard).
#[cfg(feature = "discover")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryEvidence {
    Confirmed,    // ≥2-of-3 discriminator-probe echo of the run-scoped token (the witness)
    Probed,       // probed but <2 echoes (partial evidence; not a confirmation)
    Inferred,     // schema/edge inferred from observation (P75 normalize/correlate output)
    #[default]
    Unconfirmed,  // ghost-op / single-observation / probe-failed / passive-only (no probe run)
    PolicyBlocked,// non-idempotent/mutating/budget-exhausted ⇒ never probed (DISCOVER-07/SEC-15)
    Unavailable,  // no discovery source for this op/capability
}

// On RecoveredOperation (cfg-gated, #[serde(default)] ⇒ proto-only reader tolerates it):
#[cfg(feature = "discover")]
#[serde(default)]
pub evidence_status: DiscoveryEvidence,
```

`#[default] Unconfirmed` ⇒ all `..Default::default()` construction sites (openapi/graphql/ws/
asyncapi/grpcweb/soap `to_recovered`) are covered automatically. Explicit constructions
(`realize_invoke` stub op; the 3 P75 normalize fns; 3 test sites) gain the field.

### `src/evo/discover.rs` — the active-probe engine (discover-gated additions)

```rust
// ── DiscoveryBudget (RT-13) — reserved partition, mirrors EnumBudget ──────────
#[derive(Debug, Clone)]
pub struct DiscoveryBudget {
    budget: Arc<AtomicUsize>,
    budget_max: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryBudgetExhausted;
impl DiscoveryBudget {
    pub fn new(max: usize) -> Self;          // 0 ⇒ unlimited (never decremented)
    pub fn remaining(&self) -> usize;
    pub fn try_spend_one(&self) -> Result<(), DiscoveryBudgetExhausted>;  // Err ⇒ overdraw
}

// ── Idempotency classification (DISCOVER-07; RFC 7231 §4.2.2) ─────────────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeClass { Idempotent, Mutating, Unknown }
pub fn classify_probe(op: &RecoveredOperation) -> ProbeClass;
//   openapi: GET/HEAD/OPTIONS/TRACE ⇒ Idempotent; POST/PUT/PATCH/DELETE ⇒ Mutating; else Unknown
//   graphql: "query" ⇒ Idempotent; "mutation"/"subscription" ⇒ Mutating
//   ws:      "WS" ⇒ Mutating (write-ish egress)
//   unknown method ⇒ Unknown (treated as Mutating ⇒ PolicyBlocked, conservative)

// ── The statistical bar (DISCOVER-03) ─────────────────────────────────────────
pub const K_TRIALS: usize = 3;
pub const CONFIRM_THRESHOLD: usize = 2;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityVerdict { Confirmed, Probed, Unconfirmed }
pub fn reachability_verdict(token: &str, echoes: &[Option<String>]) -> ReachabilityVerdict;
//   hits = count of echoes that are Some(non-empty) AND contain the exact token.
//   hits >= CONFIRM_THRESHOLD (2) ⇒ Confirmed; hits >= 1 ⇒ Probed; else Unconfirmed.

// ── Run-scoped unguessable discriminator token (reuses TaintGen) ──────────────
pub fn mint_discriminator_token(seed: u64, op_index: usize) -> String;
//   TaintGen::new(seed ^ mixing(op_index)).next_marker("disc") — pure, deterministic.

// ── The sanctioned-path probe (synthesize → execute → harness) ────────────────
pub async fn probe_with_token(
    op: &RecoveredOperation, token: &str,
    adapter: &dyn ProtocolAdapter, harness: &Harness,
) -> Option<ProtocolObservation>;
//   bindings = [("_disc", token)]; msg = adapter.synthesize(op, &bindings)?;
//   adapter.execute(&msg, harness).await.into_iter().next()
//   NO new send-class — rides the realize_invoke path verbatim.

// ── The orchestration (consumes adapter.discover; issues K=3; applies the bar) ─
pub async fn discover_active(
    adapter: &dyn ProtocolAdapter, surface: &AttackSurface,
    policy: &DiscoveryPolicy, budget: &DiscoveryBudget, harness: &Harness, seed: u64,
) -> Vec<RecoveredOperation>;
```

`discover_active` flow per candidate op (all ops RETAINED — ghost-ops never dropped):
1. `policy.allow_active_probe == false` ⇒ leave `reachable=false`, `Unconfirmed` (passive-only).
2. `classify_probe(op) != Idempotent` ⇒ `PolicyBlocked`, `reachable=false` (DISCOVER-07).
3. Idempotent + allow_active_probe ⇒ mint token; loop K=3: `budget.try_spend_one()` Err ⇒
   `PolicyBlocked` + break; else `probe_with_token` ⇒ push `Some(body)`/`None` to echoes.
   `reachability_verdict(token, &echoes)` ⇒ Confirmed (`reachable=true`, `Provenance::Probed`)
   / Probed / Unconfirmed. The token is NEVER stored on the op (transient — hygiene).

### Adapter `execute` overrides (cfg-gated, in each adapter's `impl ProtocolAdapter`)

```rust
#[cfg(feature = "discover")]
fn execute<'a>(&'a self, msg: &'a ExecutableMessage, harness: &'a Harness)
    -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> { ... }
```
- **openapi**: build `Candidate { method: msg.method, url: msg.endpoint, locus: PathSegment(0) }`;
  `harness.replay_as(harness.owner(), &candidate)` ⇒ observe `(endpoint, status, body)`. Err ⇒ `vec![]`.
- **graphql**: `harness.inject_json_read(harness.owner(), &msg.endpoint, "{}", &[], &msg.body?)`
  ⇒ observe. (GraphQL query over POST, read-classified door — same as the shipped `exercise`.)
- **ws**: `harness.ws_send(harness.owner(), &msg.endpoint, &msg.body?)` ⇒ observe frames.

These call the SAME sanctioned doors the shipped `confirm_reachable`/`exercise` free fns use —
no new door. Default-empty stub preserved under proto-only (no discover).

## Determinism contract (EVO-03 carries)

- `mint_discriminator_token` is a pure function of `(seed, op_index)` ⇒ byte-identical token
  across runs at a fixed seed.
- `reachability_verdict` is a pure function of `(token, echoes)` ⇒ deterministic given canned
  responses.
- `discover_active` iterates candidates in `adapter.discover` order (deterministic for canned
  surface); per-op trials are sequential + deterministic. Fixed seed + canned echoes ⇒ byte-
  identical reachability state.

## Build sequence (dependency-ordered)

1. Add `DiscoveryEvidence` enum + cfg-gated `evidence_status` field to `RecoveredOperation`
   (`src/protocol/mod.rs`).
2. Update explicit construction sites for the new field: `realize_invoke` (discover.rs) +
   the 3 P75 normalize fns (openapi/graphql/ws `*_normalize`) + 3 test sites
   (discover_engine.rs ×2, discover_substrate.rs ×1). All `..Default::default()` sites are
   auto-covered.
3. Add the active-probe engine to `src/evo/discover.rs`: `DiscoveryBudget` + `ProbeClass` +
   `classify_probe` + `reachability_verdict` + `mint_discriminator_token` + `probe_with_token`
   + `discover_active` + consts. Re-export from `src/evo/mod.rs`.
4. Add `execute` overrides (cfg-gated) to openapi/graphql/ws.
5. Write `tests/discover_active.rs` (`#![cfg(feature="discover")]`): pure-logic tests
   (verdict, budget, idempotency, token determinism) + stub-adapter integration
   (K=3 ⇒ Confirmed; 1-of-3 ⇒ Probed; 0 ⇒ Unconfirmed retained; non-idempotent ⇒ PolicyBlocked;
   budget overdraw ⇒ PolicyBlocked + detect-budget untouched; no token leak; ghost-op retained;
   single-observation never confirms; honesty-matrix negative control).
6. Extend `DISCOVER_MARKERS` in `tests/discover_cfg_coverage.rs` (new public symbols).
7. Prove: `cargo build` + `cargo build --features discover`; `cargo test` (== 369) +
   `cargo test --features discover` (green); `cargo tree -e no-dev | sha256sum` ==
   `a7753795…`; clippy zero-new; nm cfg-coverage 2/2; sec_regression 8/8 + fires under
   test-bypass.
8. Write `SUMMARY.md` + `VERIFICATION.md`; commit each artifact.

## Risk + mitigation

- **`DiscoveryEvidence` field ripple**: `#[default] Unconfirmed` + `..Default::default()` covers
  all `to_recovered` sites; only explicit constructions need the field (7 sites, all listed).
  The field is `#[serde(default)]` ⇒ RT-03 cross-feature compat holds (proto-only reader
  tolerates it; default `RecoveredOperation` serializes byte-neutrally).
- **`adapter.execute` returns empty for proto-only adapters**: under `discover` the new override
  is active; under proto-only the default-empty stub is preserved (byte-unchanged). The
  `probe_with_token` returns `None` on empty ⇒ echoes get `None` ⇒ Unconfirmed (honest, no
  false confirm).
- **nm cfg-coverage**: new public types/fns are symbols ⇒ add to markers (keep the gate tight).
- **byte-unchanged**: every edit to an always-compiled file (`RecoveredOperation`) is cfg-gated;
  all engine code is in the discover-gated `discover.rs`; adapter `execute` overrides are
  cfg-gated. The `cargo tree` graph is untouched (no new dep).
- **send-monopoly**: `probe_with_token` calls `adapter.execute` (same as `realize_invoke`); the
  adapter `execute` overrides call the sanctioned harness doors. No `reqwest`/client/socket in
  the new code. sec_regression source-scan covers `discover.rs` + adapter files (PATH-AWARE).
