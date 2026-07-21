# v14.0 Substrate Seam Map — Race / TOCTOU Detection

**Author:** SubstrateSeams subagent  
**Date:** 2026-07-21  
**Grounding:** HEAD re-read of all cited files; cert tiers noted per symbol. Cargo is authoritative; SMTC LSP was NOT consulted (may be cold). All line numbers verified by grep against current source.

---

## 1. The Send Chokepoint — `src/detect/harness.rs`

### 1.1 Core types

```
harness.rs:30   pub struct Identity {
                    pub label: String,
                    pub client: reqwest::Client,   // Send+Sync+Clone (internal Arc pool)
                    pub auth_ctx: AuthContext,
                    pub relation: Option<RelationAttrs>,
                }

harness.rs:267  pub struct ScanConfig {
                    pub scope: Scope,
                    pub allow_destructive: bool,          // --allow-destructive flag
                    pub destructive_blocklist: Vec<String>,
                    pub rate_limiter: HostRateLimiter,    // governor GCRA, Send+Sync
                    pub budget: Arc<AtomicUsize>,         // shared atomic counter
                    pub budget_max: usize,
                }

harness.rs:289  pub struct EnumBudget {                   // reserved partition (non-starving)
                    budget: Arc<AtomicUsize>,
                    budget_max: usize,
                }

harness.rs:351  pub struct Harness {
                    pub config: Arc<ScanConfig>,
                    pub identity: Arc<Identity>,
                }
```

**`Harness` is implicitly `Send + Sync`**: both fields are `Arc<T>` where `T: Send + Sync`.
`reqwest::Client` is internally `Arc<Inner>`, documented `Clone + Send + Sync`, handles concurrent requests through its connection pool. `HostRateLimiter` (governor `RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>`) is `Send + Sync` and handles concurrent callers correctly.

### 1.2 Gate order — `inject_as_gated` (harness.rs:402, private)

All sends funnel through this single private method. Gate sequence (enforced in order, no send before all pass):

| Gate | Code | Invariant |
|------|------|-----------|
| 1 Scope | harness.rs:414–417 | `Scope::in_scope(&base_url)` → `OutOfScope` |
| 2 Method | harness.rs:422–428 | `DESTRUCTIVE_METHODS` vs `allow_destructive` → `MethodDenied` |
| 3 Destructive-URL | harness.rs:431–433 | `is_destructive(&base_url, blocklist)` → `DestructiveUrl` |
| 4 Budget | harness.rs:436–442 | `try_spend(budget, max)` → `BudgetExhausted` (AtomicUsize, AcqRel) |
| 5 Rate | harness.rs:445–449 | `rate_limiter.wait(authority).await` |
| 6 Build | harness.rs:452 | `build_request(identity, url, candidate, payload)` |
| 7 Send | harness.rs:455–459 | `identity.auth_ctx.send(rb, url).await` → sole egress |

### 1.3 Public send methods (all delegate to `inject_as_gated`)

```
harness.rs:368  pub async fn inject(&self, candidate, payload)
                  → inject_as(self.identity, ...)
harness.rs:382  pub async fn inject_as(&self, identity, candidate, payload)
                  → inject_as_gated(.., enforce_method=true, metered=None)
harness.rs:504  #[cfg(proto)]  pub async fn inject_json(...)
harness.rs:535  #[cfg(proto)]  pub async fn inject_json_read(...)     // gate-2 skipped (GraphQL query)
harness.rs:565  #[cfg(proto)]  pub async fn inject_json_read_metered(.., enum_budget)
harness.rs:597  #[cfg(any(proto-soap,proto-grpcweb))]  pub async fn inject_proto(...)
harness.rs:660  #[cfg(proto-ws)]  pub async fn ws_send(...)
harness.rs:760  pub async fn submit_form_multi(...)
harness.rs:804  pub async fn submit_form_multipart(...)
harness.rs:938  pub async fn replay_as(identity, candidate)            // GET-only cross-identity
harness.rs:967  pub async fn replay_as_metered(identity, candidate, enum_budget)
harness.rs:1028 pub async fn observe(url)                              // read-only GET
harness.rs:1112 #[cfg(multistep)]  pub async fn replay_flow(identity, login, witness_budget)
```

### 1.4 `--allow-destructive` threading

`cli.rs:292` declares `allow_destructive: bool` as a `--scan` subcommand arg. `main.rs` copies it into `ScanConfig::allow_destructive`. Every send method that involves gate 2 checks `self.config.allow_destructive` — destructive sends are `PolicyBlocked` without it.

### 1.5 `Clock`/timing injection

The `Clock` seam is NOT in `Harness`. It lives in `src/oast/clock.rs` and is consumed by `BlindTimeDetector` (and OOB oracle). Individual detectors carry `Box<dyn Clock>` (or `Arc<dyn Clock>`). `Harness` itself has no timing seam — a race oracle would inject its own `Clock` to measure burst response times exactly the same way `BlindTimeDetector` does.

### 1.6 `replay_flow` as the concurrent-orchestration precedent

`harness.rs:1112-1186` (`#[cfg(feature="multistep")]`):

```rust
pub async fn replay_flow(
    &self,
    identity: &Identity,
    login: &crate::login::FormLogin,
    witness_budget: &EnumBudget,
) -> Result<ReplayFlowResult, HarnessError>
```

Pattern: builds two `Candidate` structs in-memory (one GET, one POST), calls `inject_as_gated` **sequentially** through the existing gate chain, spends from a RESERVED `EnumBudget` partition (not the shared detect budget). Does NOT spawn tokio tasks; does NOT open a new egress door.

`ReplayFlowResult` (harness.rs:238, `#[cfg(multistep)]`) records both steps' results with their `gate_result` typed as `Result<HarnessResult, HarnessError>`.

---

## 2. Can K concurrent gated sends be issued through the existing chokepoint without a new egress door?

**YES — no new egress door is needed.** Here is the technical basis:

1. `Harness` is `Send + Sync` (implicit via `Arc<ScanConfig>` + `Arc<Identity>`).
2. `inject_as_gated(&self, ...)` takes `&self` — compatible with shared concurrent access from multiple concurrent futures.
3. The shared detect budget is `Arc<AtomicUsize>`: `try_spend` uses `fetch_update(AcqRel, Acquire)` — race-safe; K concurrent callers will each atomically decrement or get `BudgetExhausted`.
4. `HostRateLimiter` wraps `governor::RateLimiter` which is designed for concurrent callers: K concurrent `rate_limiter.wait(authority).await` calls will be queued and released per the GCRA policy (sequential in time, BUT each `.await` yields, so K tasks make progress concurrently through the executor).
5. `reqwest::Client` (held inside `Arc<Identity>`) handles concurrent requests via its internal connection pool — each concurrent send opens a new connection or reuses a pooled one.

**What new orchestration primitive is needed:**

A `Harness::race_burst` method (`#[cfg(feature="race")]`), analogous to `replay_flow` but fanning out K sends **concurrently** instead of sequentially:

```rust
// Proposed shape (no new egress door — all sends still route through inject_as_gated)
#[cfg(feature = "race")]
pub async fn race_burst(
    &self,
    candidate: &Candidate,
    payload: &str,
    k: usize,
    race_budget: &EnumBudget,
) -> Vec<(std::time::Instant, Result<HarnessResult, HarnessError>)> {
    let futs: Vec<_> = (0..k).map(|_| async {
        let t0 = std::time::Instant::now();
        // Routes through the EXISTING inject_as_gated gate chain — no new send
        let res = self.inject_as_gated(
            &self.identity, candidate, payload,
            /*enforce_method_gate=*/true, Some(race_budget),
        ).await;
        (t0, res)
    }).collect();
    futures::future::join_all(futs).await
}
```

Key design notes:
- `futures::future::join_all` drives K borrows of `&self` concurrently **within the same outer future** — no `'static` lifetime requirement, no tokio task spawn needed. Lifetime `'a` on `&'a self` is satisfied across all K branches simultaneously.
- `race_budget` draws from a RESERVED `EnumBudget` partition so burst probes NEVER deduct from the shared XSS/IDOR detect budget (exact precedent: `EnumBudget` at harness.rs:289, `replay_as_metered` at harness.rs:967).
- Returns timestamps per response for temporal analysis (response arrival ordering, minimum gap between first/last response).
- The `Detector::run<'a>(&'a self, candidate: &'a Candidate, harness: &'a Harness)` signature is fully compatible: the race detector's `run` calls `harness.race_burst(candidate, payload, K, &self.budget).await` inline, never spawning tasks.

**Rate-limiter caveat**: governor's GCRA queues concurrent callers and spaces them at the configured per-host rate. With `--rate-limit 10/s` and `K=8`, the burst window is ≥700ms (not microseconds). Race scanning is more effective with `--rate-limit 0` (disabled) or a high limit. The v14 race feature docs MUST state this explicitly, and coverage should report `Degraded` (not `Unsupported`) when rate limiting is non-zero and likely to widen the race window beyond a useful threshold.

---

## 3. Detect Engine — `src/detect/mod.rs` and family pattern

### 3.1 `Detector` trait

```rust
// mod.rs:116
pub trait Detector: Send + Sync {
    fn name(&self) -> &str;
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate>;
    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>>;
    fn coverage(&self) -> Vec<RelationCoverage> { Vec::new() }
    #[cfg(feature = "inject")]
    fn family_coverage(&self) -> Vec<FamilyCoverage> { Vec::new() }
}
```

`name()` is the `--scan` filter key (e.g. `"race-double-spend"`, `"race-coupon-reuse"`).

### 3.2 `DetectorRegistry`

```rust
// mod.rs:155
pub struct DetectorRegistry { detectors: Vec<Box<dyn Detector>> }
```

Registration via `registry.register(Box::new(RaceDetector::new(...)))` in `main.rs` inside a `#[cfg(feature="race")]` block. The `multistep` pattern (mod.rs:63, 6 reserved detectors replaced with real impls) is the exact model.

### 3.3 `run_scan` — sequential outer loop

```rust
// mod.rs:388
pub async fn run_scan(surface, registry, config: Arc<ScanConfig>, identity: Arc<Identity>)
    -> anyhow::Result<ScanReport>
```

Wraps Harness in `Arc<Harness>` at mod.rs:397 (`let harness = Arc::new(Harness { config.clone(), identity.clone() })`). Then iterates detectors × candidates **sequentially**. The race detector's `run` must provide its own internal concurrency via `race_burst` — the outer loop is unchanged.

### 3.4 `Finding` shape

```rust
// findings.rs:120
pub struct Finding {
    pub kind: String,          // e.g. "race-double-spend", "race-limit-bypass"
    pub severity: Severity,    // findings.rs:7: Critical/High/Medium/Low/Informational
    pub confidence: Confidence, // findings.rs:18: Firm / Tentative
    pub cwe: Option<u32>,      // CWE-362 (race condition) or CWE-367 (TOCTOU file race — closest
                               //   for read-check/use races)
    pub endpoint: String,
    pub param: String,
    pub payload: String,
    pub evidence: String,      // ≤200 chars; for race: diff of before/after response states
    pub request: ReproducibleRequest,
}
```

**CWE mapping** for v14: CWE-362 (Concurrent Execution Using Shared Resource with Improper Synchronization) is the canonical race condition class. CWE-367 (TOCTOU Race Condition) for check-then-use patterns. NOT CWE-840 (which is prohibited per project invariants).

### 3.5 Feature-gated family pattern — `multistep` as the template

```rust
// detect/mod.rs:63
#[cfg(feature = "multistep")]
pub mod multistep;
```

The `src/detect/multistep/` tree contains:
- `mod.rs` — substrate summary + negative control
- `budget.rs` — `FamilyBudgets`, `MultistepFamilyPartition` (probes + witnesses partitions)
- `coverage.rs` — `FamilyCoverage` row + delegates to `capability::honest_status`
- `reserved.rs` — stub `ReservedMultistepDetector` + `TaintChainRegistry`
- `flows.rs`, `workflow.rs`, `chain.rs` — real oracle impls

**v14 `race` family MUST follow this exact layout**:  
`src/detect/race/mod.rs`, `budget.rs`, `coverage.rs`, `reserved.rs`, `double_spend.rs`, `coupon_reuse.rs` (etc.), `tests/race_cfg_coverage.rs`, `tests/race_send_monopoly.rs`.

---

## 4. Feature Gating — `Cargo.toml`

### 4.1 Existing feature composition

```toml
# Cargo.toml:179
inject      = []                                    # dep-free umbrella
# Cargo.toml:187
oast        = ["inject"]
# Cargo.toml:198
authvuln    = ["inject", "proto", "dep:base64", "dep:cookie", "dep:sha2", "dep:ring"]
# Cargo.toml:213
bizlogic    = ["inject", "proto", "proto-openapi", "proto-soap"]
# Cargo.toml:222
multistep   = ["bizlogic", "authvuln"]             # composition-only, zero new deps
```

### 4.2 Proposed `race` feature

```toml
# v14.0 race/TOCTOU business-logic detection families — OFF by default.
# Feature-COMPOSITION only: pulls `inject` (per-family coverage/budget substrate,
# Locus arms) + (optionally) `multistep` if the race oracle reuses TaintChainRegistry.
# Zero new dep declarations when composition-only; `dep:tokio` sync extras not needed
# (join_all is in `futures` which is already a direct dep). Default graph byte-unchanged.
race = ["inject"]
# OR: race = ["multistep"] if the chain registry / workflow flows are reused for
# "redeem twice in a flow" detection. Decision for P?? planning.
```

If any new dep IS needed (unlikely for a pure-concurrent-request oracle): it MUST be pure-Rust, no `*-sys`, no `h2`, no `aws-lc`. `tokio::sync::Barrier` or `futures::future::join_all` are already available via the existing `tokio` + `futures` deps.

### 4.3 `nm` cfg-coverage gate pattern

Each milestone adds a `tests/race_cfg_coverage.rs` cargo integration test (NOT a shell script). Pattern from `tests/multistep_cfg_coverage.rs`:

1. **Compile default rlib** (`cargo build --lib`, no features) → tmp target dir.
2. **`nm` the rlib** → assert NONE of the `race`-only marker symbols appear.
3. **Negative control**: compile `--features race` rlib → assert markers DO appear.
4. Both tests run in default `cargo test` (ungated).

Marker symbols for `race`: `RaceBurstResult`, `RaceDetector`, `RaceFamilyPartition`, `race_burst` (the harness method), `RaceBudgets`.

Shell gate scripts live at `scripts/banned-dep-gate.sh` (dep-class check) and `scripts/isolation-gate.sh` (browser/*-sys check). The `race` feature must be added to the per-feature graph check inside `banned-dep-gate.sh` (one new `PROTO_FEATURES`-style entry).

---

## 5. Capability / Coverage Honesty — `src/capability.rs`

### 5.1 `CapabilityStatus` lattice (7 statuses)

```rust
// capability.rs:28
pub enum CapabilityStatus {
    Supported,      // oracle confirmed a finding
    DiscoveryOnly,  // candidate found, burst not possible (no destructive-gate)
    Degraded,       // burst possible but confidence weak (e.g. rate limit too high)
    PolicyBlocked,  // candidate is destructive POST but --allow-destructive absent
    Unavailable,    // no race-able endpoints found / feature not compiled
    NotObserved,    // endpoints found, burst sent, no signal — NEVER conflated with "clean"
    Unassessed,     // budget exhausted before all candidates probed
}
```

### 5.2 `honest_status` decision function

```rust
// capability.rs:169
pub fn honest_status(
    precondition_absent: bool,    // no stateful POST endpoints or no race budget
    destructive_gated_off: bool,  // endpoint is POST but --allow-destructive false
    observational: bool,          // burst sent but only timing signal, no state delta
    fired_hit: bool,              // oracle confirmed: state changed K times when only 1 allowed
) -> CapabilityStatus
```

Precedence (highest wins): `Unavailable` > `PolicyBlocked` > `Degraded` > `Supported` > `NotObserved`.

Race detection is **inherently destructive** (concurrent state-changing POSTs). Without `--allow-destructive`, all race candidates are gate-2 denied → `PolicyBlocked` is the honest status, never a false clean.

### 5.3 Coverage reporting path

The `FamilyCoverage` row (inject-gated) is emitted per family via `Detector::family_coverage()` → aggregated in `run_scan` (mod.rs:460-474) → `ScanReport::family_coverage` (inject-gated field) → JSON/NDJSON via `ScanReport::write_ndjson`. The race family adds one `FamilyCoverage` row per sub-family (e.g. `"race-double-spend"`, `"race-limit-bypass"`) exactly as `authvuln`/`bizlogic`/`multistep` do.

---

## 6. Statistical/Timing Precedent — `src/oast/timing.rs` + `src/oast/clock.rs`

### 6.1 `Clock` seam (injectable, net-free)

```rust
// oast/clock.rs:16
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;   // monotonic elapsed since base
}
// oast/clock.rs:23
pub struct SystemClock { base: Instant }   // production
// oast/clock.rs:50
pub struct MockClock { ticks: Mutex<VecDeque<Duration>>, last: Mutex<Duration> }  // tests
```

**For race detection**: the oracle records `Instant::now()` before each of the K sends and after each response (or uses `SystemClock::now()` delta). The `Clock` trait in `oast/clock.rs` is the direct model — v14 can reuse it verbatim.

### 6.2 `TimingContract` statistical model — the race oracle's model contract

```rust
// oast/timing.rs:21
pub struct TimingContract {
    pub min_baseline: usize,   // 5 — baseline reads before the burst
    pub k: usize,              // 5 — samples per dose (median-of-k)
    pub jitter_mult: f64,      // 8.0 — N1 must be jitter_mult × measured jitter
    pub base_delay: Duration,  // 2s — floor for the dose delay
    pub max_jitter: Duration,  // 1s — above this: Degraded (target too erratic)
    pub tolerance: f64,        // 0.5 — dose tracks N if median ≥ (1-tol)·N
}
```

```rust
// oast/timing.rs:51 / :66 / :95 / :114
pub enum DosePlan { Unavailable, Degraded, Ready { jitter, n1, n2 } }
pub enum TimingVerdict { Fire, NoFire }
pub fn plan_doses(baseline: &[Duration], c: &TimingContract) -> DosePlan
pub fn verdict(jitter, n1, n2, dose1, dose2, false_ctrl, c) -> TimingVerdict
```

**Race oracle parallel contract**: instead of timing a dose-response, the race oracle uses a **state-delta differential**. Analogous to `TimingContract`, a `RaceContract` struct should define:
- `min_baseline: usize` — baseline GETs (solo, no burst) to establish the expected resource state
- `k: usize` — concurrent requests per burst
- `burst_rounds: usize` — how many independent bursts to attempt
- `false_control: bool` — a sequential-equivalent send to prove the oracle isn't firing on any POST

The oracle FIRES iff: (baseline state is consistent) AND (post-burst state differs from expected-one-application outcome) AND (sequential false control does NOT show the same anomaly).

This directly mirrors `verdict()`: three conditions (dose tracks, monotone, false-control stays at baseline). For race: (baseline consistent, post-burst anomalous, sequential does not show anomaly). Implemented in a new `src/detect/race/oracle.rs` pure module, unit-tested on synthetic `HarnessResult` vectors — no network required for the statistical logic.

---

## 7. State/Identity Reuse — `src/state.rs`

### 7.1 `ControlState` / `ActorStateOverlay`

```rust
// state.rs:50
pub struct ControlState {
    pub state_id: u64,              // hash(revision, route_class, structure_sig, client_class)
    pub revision: String,
    pub route_class: String,
    pub structure_signature: String,
    pub client_class: u8,
    pub confidence: f64,
    // ...links, forms, visible...
}

// state.rs:117
pub struct ActorStateOverlay {
    pub state_id: u64,              // shared from ControlState
    pub principal: String,
    pub visible_actions: Vec<String>,
    pub visible_fields: Vec<String>,
}
```

### 7.2 Can a race oracle observe a resulting state anomaly via the state module?

**Partially, but it is NOT the primary vehicle.** `ControlState`/`ActorStateOverlay` are crawl-layer primitives — they collapse pages by structure signature and record what a principal can see/do. They are available only AFTER a crawl run, not during the scan's live HTTP exchanges.

For a race oracle, the witness mechanism is direct response body/status comparison, not `ControlState`:

1. **Before burst**: `harness.observe(url).await` → record `HarnessResult.body` / status (the "before state").
2. **Race burst**: `harness.race_burst(candidate, payload, K, race_budget).await` → K concurrent sends.
3. **After burst**: `harness.observe(url).await` → record "after state".
4. **Oracle fires** if after-state ≠ before-state in a way consistent with K applications (e.g., balance depleted K×, or a uniqueness constraint was violated).

`ControlState` machinery is NOT needed for this. However, the `structure_signature` function (`state.rs:structure_signature`) could be used as a page-structure hash to detect page-level state changes (e.g., an admin panel appears post-race that was not visible before). This is an optional enhancement, not a requirement.

**v5 relational identities** (`Identity::with_relation`, harness.rs:171): not relevant for race — race uses the SAME identity K times (concurrent self-conflict), not cross-identity comparison.

---

## 8. File Map: What v14 Race Family Would Touch or Add

### 8.1 Files to ADD (all gated `#[cfg(feature="race")]`)

| New file | Purpose |
|---|---|
| `src/detect/race/mod.rs` | Family substrate + negative control (`_race_bypass_direct_send`) |
| `src/detect/race/budget.rs` | `RaceFamilyPartition` (probes + witnesses `EnumBudget`) + `RaceBudgets` |
| `src/detect/race/coverage.rs` | `FamilyCoverage` row; delegates to `capability::honest_status` |
| `src/detect/race/reserved.rs` | `ReservedRaceDetector` stubs for all family names (honest `Unavailable`) |
| `src/detect/race/oracle.rs` | Pure `RaceContract` + statistical verdict logic (no network; unit-testable) |
| `src/detect/race/double_spend.rs` | Double-spend / limit-bypass oracle (CWE-362) |
| `src/detect/race/coupon_reuse.rs` | Coupon/voucher reuse oracle (CWE-362/367) |
| `tests/race_cfg_coverage.rs` | `nm` symbol gate (default rlib has no race-only symbols; 2/2) |
| `tests/race_send_monopoly.rs` | Negative control: `_race_bypass_direct_send` FIRES under `test-bypass` |
| `tests/race_output.rs` | Oracle honest-coverage + finding shape tests |

### 8.2 Files to MODIFY (minimal, gated)

| Existing file | Change |
|---|---|
| `Cargo.toml` | Add `race = ["inject"]` feature; add `race` to `banned-dep-gate.sh`'s feature list |
| `src/detect/mod.rs` | Add `#[cfg(feature="race")] pub mod race;` (line ~103, after `pub mod multistep`) |
| `src/detect/harness.rs` | Add `Harness::race_burst` method `#[cfg(feature="race")]` |
| `src/main.rs` | Register race detectors in registry under `#[cfg(feature="race")]` block |
| `scripts/banned-dep-gate.sh` | Add `race` to the per-feature graph check list |

---

## 9. Blocking Substrate Gaps

| # | Gap | Severity | Fix |
|---|---|---|---|
| G1 | `Detector::run<'a>(&'a self, harness: &'a Harness)` — lifetime `'a` prevents spawning `'static` tokio tasks inside `run` | **NOT blocking** — `futures::future::join_all` on async blocks borrowing `&'a Harness` works without spawning; all K concurrent sends stay within `'a` |
| G2 | `HostRateLimiter` GCRA spaces K concurrent sends at the configured rate — burst window ≥ `K / rate_per_sec` seconds, not microseconds | **Functional limitation** (H1.1 constraint) — document `--rate-limit 0` recommendation; report `Degraded` if rate > 0; NOT a blocking gap |
| G3 | `reqwest::Client` HTTP/1.1 pool: K sends open K TCP connections (no h2 multiplexing); TCP setup jitter widens the effective race window beyond the scheduler's precision | **Known constraint** (h2 banned) — document in coverage output; still finds many real TOCTOU bugs; not a gap |
| G4 | No `race_burst` method exists on `Harness` yet | **Real substrate gap** — must be added in the Phase substrate PR; the method body is ~20 lines and follows `replay_flow`'s pattern exactly |
| G5 | No `race` feature token exists in `Cargo.toml` | **Real substrate gap** — one-line addition; trivially composition-only |
| G6 | `nm` cfg-coverage test for `race` does not exist | **Real substrate gap** — `tests/race_cfg_coverage.rs` must be shipped with the Phase substrate |

Gaps G4/G5/G6 are routine Phase-0 substrate work; none block requirements authoring.

---

## 10. Summary — 10 lines

**Load-bearing answer:** K concurrent gated sends CAN be issued through the existing `inject_as_gated` chokepoint without a new egress door. `Harness` is implicitly `Send + Sync`; `Arc<AtomicUsize>` budget and `governor` rate limiter handle concurrent callers safely; `join_all` works with `&'a Harness` borrows and requires no `'static` spawning. **One new orchestration primitive is needed**: `Harness::race_burst` (`#[cfg(race)]`, harness.rs), modeled on `replay_flow` but fanning out K sends concurrently via `futures::future::join_all` and returning timestamps alongside results.

**Files a v14 race family would touch/add:**
- ADD: `src/detect/race/{mod,budget,coverage,reserved,oracle,double_spend,coupon_reuse}.rs`
- ADD: `tests/race_cfg_coverage.rs`, `tests/race_send_monopoly.rs`, `tests/race_output.rs`
- MODIFY: `src/detect/harness.rs` (+`race_burst`), `src/detect/mod.rs` (+`pub mod race`), `Cargo.toml` (+`race` feature), `src/main.rs` (+registry block), `scripts/banned-dep-gate.sh`
- Statistical oracle contract lives in `src/detect/race/oracle.rs`, modeled on `src/oast/timing.rs` (`TimingContract`/`verdict`); uses the `Clock` seam from `src/oast/clock.rs` for net-free deterministic tests.
- Coverage honesty via `capability::honest_status` (capability.rs:169); `PolicyBlocked` when `--allow-destructive` absent; `Degraded` when rate limit makes burst window too wide; `NotObserved` when burst sent but no state delta.
- **No blocking substrate gap** — G4/G5/G6 are the expected Phase-0 additions.
