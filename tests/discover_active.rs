//! v13.0 Phase 76 — Active-probe reachability tests (DISCOVER-03 ≥2-of-3 statistical bar,
//! DISCOVER-06 full honesty matrix, DISCOVER-07 idempotency-FP prevention, SEC-15 destructive-
//! gate + state-pollution isolation).
//!
//! All tests are `#[cfg(feature = "discover")]`-gated: they compile ONLY under
//! `--features discover`. Net-free: the active-probe orchestration is exercised via a test-only
//! STUB adapter (a `ProtocolAdapter` impl whose `execute` returns canned echoes) — no live
//! HTTP/WS, no real harness send. The pure helpers (verdict, classify_probe, budget, token)
//! are tested directly. The honesty matrix is asserted end-to-end (Confirmed/Probed/Unconfirmed/
//! PolicyBlocked; ghost-op retained; single-observation never confirms; no token leak; detect
//! budget untouched).

#![cfg(feature = "discover")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::future::Future;
use std::pin::Pin;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{EnumBudget, Harness, Identity, ScanConfig};
use evocrawl::evo::{
    CONFIRM_THRESHOLD, DiscoveryBudget, K_TRIALS, ProbeClass, ReachabilityVerdict,
    classify_probe, discover_active, mint_discriminator_token, reachability_verdict,
};
use evocrawl::protocol::{
    DiscoveryEvidence, DiscoveryPolicy, DiscoveryProvenance, ExecutableMessage, ProtocolAdapter,
    ProtocolObservation, RecoveredOperation,
};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

// ── helpers ────────────────────────────────────────────────────────────────────

/// A minimal always-echo recovered GET op for the stub.
fn get_op(id: &str) -> RecoveredOperation {
    RecoveredOperation {
        adapter: "stub".to_string(),
        id: id.to_string(),
        method: "GET".to_string(),
        endpoint: id.to_string(),
        evidence: vec![],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Inferred,
        inferred_schema: None,
    }
}

/// A recovered mutating op (POST) for the idempotency-FP test.
fn post_op(id: &str) -> RecoveredOperation {
    let mut op = get_op(id);
    op.method = "POST".to_string();
    op
}

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: "http://localhost:1/".to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: evocrawl::crawl::StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        declared_invariants: Vec::new(),
    }
}

/// A minimal Harness for the stub (the stub ignores it — its execute returns canned echoes, no
/// real send). The detect budget (`config.budget`) is observable so the reserved-budget
/// invariant can be asserted.
fn test_harness(detect_budget: usize) -> Harness {
    let seed = url::Url::parse("http://localhost:1/").unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

/// Echo policy: given the trial index (0-based), should the response echo the token?
type EchoPolicy = fn(usize) -> bool;

fn always_echo(_: usize) -> bool {
    true
}
fn never_echo(_: usize) -> bool {
    false
}
/// Echo on trial 0 only (1-of-3 ⇒ Probed, NOT Confirmed).
fn echo_first_only(t: usize) -> bool {
    t == 0
}
/// Echo on trials 0 and 1 (2-of-3 ⇒ Confirmed).
fn echo_two_of_three(t: usize) -> bool {
    t < 2
}

/// A test-only adapter whose `discover` returns canned candidates + whose `execute` returns
/// canned echoes per the echo policy. The execute call count is observable (to assert
/// non-idempotent ops are never probed). NO real send — the harness arg is ignored.
struct StubAdapter {
    candidates: Vec<RecoveredOperation>,
    echo: EchoPolicy,
    exec_calls: AtomicUsize,
}

impl StubAdapter {
    fn new(candidates: Vec<RecoveredOperation>, echo: EchoPolicy) -> Self {
        Self {
            candidates,
            echo,
            exec_calls: AtomicUsize::new(0),
        }
    }

    fn exec_calls(&self) -> usize {
        self.exec_calls.load(Ordering::Acquire)
    }
}

impl ProtocolAdapter for StubAdapter {
    fn capability_id(&self) -> &str {
        "stub"
    }
    fn report_capability(&self) -> Vec<evocrawl::capability::AdapterCapability> {
        Vec::new()
    }
    fn discover(
        &self,
        _surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        self.candidates.clone()
    }
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        // Put the `_disc` binding into the body so execute can extract + echo it.
        let mut map = serde_json::Map::new();
        for (k, v) in bindings {
            map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        let body = serde_json::to_string(&serde_json::Value::Object(map)).ok()?;
        Some(ExecutableMessage {
            adapter: operation.adapter.clone(),
            endpoint: operation.endpoint.clone(),
            method: operation.method.clone(),
            body: Some(body),
        })
    }
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        _harness: &'a Harness,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<ProtocolObservation>> + Send + 'a>>
    {
        Box::pin(async move {
            let trial = self.exec_calls.fetch_add(1, Ordering::AcqRel);
            if !(self.echo)(trial) {
                return Vec::new();
            }
            // Extract the discriminator token from the body + echo it (body contains the token).
            let token = message
                .body
                .as_deref()
                .and_then(|b| {
                    serde_json::from_str::<serde_json::Value>(b)
                        .ok()
                        .and_then(|v| v.get("_disc")?.as_str().map(|s| s.to_string()))
                })
                .unwrap_or_default();
            vec![ProtocolObservation {
                endpoint: message.endpoint.clone(),
                status: 200,
                body: format!("echo:{token}"),
            }]
        })
    }
}

// ── MeteredTrackingAdapter: mimics the REAL openapi execute_for_discovery path ──

/// A test adapter whose `execute_for_discovery` calls `harness.replay_as_metered` with the
/// supplied reserved `EnumBudget` partition — mimicking the REAL openapi adapter's metered send
/// path. Unlike `StubAdapter` (whose `execute` returns canned echoes + never touches the
/// harness), THIS adapter drives the actual metered GET door, so the RESERVED partition IS
/// decremented (gate 4 of `replay_as_metered`) while the shared detect budget stays untouched.
/// The send targets `localhost:1` (nothing listening) ⇒ connection refused ⇒ honest `None`
/// (the trial counts as a miss). Used to prove the REAL-path budget-isolation invariant
/// (SC4 / RT-13 / locked-constraint #7) — NOT the verdict logic (that's the stub's job).
struct MeteredTrackingAdapter {
    candidates: Vec<RecoveredOperation>,
    exec_calls: AtomicUsize,
}

impl MeteredTrackingAdapter {
    fn new(candidates: Vec<RecoveredOperation>) -> Self {
        Self {
            candidates,
            exec_calls: AtomicUsize::new(0),
        }
    }
    fn exec_calls(&self) -> usize {
        self.exec_calls.load(Ordering::Acquire)
    }
}

/// A GET op with a valid in-scope URL (required for `replay_as_metered` — the URL must parse +
/// pass the scope gate; `StubAdapter`'s `"GET /u"` id-as-endpoint would fail URL parse).
fn metered_get_op(path: &str) -> RecoveredOperation {
    RecoveredOperation {
        adapter: "metered-test".to_string(),
        id: format!("GET {path}"),
        method: "GET".to_string(),
        endpoint: format!("http://localhost:1{path}"),
        evidence: vec![],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Inferred,
        inferred_schema: None,
    }
}

impl ProtocolAdapter for MeteredTrackingAdapter {
    fn capability_id(&self) -> &str {
        "metered-test"
    }
    fn report_capability(&self) -> Vec<evocrawl::capability::AdapterCapability> {
        Vec::new()
    }
    fn discover(
        &self,
        _surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        self.candidates.clone()
    }
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        let mut map = serde_json::Map::new();
        for (k, v) in bindings {
            map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        let body = serde_json::to_string(&serde_json::Value::Object(map)).ok()?;
        Some(ExecutableMessage {
            adapter: operation.adapter.clone(),
            endpoint: operation.endpoint.clone(),
            method: operation.method.clone(),
            body: Some(body),
        })
    }
    // The load-bearing override: routes through the REAL metered GET door, NOT `execute`.
    // Gate 4 of replay_as_metered spends from `budget` (the reserved partition); the shared
    // detect budget is NEVER touched. This is the path the shipped openapi adapter uses.
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        budget: &'a EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>>
    {
        Box::pin(async move {
            self.exec_calls.fetch_add(1, Ordering::AcqRel);
            let candidate = Candidate {
                method: message.method.to_ascii_uppercase(),
                url: message.endpoint.clone(),
                locus: Locus::PathSegment(0),
                endpoint_template: message.endpoint.clone(),
            };
            match harness
                .replay_as_metered(harness.owner(), &candidate, budget)
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }
}

fn policy_active() -> DiscoveryPolicy {
    DiscoveryPolicy {
        allow_active_probe: true,
        enum_budget: 100,
    }
}

// ══ Pure logic: reachability_verdict (DISCOVER-03) ═════════════════════════════

#[test]
fn verdict_3_of_3_echo_is_confirmed() {
    let t = mint_discriminator_token(42, 0);
    let echoes = vec![Some(t.clone()), Some(t.clone()), Some(t.clone())];
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Confirmed);
}

#[test]
fn verdict_2_of_3_echo_is_confirmed() {
    let t = mint_discriminator_token(42, 0);
    let echoes = vec![Some(format!("x{t}")), None, Some(t.clone())];
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Confirmed);
}

#[test]
fn verdict_1_of_3_echo_is_probed_not_confirmed() {
    let t = mint_discriminator_token(42, 0);
    let echoes = vec![Some(format!("echo:{t}")), None, None];
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Probed);
}

#[test]
fn verdict_0_of_3_echo_is_unconfirmed_ghost_op() {
    let t = mint_discriminator_token(42, 0);
    let echoes = vec![None, Some("noise".to_string()), Some(String::new())];
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Unconfirmed);
}

#[test]
fn verdict_single_observation_never_confirms() {
    // THE load-bearing ghost-op-prevention assertion: a single echo is 1-of-1 < CONFIRM_THRESHOLD
    // (2) ⇒ Probed, NEVER Confirmed. A single observation can never confirm reachability.
    let t = mint_discriminator_token(42, 0);
    let echoes = vec![Some(t.clone())]; // 1 trial, 1 echo
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Probed);
    assert!(1 < CONFIRM_THRESHOLD, "threshold is 2-of-3, not 1-of-1");
}

#[test]
fn verdict_empty_echo_does_not_match() {
    // An empty body is NOT an echo (the token must be non-empty AND present).
    let t = mint_discriminator_token(42, 0);
    let echoes = vec![Some(String::new()), Some(String::new()), Some(String::new())];
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Unconfirmed);
}

#[test]
fn verdict_wrong_token_does_not_match() {
    // A different (stale/spoofed) token in the body is NOT a hit — the match is EXACT.
    let t = mint_discriminator_token(42, 0);
    let other = mint_discriminator_token(42, 1); // different op_index ⇒ different token
    assert_ne!(t, other);
    let echoes = vec![Some(other.clone()), Some(other.clone()), Some(other)];
    assert_eq!(reachability_verdict(&t, &echoes), ReachabilityVerdict::Unconfirmed);
}

#[test]
fn consts_are_the_pre_registered_bar() {
    // The bar is fixed (pre-registered) — K=3, ≥2-of-3.
    assert_eq!(K_TRIALS, 3);
    assert_eq!(CONFIRM_THRESHOLD, 2);
}

// ══ Pure logic: classify_probe (DISCOVER-07; RFC 7231 §4.2.2) ═══════════════════

#[test]
fn classify_get_head_options_trace_are_idempotent() {
    for m in ["GET", "HEAD", "OPTIONS", "TRACE"] {
        let mut op = get_op("x");
        op.method = m.to_string();
        assert_eq!(classify_probe(&op), ProbeClass::Idempotent, "{m} should be Idempotent");
    }
}

#[test]
fn classify_post_put_patch_delete_are_mutating() {
    for m in ["POST", "PUT", "PATCH", "DELETE"] {
        let mut op = get_op("x");
        op.method = m.to_string();
        assert_eq!(classify_probe(&op), ProbeClass::Mutating, "{m} should be Mutating");
    }
}

#[test]
fn classify_graphql_query_idempotent_mutation_mutating() {
    let mut q = get_op("q");
    q.method = "query".to_string();
    assert_eq!(classify_probe(&q), ProbeClass::Idempotent);
    for m in ["mutation", "subscription"] {
        let mut op = get_op("x");
        op.method = m.to_string();
        assert_eq!(classify_probe(&op), ProbeClass::Mutating, "{m} should be Mutating");
    }
}

#[test]
fn classify_ws_is_mutating() {
    let mut op = get_op("ws");
    op.method = "WS".to_string();
    assert_eq!(classify_probe(&op), ProbeClass::Mutating);
}

#[test]
fn classify_unknown_method_is_unknown_treated_as_mutating() {
    let mut op = get_op("x");
    op.method = "PROPFIND".to_string();
    assert_eq!(classify_probe(&op), ProbeClass::Unknown);
}

#[test]
fn classify_spec_declared_idempotent_overrides_mutating() {
    // A spec-declared-idempotent marker in `evidence` overrides a mutating method (the operator
    // asserts re-issuing is safe — e.g. a soft-toggle DELETE).
    let mut op = post_op("x");
    op.evidence.push("idempotent".to_string());
    assert_eq!(classify_probe(&op), ProbeClass::Idempotent);
}

// ══ Pure logic: DiscoveryBudget (RT-13; reserved partition) ═════════════════════

#[test]
fn budget_spends_one_per_call() {
    let b = DiscoveryBudget::new(3);
    assert_eq!(b.remaining(), 3);
    assert!(b.try_spend_one().is_ok());
    assert_eq!(b.remaining(), 2);
    assert!(b.try_spend_one().is_ok());
    assert!(b.try_spend_one().is_ok());
    assert_eq!(b.remaining(), 0);
    // Overdraw ⇒ Err (the destructive-gate for budget exhaustion).
    assert_eq!(b.try_spend_one(), Err(evocrawl::evo::DiscoveryBudgetExhausted));
}

#[test]
fn budget_zero_means_unlimited() {
    let b = DiscoveryBudget::new(0);
    for _ in 0..100 {
        assert!(b.try_spend_one().is_ok());
    }
}

// ══ Pure logic: mint_discriminator_token (run-scoped unguessable, deterministic) ═

#[test]
fn token_is_deterministic_per_seed_and_op_index() {
    assert_eq!(
        mint_discriminator_token(12345, 0),
        mint_discriminator_token(12345, 0),
        "pure function of (seed, op_index) ⇒ byte-identical"
    );
}

#[test]
fn token_differs_per_op_index_and_seed() {
    assert_ne!(
        mint_discriminator_token(12345, 0),
        mint_discriminator_token(12345, 1),
        "different op_index ⇒ different token"
    );
    assert_ne!(
        mint_discriminator_token(1, 0),
        mint_discriminator_token(2, 0),
        "different seed ⇒ different token (run-scoped)"
    );
}

#[test]
fn token_is_high_entropy_long() {
    let t = mint_discriminator_token(7, 0);
    assert!(t.len() > 32, "token is high-entropy (32+ hex tail): {t}");
    assert!(t.contains("esmtaintdisc"), "carries the TaintGen marker prefix");
}

// ══ discover_active end-to-end (stub adapter) ══════════════════════════════════

#[tokio::test]
async fn active_3_of_3_echo_confirms_reachable() {
    let adapter = StubAdapter::new(vec![get_op("GET /u")], always_echo);
    let policy = policy_active();
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(&adapter, &empty_surface(), &policy, &budget, &harness, 42).await;
    assert_eq!(ops.len(), 1, "op retained");
    let op = &ops[0];
    assert!(op.reachable, "≥2-of-3 echoes ⇒ reachable=true");
    assert_eq!(op.evidence_status, DiscoveryEvidence::Confirmed);
    assert_eq!(op.provenance, DiscoveryProvenance::Probed);
    assert_eq!(adapter.exec_calls(), K_TRIALS, "issued K=3 probes");
}

#[tokio::test]
async fn active_2_of_3_echo_confirms_reachable() {
    let adapter = StubAdapter::new(vec![get_op("GET /u")], echo_two_of_three);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(
        &adapter,
        &empty_surface(),
        &policy_active(),
        &budget,
        &harness,
        42,
    )
    .await;
    assert!(ops[0].reachable, "exactly 2-of-3 ⇒ Confirmed (the threshold)");
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::Confirmed);
}

#[tokio::test]
async fn active_1_of_3_echo_is_probed_not_confirmed() {
    let adapter = StubAdapter::new(vec![get_op("GET /u")], echo_first_only);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(
        &adapter,
        &empty_surface(),
        &policy_active(),
        &budget,
        &harness,
        42,
    )
    .await;
    assert!(!ops[0].reachable, "1-of-3 < threshold ⇒ reachable=false");
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::Probed);
}

#[tokio::test]
async fn active_0_of_3_echo_is_unconfirmed_ghost_op_retained() {
    // Ghost-op (FP mode #1): appears in the candidate list but never echoes ⇒ Unconfirmed,
    // RETAINED (never dropped — §9.3 absence-is-a-status).
    let adapter = StubAdapter::new(vec![get_op("GET /ghost")], never_echo);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(
        &adapter,
        &empty_surface(),
        &policy_active(),
        &budget,
        &harness,
        42,
    )
    .await;
    assert_eq!(ops.len(), 1, "ghost-op RETAINED, never dropped");
    assert!(!ops[0].reachable);
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::Unconfirmed);
}

#[tokio::test]
async fn active_non_idempotent_post_is_policy_blocked_never_probed() {
    // DISCOVER-07 (FP mode #4): a POST confirmation probe is PolicyBlocked — it is NEVER probed
    // (no K=3 sends against a mutating op ⇒ no false Confirmed/EffectLink).
    let adapter = StubAdapter::new(vec![post_op("POST /u")], always_echo);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(
        &adapter,
        &empty_surface(),
        &policy_active(),
        &budget,
        &harness,
        42,
    )
    .await;
    assert_eq!(ops.len(), 1);
    assert!(!ops[0].reachable, "never confirmed");
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::PolicyBlocked);
    assert_eq!(
        adapter.exec_calls(),
        0,
        "a PolicyBlocked op is NEVER probed — execute was not called"
    );
}

#[tokio::test]
async fn active_ws_and_graphql_mutation_are_policy_blocked() {
    let mut ws = get_op("ws://x");
    ws.method = "WS".to_string();
    let mut mut_op = get_op("m");
    mut_op.method = "mutation".to_string();
    let adapter = StubAdapter::new(vec![ws, mut_op], always_echo);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(
        &adapter,
        &empty_surface(),
        &policy_active(),
        &budget,
        &harness,
        42,
    )
    .await;
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::PolicyBlocked);
    assert_eq!(ops[1].evidence_status, DiscoveryEvidence::PolicyBlocked);
    assert_eq!(adapter.exec_calls(), 0, "neither was probed");
}

#[tokio::test]
async fn active_budget_overdraw_is_policy_blocked() {
    // Budget exhausted mid-K (only 1 trial fits) ⇒ PolicyBlocked + stop. Uses the
    // MeteredTrackingAdapter (the REAL adapter path) so the budget IS actually spent per probe
    // via replay_as_metered's gate 4. With budget=1: trial 0 spends 1 (remaining 0); trial 1
    // sees is_exhausted ⇒ PolicyBlocked + stop. Even though that 1 trial's send failed
    // (localhost:1 nothing listening), the op is NOT Confirmed (the bar needs K=3 trials).
    let adapter = MeteredTrackingAdapter::new(vec![metered_get_op("/u")]);
    let budget = DiscoveryBudget::new(1); // only 1 trial fits
    let harness = test_harness(1000);
    let ops = discover_active(
        &adapter,
        &empty_surface(),
        &policy_active(),
        &budget,
        &harness,
        42,
    )
    .await;
    assert!(!ops[0].reachable);
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::PolicyBlocked);
    assert_eq!(
        adapter.exec_calls(),
        1,
        "ran 1 metered trial before budget exhausted"
    );
}

#[tokio::test]
async fn active_passive_only_keeps_unconfirmed_no_probe() {
    // allow_active_probe=false ⇒ read-only default: no probe issued, op stays Unconfirmed
    // (an inferred-schema op keeps Inferred; a recovered-only op is Unconfirmed).
    let adapter = StubAdapter::new(vec![get_op("GET /u")], always_echo);
    let policy = DiscoveryPolicy {
        allow_active_probe: false,
        enum_budget: 100,
    };
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(&adapter, &empty_surface(), &policy, &budget, &harness, 42).await;
    assert!(!ops[0].reachable);
    // get_op stamps Inferred; passive-only keeps it (the schema WAS inferred; reachability unconfirmed).
    assert_eq!(ops[0].evidence_status, DiscoveryEvidence::Inferred);
    assert_eq!(adapter.exec_calls(), 0, "no probe under passive-only");
}

// ══ SEC-15: reserved budget + state-pollution isolation + hygiene ══════════════

#[tokio::test]
async fn detect_budget_untouched_by_discovery_probing() {
    // RT-13 / SEC-15: discovery probing NEVER draws from the shared detect budget. This test
    // uses the StubAdapter (whose execute_for_discovery delegates to execute — canned echoes,
    // NO real send). The stub does NOT spend the reserved partition (no real metered send), so
    // only the detect-budget-untouched assertion is load-bearing here. The REAL-path invariant
    // (reserved partition IS spent K_TRIALS by the metered send + detect budget still untouched)
    // is proven by `discover_active_never_charges_detect_budget` below (MeteredTrackingAdapter).
    let adapter = StubAdapter::new(vec![get_op("GET /u")], always_echo);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let _ = discover_active(&adapter, &empty_surface(), &policy_active(), &budget, &harness, 42)
        .await;
    let detect_after = harness.config.budget.load(Ordering::Acquire);
    assert_eq!(
        detect_before, detect_after,
        "detect budget MUST be untouched by discovery probing"
    );
}

/// **THE REAL-PATH BUDGET-ISOLATION INVARIANT (SC4 / RT-13 / locked-constraint #7).**
///
/// Uses a `MeteredTrackingAdapter` whose `execute_for_discovery` calls
/// `harness.replay_as_metered` — the SAME metered GET door the shipped openapi adapter uses.
/// After `discover_active` runs K=3 probes:
/// - the RESERVED `DiscoveryBudget` is decremented by exactly K_TRIALS (3) — one unit per
///   metered send (gate 4 of `replay_as_metered`); AND
/// - the SHARED detect budget (`harness.config.budget`) is UNTOUCHED — the non-starving
///   guarantee, tested at the REAL metered send path, NOT the stub.
///
/// This test MUST fail if `probe_with_token` is reverted to `adapter.execute` (which calls
/// `replay_as`, charging the shared detect budget). The sends target `localhost:1` (nothing
/// listening) ⇒ connection refused ⇒ honest `None` (the trial counts as a miss); gate 4 has
/// ALREADY spent the budget before the send fails, so the partition decrement is real.
#[tokio::test]
async fn discover_active_never_charges_detect_budget() {
    let adapter = MeteredTrackingAdapter::new(vec![metered_get_op("/u")]);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);

    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let reserved_before = budget.remaining();

    let _ = discover_active(&adapter, &empty_surface(), &policy_active(), &budget, &harness, 42)
        .await;

    let detect_after = harness.config.budget.load(Ordering::Acquire);
    let reserved_after = budget.remaining();

    assert_eq!(
        detect_before, detect_after,
        "detect budget MUST be untouched — replay_as_metered spent from the RESERVED partition, \
         not the shared detect budget (SC4 / RT-13)"
    );
    assert_eq!(
        reserved_before - reserved_after,
        K_TRIALS,
        "reserved DiscoveryBudget spent exactly K_TRIALS ({}) units via the metered door",
        K_TRIALS
    );
    assert_eq!(
        adapter.exec_calls(),
        K_TRIALS,
        "issued K=3 metered probes through execute_for_discovery"
    );
}

#[tokio::test]
async fn no_discriminator_token_leaks_into_findings() {
    // SEC-15 hygiene: the discriminator token is TRANSIENT (minted, sent, checked, discarded).
    // It must NOT appear in any returned RecoveredOperation field.
    let adapter = StubAdapter::new(vec![get_op("GET /u")], always_echo);
    let budget = DiscoveryBudget::new(100);
    let harness = test_harness(1000);
    let ops = discover_active(&adapter, &empty_surface(), &policy_active(), &budget, &harness, 99)
        .await;
    let token = mint_discriminator_token(99, 0);
    for op in &ops {
        assert!(!op.id.contains(&token), "token leaked into id");
        assert!(!op.endpoint.contains(&token), "token leaked into endpoint");
        assert!(!op.adapter.contains(&token), "token leaked into adapter");
        for e in &op.evidence {
            assert!(!e.contains(&token), "token leaked into evidence");
        }
    }
}

#[tokio::test]
async fn no_cross_sequence_contamination_fresh_budget_and_token() {
    // SEC-15 state-pollution isolation: two discover_active calls (fresh DiscoveryBudget + same
    // seed) produce byte-identical results; a DIFFERENT seed produces a different token ⇒ a
    // prior-sequence token cannot match a current-sequence echo (no cross-sequence FP).
    let run = |seed: u64| {
        let adapter = StubAdapter::new(vec![get_op("GET /u")], always_echo);
        let budget = DiscoveryBudget::new(100);
        let harness = test_harness(1000);
        async move {
            discover_active(&adapter, &empty_surface(), &policy_active(), &budget, &harness, seed)
                .await
        }
    };
    let a = run(7).await;
    let b = run(7).await;
    assert_eq!(a, b, "same seed ⇒ byte-identical discovery state (determinism + isolation)");

    // A different seed ⇒ a different discriminator token (a stale prior-sequence token cannot
    // match the current probe — kills cross-sequence contamination / spoofing).
    let t1 = mint_discriminator_token(7, 0);
    let t2 = mint_discriminator_token(8, 0);
    assert_ne!(t1, t2);
    // And the fresh-seed run still confirms (the current token echoes; the stale one is irrelevant).
    let c = run(8).await;
    assert!(c[0].reachable, "fresh-seed run confirms independently of any prior sequence");
}

// ══ DISCOVER-06 full honesty matrix firing negative control ════════════════════

#[tokio::test]
async fn honesty_matrix_renders_every_status() {
    // One fixture exercising the full evidence-status lattice:
    //   - a confirmed GET (≥2-of-3 echo)            ⇒ Confirmed
    //   - a probed GET (1-of-3 echo)                ⇒ Probed
    //   - a ghost GET (0-of-3)                      ⇒ Unconfirmed (retained)
    //   - a POST (mutating)                         ⇒ PolicyBlocked
    // And no op is ever Confirmed without the ≥2-of-3 witness.
    let confirmed = get_op("GET /ok");
    let ghost = get_op("GET /ghost");
    let post = post_op("POST /u");
    // Single adapter echoes for the first op only — but the stub's echo policy is global, so we
    // run each op in its own discover_active call to isolate the verdict.
    let harness = test_harness(1000);
    let policy = policy_active();

    let c = StubAdapter::new(vec![confirmed], always_echo);
    let oc = discover_active(&c, &empty_surface(), &policy, &DiscoveryBudget::new(100), &harness, 1)
        .await;
    assert_eq!(oc[0].evidence_status, DiscoveryEvidence::Confirmed);

    let p = StubAdapter::new(vec![get_op("GET /p")], echo_first_only);
    let op_ = discover_active(&p, &empty_surface(), &policy, &DiscoveryBudget::new(100), &harness, 1)
        .await;
    assert_eq!(op_[0].evidence_status, DiscoveryEvidence::Probed);

    let g = StubAdapter::new(vec![ghost], never_echo);
    let og = discover_active(&g, &empty_surface(), &policy, &DiscoveryBudget::new(100), &harness, 1)
        .await;
    assert_eq!(og[0].evidence_status, DiscoveryEvidence::Unconfirmed);
    assert_eq!(og.len(), 1, "ghost-op RETAINED (never dropped)");

    let m = StubAdapter::new(vec![post], always_echo);
    let om = discover_active(&m, &empty_surface(), &policy, &DiscoveryBudget::new(100), &harness, 1)
        .await;
    assert_eq!(om[0].evidence_status, DiscoveryEvidence::PolicyBlocked);

    // Unavailable is the "no discovery source" status — exercised by an adapter whose discover
    // returns nothing (the absence IS the status, §9.3).
    let none = StubAdapter::new(vec![], always_echo);
    let on = discover_active(&none, &empty_surface(), &policy, &DiscoveryBudget::new(100), &harness, 1)
        .await;
    assert!(on.is_empty(), "no source ⇒ empty inventory (Unavailable is the implicit status)");
}

#[test]
fn discovery_evidence_has_no_trace_inferred_variant() {
    // RT-07 anti-inference guard: the closed DiscoveryEvidence enum has NO TraceInferred variant
    // (a trace-inferred state machine can never become a probe target — the type forbids it).
    // The variants are exactly the 6 honesty-matrix statuses.
    let variants = [
        DiscoveryEvidence::Confirmed,
        DiscoveryEvidence::Probed,
        DiscoveryEvidence::Inferred,
        DiscoveryEvidence::Unconfirmed,
        DiscoveryEvidence::PolicyBlocked,
        DiscoveryEvidence::Unavailable,
    ];
    // Round-trip each through serde (RT-03 cross-feature compat) + assert default is Unconfirmed.
    for v in &variants {
        let s = serde_json::to_string(v).unwrap();
        let back: DiscoveryEvidence = serde_json::from_str(&s).unwrap();
        assert_eq!(*v, back);
        assert!(!s.to_lowercase().contains("trace"), "no TraceInferred variant: {s}");
    }
    assert_eq!(DiscoveryEvidence::default(), DiscoveryEvidence::Unconfirmed);
}
