//! v15.0 Phase 84 — Runtime realization foundation (executor + engine).
//!
//! Proves v13's dormant active-discovery loop is REAL at the executor/engine level,
//! coordinator-independent, net-free, no concurrency:
//!   - DISCOVER-08: the REAL executor (`DefaultExecutor`) realizes an `Action::Invoke` gene
//!     through the METERED door (`realize_invoke_metered` → adapter TRAIT `synthesize` →
//!     `execute_for_discovery` → `Harness::replay_as_metered`, spending the RESERVED
//!     `DiscoveryBudget`) and folds real `recovered_ops`/`inferred_schemas`/`correlated_links`/
//!     `calibrated_ops` into the outcome. The real-path non-starvation invariant is asserted
//!     against the ACTUAL executor path (not the library helper): realized discovery spends ONLY
//!     the reserved partition; a gate denial is NEUTRAL; a fixture realization sets
//!     `calibrated_ops > 0`.
//!   - DISCOVER-09: the real executor overrides `observed_op_reveal()`; at `Engine::run` level a
//!     producer Invoke + a reveal edge yields a consumer Invoke next generation, and absent a
//!     matching edge the population is byte-identical to the no-op-reveal run (RNG-free
//!     op-insertion, ChaCha unadvanced).
//!
//! All net-free: a loopback raw-tokio echo fixture reflects the request target; no live server.

#![cfg(feature = "discover")]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{EnumBudget, Harness, Identity, ScanConfig};
use evocrawl::evo::discover::ObservedOpRevealMap;
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Engine, EngineConfig, Executor, Gene,
    NoReveal, RunLog, Sequence, SequenceOutcome, WeightedFitness, Weights, fold_ops_into_surface,
    seed_op_genes,
};
use evocrawl::surface::RestOperation;
use evocrawl::protocol::{
    DiscoveryEvidence, DiscoveryProvenance, EffectLink, ExecutableMessage, ProtocolAdapter,
    ProtocolObservation, RecoveredOperation,
};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── net-free loopback echo fixture ─────────────────────────────────────────────

/// Spawn a loopback HTTP/1.1 server that, for each connection, reads the request and responds
/// 200 with a body echoing the request target (path + query) — so a `_disc=<canary>` threaded
/// into the GET URL is reflected back in the body. Returns the bound port. Net-free.
async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                // First line: "GET /path?query HTTP/1.1".
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let body = format!("echo target={target}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

/// A Harness scoped to `base_url` (same-origin allowed) with an observable `detect_budget`.
fn harness_for(base_url: &str, detect_budget: usize) -> Harness {
    let seed = url::Url::parse(base_url).unwrap();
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

// ── EchoOpAdapter: the REAL metered-door realization path (mirrors openapi) ─────

/// A test `ProtocolAdapter` whose `execute_for_discovery` routes through the REAL metered GET
/// door (`Harness::replay_as_metered`) — the SAME door the shipped openapi adapter uses. Its
/// `synthesize` threads the `_disc` binding into the GET URL query so the echo fixture reflects
/// it (calibration witness); `normalize` folds a non-empty response into one recovered op (with
/// an inferred schema); `correlate` emits one producer→consumer `EffectLink`. NO direct client.
struct EchoOpAdapter;

impl EchoOpAdapter {
    fn new() -> Self {
        Self
    }
}

impl ProtocolAdapter for EchoOpAdapter {
    fn capability_id(&self) -> &str {
        "echo"
    }
    fn report_capability(&self) -> Vec<evocrawl::capability::AdapterCapability> {
        Vec::new()
    }
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        // op.id is "GET <url>" (the op-ref's op-id segment). Thread the _disc canary into the
        // GET URL query so the echo fixture reflects it (the calibration witness).
        let (method, url) = operation.id.split_once(' ')?;
        let disc = bindings.iter().find(|(k, _)| k == "_disc").map(|(_, v)| v.as_str());
        let endpoint = match disc {
            Some(d) => {
                let sep = if url.contains('?') { '&' } else { '?' };
                format!("{url}{sep}_disc={d}")
            }
            None => url.to_string(),
        };
        Some(ExecutableMessage {
            adapter: operation.adapter.clone(),
            endpoint,
            method: method.to_string(),
            body: None,
        })
    }
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        budget: &'a EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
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
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        if observation.body.is_empty() {
            return Vec::new();
        }
        vec![RecoveredOperation {
            adapter: self.capability_id().to_string(),
            id: format!("GET {}", observation.endpoint),
            method: "GET".to_string(),
            endpoint: observation.endpoint.clone(),
            evidence: vec!["observed".to_string()],
            reachable: true,
            provenance: DiscoveryProvenance::Observed,
            evidence_status: DiscoveryEvidence::Inferred,
            inferred_schema: Some("{\"fields\":[]}".to_string()),
        }]
    }
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        if observations.is_empty() {
            return Vec::new();
        }
        vec![EffectLink {
            producer: "GET /x".to_string(),
            consumer: "GET /users/{id}".to_string(),
            identifier: "id".to_string(),
        }]
    }
}

/// Build a producer `op:echo:GET <url>` Invoke gene carrying a `_disc` canary binding.
fn invoke_gene(url: &str, canary: &str) -> Gene {
    Gene::new(
        ElementRef::new(format!("op:echo:GET {url}")),
        Action::Invoke,
        Some(format!("{{\"_disc\":\"{canary}\"}}")),
    )
}

// ══ DISCOVER-08: real-path realization + counting + non-starvation ══════════════

#[tokio::test]
async fn executor_realizes_invoke_sets_calibrated_ops() {
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000));
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(EchoOpAdapter::new()));
    exec.set_discovery_budget(DiscoveryBudget::new(10));

    // `esm42` is a minted canary (esm + digit) so the echo is a canary-echo witness.
    let url = format!("http://127.0.0.1:{port}/x");
    let seq = Sequence::new(vec![invoke_gene(&url, "esm42")]);
    let out = exec.evaluate(&seq).await;

    assert!(
        out.calibrated_ops >= 1,
        "a fixture Invoke realization must set calibrated_ops > 0 (canary echoed): got {}",
        out.calibrated_ops
    );
    assert!(out.recovered_ops >= 1, "normalize recovered ≥1 op: {}", out.recovered_ops);
    assert!(out.inferred_schemas >= 1, "recovered op carried an inferred schema");
    assert!(!out.correlated_links.is_empty(), "correlate produced ≥1 EffectLink");
}

#[tokio::test]
async fn executor_realization_spends_only_reserved_partition() {
    // THE real-path non-starvation invariant (RT-13 / locked-constraint #7), asserted against
    // the ACTUAL executor realization path: realized discovery spends ONLY the reserved
    // DiscoveryBudget partition; the shared detect budget is UNTOUCHED. FAILS if realization is
    // reverted to the unmetered `execute`/`replay_as` (which charges the shared detect budget).
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000));
    let detect_handle = Arc::clone(&harness.config.budget);
    let reserved = DiscoveryBudget::new(10);

    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(EchoOpAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let detect_before = detect_handle.load(Ordering::Acquire);
    let reserved_before = reserved.remaining();

    let url = format!("http://127.0.0.1:{port}/x");
    let seq = Sequence::new(vec![invoke_gene(&url, "esm7")]);
    let _ = exec.evaluate(&seq).await;

    let detect_after = detect_handle.load(Ordering::Acquire);
    let reserved_after = reserved.remaining();

    assert_eq!(
        detect_before, detect_after,
        "shared detect budget MUST be untouched — realization spent the RESERVED partition via \
         the metered door, NOT the shared detect budget (B1 / RT-13)"
    );
    assert_eq!(
        reserved_before - reserved_after,
        1,
        "the single realized Invoke spent exactly 1 reserved unit via replay_as_metered's gate 4"
    );
}

#[tokio::test]
async fn executor_realization_gate_denial_is_neutral() {
    // A realization whose URL is OUT OF SCOPE ⇒ replay_as_metered scope-gate denies ⇒ empty
    // observations ⇒ a NEUTRAL (zero) discovery contribution; neither budget is spent.
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000));
    let detect_handle = Arc::clone(&harness.config.budget);
    let reserved = DiscoveryBudget::new(10);

    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(EchoOpAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let detect_before = detect_handle.load(Ordering::Acquire);
    let reserved_before = reserved.remaining();

    // Out-of-scope host ⇒ scope gate (gate 1) denies BEFORE the budget gate (gate 4).
    let seq = Sequence::new(vec![invoke_gene("http://evil.example.test/x", "esm9")]);
    let out = exec.evaluate(&seq).await;

    assert_eq!(out.calibrated_ops, 0, "gate-denied realization is NEUTRAL (no calibration)");
    assert_eq!(out.recovered_ops, 0, "gate-denied realization recovers nothing");
    assert!(out.correlated_links.is_empty(), "gate-denied realization correlates nothing");
    assert_eq!(
        detect_handle.load(Ordering::Acquire),
        detect_before,
        "detect budget untouched on a scope-denied realization"
    );
    assert_eq!(
        reserved.remaining(),
        reserved_before,
        "reserved budget untouched — scope gate (1) denies before the budget gate (4)"
    );
}

// ══ DISCOVER-09: the real executor feeds the engine op-pass ═════════════════════

#[tokio::test]
async fn real_executor_overrides_observed_op_reveal() {
    // After an evaluate that realizes an Invoke whose correlate surfaces an EffectLink, the REAL
    // executor's observed_op_reveal() returns Some(non-empty) — feeding Engine::run's op-pass.
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000));
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(EchoOpAdapter::new()));
    exec.set_discovery_budget(DiscoveryBudget::new(10));

    // Before any realization, the op-reveal map is empty ⇒ None (op-pass dormant).
    assert!(
        <DefaultExecutor as Executor>::observed_op_reveal(&exec).is_none(),
        "no realization yet ⇒ observed_op_reveal is None"
    );

    let url = format!("http://127.0.0.1:{port}/x");
    let seq = Sequence::new(vec![invoke_gene(&url, "esm42")]);
    let _ = exec.evaluate(&seq).await;

    let map = <DefaultExecutor as Executor>::observed_op_reveal(&exec);
    assert!(
        map.as_ref().map(|m| !m.is_empty()).unwrap_or(false),
        "after realize→correlate, observed_op_reveal is Some(non-empty) — the loop is FED"
    );
    assert!(!exec.op_reveal_map().is_empty(), "op_reveal_map accumulated the correlated edge");
}

// ── engine-level op-pass proof (test executor; coordinator-independent) ─────────

/// A net-free executor that surfaces canned op-level reveal edges on its first `evaluate`
/// (as if realize→correlate had inferred them), then exposes them via `observed_op_reveal` —
/// so `Engine::run`'s cfg-gated op-pass emits consumer Invoke genes next generation. Mirrors
/// the P77 loop-closure stub; used to prove the engine-level contract without a coordinator.
struct RevealingExecutor {
    op_map: ObservedOpRevealMap,
    edges: Vec<(String, String, String, String)>,
    surfaced: bool,
}

impl RevealingExecutor {
    fn new(edges: &[(&str, &str, &str, &str)]) -> Self {
        Self {
            op_map: ObservedOpRevealMap::new(),
            edges: edges
                .iter()
                .map(|(p, c, i, b)| (p.to_string(), c.to_string(), i.to_string(), b.to_string()))
                .collect(),
            surfaced: false,
        }
    }
}

impl Executor for RevealingExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            if !self.surfaced {
                for (p, c, id, bs) in &self.edges {
                    self.op_map.observe(p, c, id, bs);
                }
                self.surfaced = true;
            }
            let submitted = seq.genes().iter().any(|g| g.action.is_submit());
            SequenceOutcome {
                submitted,
                state_novel: submitted,
                ..Default::default()
            }
        })
    }
    fn observed_op_reveal(&self) -> Option<ObservedOpRevealMap> {
        if self.op_map.is_empty() {
            None
        } else {
            Some(self.op_map.clone())
        }
    }
}

fn engine_cfg(seed: u64) -> EngineConfig {
    EngineConfig {
        seed,
        generations: 1,
        population_size: 6,
        max_sequence_len: 4,
        top_k: 2,
        mutation_rate: 1.0,
        random_combo_rate: 0.0,
        weights: Weights::default(),
    }
}

async fn run_engine(pool: &[Gene], edges: &[(&str, &str, &str, &str)], seed: u64) -> RunLog {
    let mut exec = RevealingExecutor::new(edges);
    let mut engine = Engine::new(engine_cfg(seed));
    let fitness = WeightedFitness::default();
    engine.run(pool, &mut exec, &fitness, &NoReveal).await
}

#[tokio::test]
async fn engine_run_producer_yields_consumer_invoke_next_gen() {
    // A hand-built pool with a PRODUCER Invoke gene + a test executor returning a non-empty
    // reveal map with a matching edge ⇒ the next generation contains the consumer Invoke gene
    // (coordinator-independent; the op-pass at mod.rs:380-432 fires).
    let pool = vec![Gene::new(
        ElementRef::new("op:echo:POST /users"),
        Action::Invoke,
        None,
    )];
    let edges = [("op:echo:POST /users", "op:echo:GET /users/{id}", "id", "$.id")];
    let log = run_engine(&pool, &edges, 7).await;

    let has_consumer = log
        .final_population
        .iter()
        .flat_map(|s| s.item.genes().iter())
        .any(|g| g.action == Action::Invoke && g.element_ref.as_str() == "op:echo:GET /users/{id}");
    assert!(
        has_consumer,
        "the immediately-following generation must contain the consumer op:echo:GET /users/{{id}}"
    );
    let dep_op_fired = log
        .generations
        .iter()
        .flat_map(|g| g.decisions.iter())
        .any(|d| d.contains("+dep_op"));
    assert!(dep_op_fired, "the +dep_op decision must be recorded (op-level pass fired)");
}

#[tokio::test]
async fn engine_run_absent_edge_byte_identical_to_no_reveal() {
    // Determinism (RNG-free op-insertion, ChaCha unadvanced): the same seed/pool/fitness with
    // (a) an executor revealing NO edge and (b) an executor whose reveal map has an edge with NO
    // matching producer in the pool ⇒ byte-identical RunLog (no consumer inserted either way).
    let pool = vec![Gene::new(
        ElementRef::new("op:echo:POST /users"),
        Action::Invoke,
        None,
    )];
    let no_reveal = run_engine(&pool, &[], 7).await;
    let absent_edge = run_engine(
        &pool,
        &[("op:echo:POST /nomatch", "op:echo:GET /z", "id", "$.id")],
        7,
    )
    .await;

    assert_eq!(
        no_reveal, absent_edge,
        "absent a matching reveal edge, the population is byte-identical to the no-op-reveal run"
    );
    // And no consumer was inserted in the absent-edge run.
    let inserted = absent_edge
        .final_population
        .iter()
        .flat_map(|s| s.item.genes().iter())
        .any(|g| g.element_ref.as_str() == "op:echo:GET /z");
    assert!(!inserted, "no consumer inserted when the producer is absent from the pool");
}

// ══ DISCOVER-10 (P85 dispatch half): coordinator seeding, scan-scoped budget, fold-back ═════════

/// SC1 (part b): `seed_op_genes` converts recovered ops into PRODUCER `Invoke` genes — the pool
/// entries the op-pass depends on (red-team M3). Deduped; empty input → empty.
#[test]
fn seed_op_genes_builds_producer_invoke_genes() {
    let op = RecoveredOperation {
        adapter: "echo".to_string(),
        id: "GET /users".to_string(),
        method: "GET".to_string(),
        endpoint: "http://ex.test/users".to_string(),
        evidence: vec!["observed".to_string()],
        reachable: true,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Inferred,
        inferred_schema: None,
    };
    let genes = seed_op_genes(std::slice::from_ref(&op));
    assert_eq!(genes.len(), 1, "one recovered op → one producer Invoke gene");
    assert_eq!(genes[0].action, Action::Invoke);
    assert_eq!(genes[0].element_ref.as_str(), "op:echo:GET /users");

    // Dedup by element_ref: the same op twice still yields one gene.
    let dup = seed_op_genes(&[op.clone(), op.clone()]);
    assert_eq!(dup.len(), 1, "duplicate ops dedupe to one producer gene");
    assert!(seed_op_genes(&[]).is_empty(), "empty input → empty");
}

/// SC2 (part c): the scan-scale non-starvation invariant. ONE reserved `DiscoveryBudget::new(M)` is
/// CLONED into N concurrent per-page executors (sharing the same `Arc<AtomicUsize>`); after all
/// pages run, TOTAL reserved spend across the whole `JoinSet` is bounded by M (NOT N×M — the
/// red-team M5 per-call-partition bug), and the shared DETECT budget is UNTOUCHED. Net-free.
#[tokio::test]
async fn scan_scoped_budget_bounds_probes_across_concurrent_pages() {
    const M: usize = 4; // scan-wide reserved discovery partition
    const N: usize = 8; // concurrent pages
    const GENES_PER_PAGE: usize = 3; // N*GENES_PER_PAGE = 24 realization attempts >> M

    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000));
    let detect_handle = Arc::clone(&harness.config.budget);
    let detect_before = detect_handle.load(Ordering::Acquire);

    // The SCAN-SCOPED shared reserved budget — ONE instance, cloned into every page.
    let shared = DiscoveryBudget::new(M);

    let mut set: tokio::task::JoinSet<usize> = tokio::task::JoinSet::new();
    for page in 0..N {
        let harness = Arc::clone(&harness);
        let budget = shared.clone(); // clone shares the same Arc<AtomicUsize>
        let base = base.clone();
        set.spawn(async move {
            let mut exec = DefaultExecutor::new(harness, vec![]);
            exec.register_adapter(Arc::new(EchoOpAdapter::new()));
            exec.set_discovery_budget(budget);
            let genes: Vec<Gene> = (0..GENES_PER_PAGE)
                .map(|g| {
                    let url = format!("{base}p{page}_{g}");
                    invoke_gene(&url, &format!("esm{page}{g}"))
                })
                .collect();
            let out = exec.evaluate(&Sequence::new(genes)).await;
            out.calibrated_ops // observability only
        });
    }
    while let Some(res) = set.join_next().await {
        res.expect("page task joined");
    }

    assert_eq!(
        shared.remaining(),
        0,
        "the shared reserved partition is EXHAUSTED — total probe spend across N concurrent pages \
         is bounded by M, NOT N×M (red-team M5: a per-page fresh DiscoveryBudget::new(M) would allow \
         up to N*M={})",
        N * M
    );
    assert_eq!(
        detect_handle.load(Ordering::Acquire),
        detect_before,
        "discovery NEVER deducts from the shared detect budget (RT-13) — even under concurrent \
         scan-wide contention"
    );
}

/// SC3 (part d): a discovered op folds into the detect-engine surface (`rest_operations`) AND the
/// frontier (`concrete_get_endpoints`). Drives the REAL executor path: seed a producer Invoke,
/// `evaluate` (realizes it through the metered door against the echo fixture), collect
/// `recovered_operations()`, then `fold_ops_into_surface`. Net-free.
#[tokio::test]
async fn coordinator_folds_discovered_op_into_detect_surface() {
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000));
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(EchoOpAdapter::new()));
    exec.set_discovery_budget(DiscoveryBudget::new(10));

    // Seed a producer Invoke for a live fixture GET (op id = "GET <url>", the echo adapter's shape).
    let url = format!("http://127.0.0.1:{port}/users");
    let seed = RecoveredOperation {
        adapter: "echo".to_string(),
        id: format!("GET {url}"),
        method: "GET".to_string(),
        endpoint: url.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false, // pre-realization; the executor's normalize confirms it live
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Unconfirmed,
        inferred_schema: None,
    };
    let pool = seed_op_genes(std::slice::from_ref(&seed));
    assert_eq!(pool.len(), 1, "one producer Invoke seed");
    let _ = exec.evaluate(&Sequence::new(pool)).await;

    // The executor accumulated the live-observed op (reachable, from a real 200 echo).
    let ops = exec.recovered_operations().to_vec();
    assert!(!ops.is_empty(), "the executor recovered ≥1 op from live realization");

    // Fold into the detect-engine surface + frontier.
    let mut rest: Vec<RestOperation> = Vec::new();
    let seeds = fold_ops_into_surface(&ops, &mut rest);

    let folded = rest
        .iter()
        .find(|r| r.method == "GET" && r.path == "/users")
        .expect("the discovered GET /users op appears in the detect-engine surface (rest_operations)");
    assert!(folded.reachable, "the folded op is reachable (live-observed)");
    assert!(!folded.mutating, "a GET op is non-mutating (read-safe)");
    assert!(
        seeds.iter().any(|u| u.contains("/users")),
        "the discovered concrete-GET endpoint folds into the frontier seeds: {seeds:?}"
    );
}

/// The same path confirmed on two hosts is two operations with two addresses; a base path in the
/// server still counts as part of the path.
#[test]
fn fold_keeps_the_same_path_of_two_hosts_apart() {
    let op = |endpoint: &str| RecoveredOperation {
        adapter: "openapi".into(),
        id: format!("GET {endpoint}"),
        method: "GET".into(),
        endpoint: endpoint.into(),
        reachable: true,
        ..Default::default()
    };
    let mut rest = Vec::new();
    let urls = fold_ops_into_surface(&[op("http://a.example/admin"), op("http://b.example/admin"), op("http://a.example/admin")], &mut rest);
    assert_eq!(urls, ["http://a.example/admin", "http://b.example/admin"]);
    assert_eq!(rest.len(), 2);

    rest[0].server = "http://a.example/api".into();
    rest[0].path = "/admin".into();
    fold_ops_into_surface(&[op("http://a.example/api/admin")], &mut rest);
    assert_eq!(rest.len(), 2, "a guess at a described address is not added: {rest:?}");
}
