//! Phase-17 make-or-break VALUE GATE + mini dependency-tracking (nodt) ablation, plus the
//! coordinator determinism regression, over a deterministic in-process fixture (EVO-07, RT:MAJOR-1
//! / MAJOR-6 / MAJOR-10). No external network.
//!
//! Fixture shape — a **dependency-gated** deep state:
//! - `/` seed: a BFS link to `/about` + a `POST /submit` form with an `item` field.
//! - `/about` a plain BFS-reachable page (no new links).
//! - `/submit` reveals a link to `/deep` only when the request carries the filled `item` field
//!   (a fill→submit→reveal dependency) — never reached by BFS link-following.
//! - `/deep` the deep server-side state, reachable ONLY via the evolved fill→submit→reveal.
//!
//! Plain BFS never submits a form, so `/deep` is unreachable without the ESM. `crawl --evo
//! --evo-submit-forms` submits the form, the response reveals `/deep`, the coordinator feeds it back
//! to the frontier, and the crawler fetches it — the surface diff is the quantified value.

mod common;

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use evocrawl::crawl::{CrawlOptions, EvoRunConfig, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::detect::harness::{Harness, Identity};
use evocrawl::evo::{
    DefaultExecutor, Engine, EngineConfig, EvoEgressConfig, Executor, NoReveal, ObservedRevealMap,
    Sequence, SequenceOutcome, WeightedFitness, eliminate_navigating_genes,
};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input};

use common::FixtureServer;

/// Stand up the dependency-gated fixture; returns the running server.
async fn gated_fixture() -> FixtureServer {
    let server = FixtureServer::new().await;

    server.register(
        "/",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body>\
                 <a href=\"/about\">about</a>\
                 <form method=\"post\" action=\"/submit\">\
                 <input name=\"item\" type=\"text\">\
                 </form>\
                 </body></html>"
                    .to_string(),
            )
        }),
    );
    server.register(
        "/about",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body><p>about page</p></body></html>".to_string(),
            )
        }),
    );
    // Dependency gate: the deep link is revealed ONLY when the filled `item` field is submitted.
    server.register(
        "/submit",
        Arc::new(|req: &common::FixtureRequest| {
            let filled = req.body.contains("item=");
            let body = if filled {
                "<html><body><p>created</p><a href=\"/deep\">deep</a></body></html>".to_string()
            } else {
                "<html><body><p>nothing revealed</p></body></html>".to_string()
            };
            (200, "text/html".to_string(), body)
        }),
    );
    server.register(
        "/deep",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body><h1>SECRET DEEP STATE</h1></body></html>".to_string(),
            )
        }),
    );

    server
}

/// A genuine MULTI-STEP dependency fixture (gap-closure for ROADMAP P17 criterion 3).
///
/// Unlike the single-step [`gated_fixture`] (one filled submit surfaces the deep link), the deep
/// state here needs a CHAIN over the SAME endpoint: the first `item`-only submit to `/wizard`
/// reveals a NEW `token` field that did not exist on the page before; only a submit carrying BOTH
/// the original `item` AND the revealed `token` reveals `/deep2`. Reaching `/deep2` therefore
/// requires dependency-ordered mutation to insert the revealed `token` gene AFTER its `submit`
/// trigger, then re-submit both fields — exactly what a single-step fixture cannot exercise.
/// Without dependency tracking the `token` field never enters the gene pool, so the second-step
/// submit is never formed and `/deep2` stays unreachable (unreachable by BFS AND by a blind submit).
async fn multistep_fixture() -> FixtureServer {
    let server = FixtureServer::new().await;

    server.register(
        "/",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body>\
                 <form method=\"post\" action=\"/wizard\">\
                 <input name=\"item\" type=\"text\">\
                 </form>\
                 </body></html>"
                    .to_string(),
            )
        }),
    );
    // Two-step dependency over ONE endpoint: an item-only submit reveals the NEW `token` field;
    // only a submit carrying BOTH `item` AND the revealed `token` reveals /deep2.
    server.register(
        "/wizard",
        Arc::new(|req: &common::FixtureRequest| {
            let has_item = req.body.contains("item=");
            let has_token = req.body.contains("token=");
            let body = if has_item && has_token {
                // Step 2 satisfied (revealed field co-submitted): reveal the deep link.
                "<html><body><p>wizard complete</p><a href=\"/deep2\">deep2</a></body></html>"
                    .to_string()
            } else if has_item {
                // Step 1: reveal the NEW `token` field (a form carrying item + the revealed token).
                "<html><body><p>step 2 unlocked</p>\
                 <form method=\"post\" action=\"/wizard\">\
                 <input name=\"item\" type=\"text\">\
                 <input name=\"token\" type=\"text\">\
                 </form></body></html>"
                    .to_string()
            } else {
                "<html><body><p>nothing revealed</p></body></html>".to_string()
            };
            (200, "text/html".to_string(), body)
        }),
    );
    server.register(
        "/deep2",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body><h1>SECRET MULTI-STEP DEEP STATE</h1></body></html>".to_string(),
            )
        }),
    );

    server
}

/// Deterministic single-worker crawl options (evo `None` unless overridden).
fn base_opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 1, // deterministic BFS completion order
        max_depth: 10,
        max_pages: 100,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 10,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: evocrawl::auth::Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 0,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// A populated evo config: fixed seed, submit-forms permitted.
fn evo_cfg(seed: u64) -> EvoRunConfig {
    EvoRunConfig {
        engine: EngineConfig {
            seed,
            generations: 5,
            ..Default::default()
        },
        egress: EvoEgressConfig {
            submit_forms: true,
            max_requests: 0,
        },
        sidecar_bin: None,
        #[cfg(feature = "discover")]
        undoc_discovery: false,
        #[cfg(feature = "discover")]
        undoc_probe_budget: 0,
    }
}

/// The set of page URLs in a surface.
fn page_set(surface: &AttackSurface) -> BTreeSet<String> {
    surface.pages.iter().map(|p| p.url.clone()).collect()
}

// ── The value gate ────────────────────────────────────────────────────────────

#[tokio::test]
async fn value_gate_evo_reaches_dependency_gated_state_bfs_does_not() {
    let server = gated_fixture().await;
    let base = server.base_url();

    // BFS baseline — no evo.
    let bfs = crawl(&base, base_opts()).await.unwrap();
    let bfs_surface = AttackSurface::from_report(&bfs);
    let bfs_pages = page_set(&bfs_surface);

    // Evo run — fill→submit→reveal enabled.
    let mut evo_opts = base_opts();
    evo_opts.evo = Some(evo_cfg(42));
    let evo = crawl(&base, evo_opts).await.unwrap();
    let evo_surface = AttackSurface::from_report(&evo);
    let evo_pages = page_set(&evo_surface);

    // The surface diff: pages evo reached that BFS did not.
    let evo_only: Vec<String> = evo_pages.difference(&bfs_pages).cloned().collect();

    // Sanity: BFS reached the seed + /about but NOT the gated deep state.
    assert!(
        bfs_pages.iter().any(|u| u.ends_with("/about")),
        "BFS reaches /about"
    );
    assert!(
        !bfs_pages.iter().any(|u| u.ends_with("/deep")),
        "BFS must NOT reach the dependency-gated /deep: {bfs_pages:?}"
    );

    // VALUE GATE: the evo-only reached set is non-empty AND includes the dependency-gated state.
    assert!(
        !evo_only.is_empty(),
        "value gate: evo must reach state BFS does not; evo_only was empty"
    );
    assert!(
        evo_only.iter().any(|u| u.ends_with("/deep")),
        "value gate: evo-only set must include the dependency-gated /deep; evo_only={evo_only:?}"
    );

    // The frozen enriched surface carries the additive evo provenance (EVO-08a).
    assert!(
        !evo_surface.evo.is_empty(),
        "evo surface must carry additive provenance"
    );
    // Provenance names the deep endpoint the ESM surfaced.
    assert!(
        evo_surface
            .evo
            .discovered_endpoints
            .iter()
            .any(|e| e.url.ends_with("/deep")),
        "evo provenance records the surfaced /deep endpoint"
    );

    eprintln!("VALUE GATE evo-only pages: {evo_only:?}");
}

// ── Coordinator determinism (RT:MAJOR-6) ────────────────────────────────────────

#[tokio::test]
async fn coordinator_determinism_fixed_seed_byte_identical() {
    let server = gated_fixture().await;
    let base = server.base_url();

    let run = || async {
        let mut opts = base_opts();
        opts.evo = Some(evo_cfg(7));
        let mut report = crawl(&base, opts).await.unwrap();
        // EVO-03 determinism covers the reproducible STATE, not wall-clock observation
        // metadata. `first_seen`/`last_confirmed` are documented "NOT part of the digest"
        // (src/revision.rs): they're unix-second stamps read from `SystemTime::now()` at crawl
        // start, so two back-to-back runs that straddle a wall-clock second differ by 1 (a
        // latent flake since phase-28/v6.0 — exposed by running the test in a loop). The
        // `revision_id` digest IS byte-identical across runs; redacting the volatile metadata
        // makes the byte-identity assertion compare the deterministic surface, not observation
        // time. (Production keeps the real timestamps — operators need real observation time.)
        report.target_revision.first_seen = 0;
        report.target_revision.last_confirmed = 0;
        // Frontier pop order == fetch order == report.fetched URL sequence.
        let order: Vec<String> = report.fetched.iter().map(|p| p.url.clone()).collect();
        let surface = AttackSurface::from_report(&report);
        let json = surface.to_json_pretty().unwrap();
        (order, json)
    };

    let (order_a, json_a) = run().await;
    let (order_b, json_b) = run().await;

    assert_eq!(
        order_a, order_b,
        "frontier/fetch order must be byte-identical across runs"
    );
    assert_eq!(
        json_a, json_b,
        "enriched surface must be byte-identical across runs"
    );
    // The determinism run also reached the deep state (the run is non-trivial).
    assert!(
        order_a.iter().any(|u| u.ends_with("/deep")),
        "evo reached /deep: {order_a:?}"
    );
}

// ── Mini dependency-tracking (nodt) ablation (RT:MAJOR-10) ───────────────────────

/// A DEP-BLIND wrapper: delegates evaluation to an inner [`DefaultExecutor`] but reports NO observed
/// reveal map, so [`Engine::run`] falls back to the passed reveal map (dependency tracking OFF).
struct DepBlind(DefaultExecutor);

impl Executor for DepBlind {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        self.0.evaluate(seq)
    }
    // Dependency tracking OFF: never surface the accumulated reveal map.
    fn observed_reveal(&self) -> Option<ObservedRevealMap> {
        None
    }
}

/// Build a fresh allow-destructive harness over the fixture origin.
fn evo_harness(base: &str) -> Arc<Harness> {
    let seed = url::Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let cfg = EvoEgressConfig {
        submit_forms: true,
        max_requests: 0,
    }
    .to_scan_config(scope, default_blocklist(), HostRateLimiter::new(0));
    Arc::new(Harness {
        config: Arc::new(cfg),
        identity: Arc::new(Identity::anonymous().unwrap()),
    })
}

fn seed_form(base: &str) -> Form {
    Form {
        method: "POST".to_string(),
        action: format!("{base}/submit").into(),
        inputs: vec![Input {
            name: "item".to_string(),
            kind: "text".to_string(),
            value: None,
            placeholder: None,
        }],
        enctype: None,
    }
}

/// Run the ESM once and return the count of distinct discovered deep URLs it surfaced.
async fn esm_reached_deep(base: &str, dep_tracking: bool) -> usize {
    let engine_cfg = EngineConfig {
        seed: 42,
        generations: 5,
        ..Default::default()
    };
    let fitness = WeightedFitness::new(engine_cfg.weights);
    let mut engine = Engine::new(engine_cfg);

    if dep_tracking {
        let mut exec = DefaultExecutor::new(evo_harness(base), vec![seed_form(base)]);
        let pool = exec.gene_pool(&[]);
        let log = engine.run(&pool, &mut exec, &fitness, &NoReveal).await;
        let seqs: Vec<Sequence> = log
            .final_population
            .iter()
            .map(|s| s.item.clone())
            .collect();
        let _ = eliminate_navigating_genes(&pool, &seqs, exec.nav_observations());
        exec.discovered_urls()
            .iter()
            .filter(|u| u.ends_with("/deep"))
            .count()
    } else {
        let mut wrapped = DepBlind(DefaultExecutor::new(
            evo_harness(base),
            vec![seed_form(base)],
        ));
        let pool = wrapped.0.gene_pool(&[]);
        let _ = engine.run(&pool, &mut wrapped, &fitness, &NoReveal).await;
        wrapped
            .0
            .discovered_urls()
            .iter()
            .filter(|u| u.ends_with("/deep"))
            .count()
    }
}

#[tokio::test]
async fn nodt_ablation_reports_on_vs_off_delta() {
    let server = gated_fixture().await;
    let base = server.base_url();

    let on = esm_reached_deep(&base, true).await;
    let off = esm_reached_deep(&base, false).await;

    // Emit the numbers (honest signal, recorded even when ON == OFF). On this single-step
    // dependency the reveal-map loop earns little — the deep link is revealed by the first filled
    // submit regardless of tracking — so ON≈OFF is an EXPECTED, honest result routed UP (the
    // default reveal-map's fidelity is recovered by the P19 sidecar, per RT:MAJOR-10).
    eprintln!(
        "NODT ABLATION: dep-tracking ON reached-deep={on}, OFF reached-deep={off}, delta={}",
        on as i64 - off as i64
    );

    // Both configurations must still reach the deep state at least once (the ESM works either way).
    assert!(on >= 1, "dep-tracking ON must reach the deep state");
    assert!(
        off >= 1,
        "dep-tracking OFF must still reach the deep state (single-step reveal)"
    );
}

// ── Multi-step dependency nodt ablation (ROADMAP P17 criterion 3 gap-closure) ─────

/// The step-1 seed form for the multi-step wizard: `POST /wizard` with only the `item` field
/// (the `token` field does not exist until the first submit reveals it).
fn wizard_form(base: &str) -> Form {
    Form {
        method: "POST".to_string(),
        action: format!("{base}/wizard").into(),
        inputs: vec![Input {
            name: "item".to_string(),
            kind: "text".to_string(),
            value: None,
            placeholder: None,
        }],
        enctype: None,
    }
}

/// Run the ESM once over the MULTI-STEP wizard form and return the count of distinct discovered
/// `/deep2` URLs it surfaced — the deep state reachable ONLY via the reveal-ordered two-step chain.
async fn esm_reached_deep2(base: &str, dep_tracking: bool) -> usize {
    let engine_cfg = EngineConfig {
        seed: 42,
        generations: 5,
        ..Default::default()
    };
    let fitness = WeightedFitness::new(engine_cfg.weights);
    let mut engine = Engine::new(engine_cfg);

    if dep_tracking {
        let mut exec = DefaultExecutor::new(evo_harness(base), vec![wizard_form(base)]);
        let pool = exec.gene_pool(&[]);
        let log = engine.run(&pool, &mut exec, &fitness, &NoReveal).await;
        let seqs: Vec<Sequence> = log
            .final_population
            .iter()
            .map(|s| s.item.clone())
            .collect();
        let _ = eliminate_navigating_genes(&pool, &seqs, exec.nav_observations());
        exec.discovered_urls()
            .iter()
            .filter(|u| u.ends_with("/deep2"))
            .count()
    } else {
        let mut wrapped = DepBlind(DefaultExecutor::new(
            evo_harness(base),
            vec![wizard_form(base)],
        ));
        let pool = wrapped.0.gene_pool(&[]);
        let _ = engine.run(&pool, &mut wrapped, &fitness, &NoReveal).await;
        wrapped
            .0
            .discovered_urls()
            .iter()
            .filter(|u| u.ends_with("/deep2"))
            .count()
    }
}

#[tokio::test]
async fn nodt_multistep_ablation_reports_on_vs_off_delta() {
    let server = multistep_fixture().await;
    let base = server.base_url();

    // Equal seed/generation budget for both arms (fixed seed 42, 5 generations).
    let on = esm_reached_deep2(&base, true).await;
    let off = esm_reached_deep2(&base, false).await;

    // Emit the REAL numbers (recorded, never silently passed). On a genuine MULTI-STEP form the
    // deep state needs dependency-ordered mutation to inject the revealed `token` gene after its
    // submit trigger and re-submit BOTH fields; with dependency tracking OFF the `token` field
    // never enters the gene pool, so the second-step submit is never formed and /deep2 stays
    // unreachable within the same budget — this is where dep-tracking earns its keep.
    eprintln!(
        "NODT MULTISTEP: ON reached-deep={on} OFF reached-deep={off} delta={}",
        on as i64 - off as i64
    );

    // Record the numbers: dependency tracking reaches the multi-step deep state where the
    // dep-blind arm structurally cannot (delta > 0 validates dep-tracking on the default path).
    assert!(
        on >= 1,
        "dep-tracking ON must reach the multi-step deep state /deep2 via the reveal-ordered chain"
    );
    assert!(
        off < on,
        "multi-step: dependency tracking must earn its keep — ON ({on}) must exceed dep-blind OFF ({off})"
    );
}

// ── detect consumes the enriched surface byte-for-byte unchanged (EVO-08a) ───────

#[tokio::test]
async fn candidate_extractor_ignores_evo_provenance() {
    use evocrawl::crawl::StopReason;
    use evocrawl::detect::candidate::CandidateExtractor;
    use evocrawl::report::{EvoProvenance, PageEntry, RevealEdge};
    use evocrawl::surface::{DiscoveredEndpoint, PageForm};

    // A surface with a page (query param) + a form field → real candidates.
    let mut surface = AttackSurface {
        seed: "http://ex.com/".to_string(),
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        asyncapi_channels: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_findings: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Default::default(),
        #[cfg(feature = "secretscan")]
        secret_scanned_bodies: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_scripts: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_incomplete: false,
        stopped_reason: StopReason::Completed,
        pages: vec![PageEntry {
            url: "http://ex.com/item?id=1".to_string(),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        }],
        forms: vec![PageForm {
            url: "http://ex.com/".into(),
            form: seed_form("http://ex.com"),
        }],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: EvoProvenance::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    };

    // Candidates from the plain (evo-empty) surface.
    let before: Vec<(String, String, String)> = CandidateExtractor::extract(&surface)
        .iter()
        .map(|c| (c.method.clone(), c.url.clone(), c.locus.key()))
        .collect();
    assert!(!before.is_empty(), "the surface must yield candidates");

    // Attach ADDITIVE evo provenance — detect must consume the surface UNCHANGED.
    surface.evo = EvoProvenance {
        #[cfg(feature = "discover")]
        api: Default::default(),
        discovered_forms: vec![PageForm {
            url: "http://ex.com/deep".into(),
            form: seed_form("http://ex.com/deep"),
        }],
        discovered_endpoints: vec![DiscoveredEndpoint {
            url: "http://ex.com/deep".to_string(),
            method: "GET".to_string(),
            source: "evo:reveal".to_string(),
        }],
        reveal_edges: vec![RevealEdge {
            trigger: "submit#0".to_string(),
            revealed: vec!["item".to_string()],
        }],
        execution_xss: Vec::new(),
        taint_flows: Vec::new(),
        dom_capabilities: Vec::new(),
    };
    let after: Vec<(String, String, String)> = CandidateExtractor::extract(&surface)
        .iter()
        .map(|c| (c.method.clone(), c.url.clone(), c.locus.key()))
        .collect();

    assert_eq!(
        before, after,
        "evo provenance must NOT change extracted candidates"
    );
}

// ── xss:execution surfaced end-to-end via the stub sidecar (P20, EVO-10) ─────────

/// Path to a committed test fixture.
fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A DETERMINISTIC end-to-end proof that the sidecar's execution-confirmed XSS surfaces into the
/// report/finding fidelity as `xss: execution` — driven by the committed STUB sidecar (NOT Chrome),
/// so it runs in the default `cargo test` gate. `stub_response.json` reports `xss_execution: true`;
/// `crawl --evo --sidecar=<stub> → scan` must therefore label the run `execution`, while the DEFAULT
/// no-browser path over the same fixture stays `structural`. This is the report-layer plumbing added
/// in P20 (detectors untouched); the REAL-Chrome confirmation is the out-of-band `sidecar_exec_xss`.
#[tokio::test]
async fn xss_execution_surfaces_end_to_end_via_stub_sidecar() {
    use evocrawl::report::SignalFidelity;

    let server = gated_fixture().await;
    let base = server.base_url();

    let stub = fixture_path("stub_sidecar.sh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(&stub).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&stub, perm).unwrap();
    }

    // DEFAULT no-browser evo path: the fidelity floor is `structural`.
    let mut default_opts = base_opts();
    default_opts.evo = Some(evo_cfg(42));
    let default_run = crawl(&base, default_opts).await.unwrap();
    let default_surface = AttackSurface::from_report(&default_run);
    let default_fid = default_surface
        .evo_fidelity
        .expect("evo run has a fidelity self-label");
    assert_eq!(
        default_fid.xss,
        SignalFidelity::Structural,
        "DEFAULT no-browser path must stay structural"
    );
    assert!(
        default_surface.evo.execution_xss.is_empty(),
        "DEFAULT path never produces execution-confirmed XSS"
    );

    // Sidecar path via the stub (canned xss_execution=true): fidelity promotes to `execution`.
    let mut sidecar_cfg = evo_cfg(42);
    sidecar_cfg.sidecar_bin = Some(stub.to_str().unwrap().to_string());
    let mut sidecar_opts = base_opts();
    sidecar_opts.evo = Some(sidecar_cfg);
    let sidecar_run = crawl(&base, sidecar_opts).await.unwrap();
    let sidecar_surface = AttackSurface::from_report(&sidecar_run);

    assert!(
        !sidecar_surface.evo.execution_xss.is_empty(),
        "sidecar path must record the stub's execution-confirmed XSS"
    );
    let sidecar_fid = sidecar_surface
        .evo_fidelity
        .expect("sidecar evo run has a fidelity self-label");
    assert_eq!(
        sidecar_fid.xss,
        SignalFidelity::Execution,
        "sidecar-confirmed execution must promote the run fidelity to `execution`"
    );

    // The scan layer flattens the surface, so the ScanReport carries the same execution label
    // (an empty registry suffices — the run-level fidelity rides the surface unchanged).
    use evocrawl::detect::DetectorRegistry;
    use evocrawl::detect::harness::ScanConfig;
    let scope = Scope::new(&url::Url::parse(&base).unwrap(), &[], &[], &[]);
    let scan_config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: default_blocklist(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(std::sync::atomic::AtomicUsize::new(10)),
        budget_max: 10,
    });
    let scan = evocrawl::detect::run_scan(
        sidecar_surface.clone(),
        DetectorRegistry::new(),
        scan_config,
        Arc::new(evocrawl::detect::harness::Identity::anonymous().unwrap()),
    )
    .await
    .unwrap();
    let scan_fid = scan
        .surface
        .evo_fidelity
        .expect("scan surface carries the evo fidelity block");
    assert_eq!(
        scan_fid.xss,
        SignalFidelity::Execution,
        "crawl --evo --sidecar → scan surfaces xss: execution end-to-end"
    );

    eprintln!(
        "XSS:EXECUTION E2E — default xss={:?}, sidecar xss={:?}, execution_xss records={}",
        default_fid.xss,
        scan_fid.xss,
        sidecar_surface.evo.execution_xss.len()
    );
}

// ── Full EvoCrawl-nodt ablation as a release metric (BUILD-07, RT:MAJOR-7/10) ─────

/// The FULL dependency-tracking (nodt) ablation reported as a RELEASE METRIC, extending P17's mini
/// ablation. It runs both the single-step and the multi-step dependency fixtures ON (dep-tracking)
/// vs OFF (dep-blind), records the ON/OFF/delta for each, and — critically — asserts REPEATABILITY:
/// because the fixtures are STATELESS (each handler is a pure function of the request body — the
/// "canned/recorded responses" arm of RT:MAJOR-7) and the GA is fixed-seeded, a second run of every
/// arm yields byte-identical counts. The multi-step delta > 0 is where dep-tracking earns its keep.
#[tokio::test]
async fn full_nodt_ablation_release_metric_is_repeatable() {
    // Single-step fixture: the deep link is revealed by the first filled submit regardless of the
    // reveal-map loop, so ON ≈ OFF (an honest, expected null result — recorded, not hidden).
    let single = gated_fixture().await;
    let single_base = single.base_url();
    let single_on_1 = esm_reached_deep(&single_base, true).await;
    let single_on_2 = esm_reached_deep(&single_base, true).await;
    let single_off_1 = esm_reached_deep(&single_base, false).await;
    let single_off_2 = esm_reached_deep(&single_base, false).await;

    // Multi-step fixture: /deep2 needs dependency-ordered mutation to inject the revealed `token`
    // gene after its submit trigger — dep-blind OFF structurally cannot form the second-step submit.
    let multi = multistep_fixture().await;
    let multi_base = multi.base_url();
    let multi_on_1 = esm_reached_deep2(&multi_base, true).await;
    let multi_on_2 = esm_reached_deep2(&multi_base, true).await;
    let multi_off_1 = esm_reached_deep2(&multi_base, false).await;
    let multi_off_2 = esm_reached_deep2(&multi_base, false).await;

    // REPEATABILITY (RT:MAJOR-7): the stateless fixtures + fixed seed make every arm byte-identical.
    assert_eq!(
        single_on_1, single_on_2,
        "single-step ON arm must be repeatable"
    );
    assert_eq!(
        single_off_1, single_off_2,
        "single-step OFF arm must be repeatable"
    );
    assert_eq!(
        multi_on_1, multi_on_2,
        "multi-step ON arm must be repeatable"
    );
    assert_eq!(
        multi_off_1, multi_off_2,
        "multi-step OFF arm must be repeatable"
    );

    let single_delta = single_on_1 as i64 - single_off_1 as i64;
    let multi_delta = multi_on_1 as i64 - multi_off_1 as i64;

    eprintln!(
        "FULL NODT ABLATION (release metric):\n\
         \tsingle-step: ON={single_on_1} OFF={single_off_1} delta={single_delta} (repeat ON={single_on_2} OFF={single_off_2})\n\
         \tmulti-step : ON={multi_on_1} OFF={multi_off_1} delta={multi_delta} (repeat ON={multi_on_2} OFF={multi_off_2})"
    );

    // The release claim: dependency tracking demonstrably earns its keep on the multi-step fixture
    // (ON reaches the reveal-ordered deep state the dep-blind arm cannot), reproducibly.
    assert!(multi_on_1 >= 1, "dep-tracking ON must reach /deep2");
    assert!(
        multi_delta >= 1,
        "the full ablation's headline metric: multi-step delta must be >= 1 (dep-tracking value)"
    );
}
