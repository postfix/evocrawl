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
    assert!(bfs_pages.iter().any(|u| u.ends_with("/about")), "BFS reaches /about");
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
        let report = crawl(&base, opts).await.unwrap();
        // Frontier pop order == fetch order == report.fetched URL sequence.
        let order: Vec<String> = report.fetched.iter().map(|p| p.url.clone()).collect();
        let surface = AttackSurface::from_report(&report);
        let json = surface.to_json_pretty().unwrap();
        (order, json)
    };

    let (order_a, json_a) = run().await;
    let (order_b, json_b) = run().await;

    assert_eq!(order_a, order_b, "frontier/fetch order must be byte-identical across runs");
    assert_eq!(json_a, json_b, "enriched surface must be byte-identical across runs");
    // The determinism run also reached the deep state (the run is non-trivial).
    assert!(order_a.iter().any(|u| u.ends_with("/deep")), "evo reached /deep: {order_a:?}");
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
        action: format!("{base}/submit"),
        inputs: vec![Input {
            name: "item".to_string(),
            kind: "text".to_string(),
            value: None,
            placeholder: None,
        }],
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
        let seqs: Vec<Sequence> = log.final_population.iter().map(|s| s.item.clone()).collect();
        let _ = eliminate_navigating_genes(&pool, &seqs, exec.nav_observations());
        exec.discovered_urls()
            .iter()
            .filter(|u| u.ends_with("/deep"))
            .count()
    } else {
        let mut wrapped = DepBlind(DefaultExecutor::new(evo_harness(base), vec![seed_form(base)]));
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
    eprintln!("NODT ABLATION: dep-tracking ON reached-deep={on}, OFF reached-deep={off}, delta={}", on as i64 - off as i64);

    // Both configurations must still reach the deep state at least once (the ESM works either way).
    assert!(on >= 1, "dep-tracking ON must reach the deep state");
    assert!(off >= 1, "dep-tracking OFF must still reach the deep state (single-step reveal)");
}

// ── Multi-step dependency nodt ablation (ROADMAP P17 criterion 3 gap-closure) ─────

/// The step-1 seed form for the multi-step wizard: `POST /wizard` with only the `item` field
/// (the `token` field does not exist until the first submit reveals it).
fn wizard_form(base: &str) -> Form {
    Form {
        method: "POST".to_string(),
        action: format!("{base}/wizard"),
        inputs: vec![Input {
            name: "item".to_string(),
            kind: "text".to_string(),
            value: None,
            placeholder: None,
        }],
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
        let seqs: Vec<Sequence> = log.final_population.iter().map(|s| s.item.clone()).collect();
        let _ = eliminate_navigating_genes(&pool, &seqs, exec.nav_observations());
        exec.discovered_urls()
            .iter()
            .filter(|u| u.ends_with("/deep2"))
            .count()
    } else {
        let mut wrapped =
            DepBlind(DefaultExecutor::new(evo_harness(base), vec![wizard_form(base)]));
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
        stopped_reason: StopReason::Completed,
        pages: vec![PageEntry {
            url: "http://ex.com/item?id=1".to_string(),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        }],
        forms: vec![PageForm {
            url: "http://ex.com/".to_string(),
            form: seed_form("http://ex.com"),
        }],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: EvoProvenance::default(),
        evo_fidelity: None,
    };

    // Candidates from the plain (evo-empty) surface.
    let before: Vec<(String, String, String)> = CandidateExtractor::extract(&surface)
        .iter()
        .map(|c| (c.method.clone(), c.url.clone(), c.locus.key()))
        .collect();
    assert!(!before.is_empty(), "the surface must yield candidates");

    // Attach ADDITIVE evo provenance — detect must consume the surface UNCHANGED.
    surface.evo = EvoProvenance {
        discovered_forms: vec![PageForm {
            url: "http://ex.com/deep".to_string(),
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
    };
    let after: Vec<(String, String, String)> = CandidateExtractor::extract(&surface)
        .iter()
        .map(|c| (c.method.clone(), c.url.clone(), c.locus.key()))
        .collect();

    assert_eq!(before, after, "evo provenance must NOT change extracted candidates");
}
