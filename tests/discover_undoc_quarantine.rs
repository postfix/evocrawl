//! v19.0 Phase 107 — the ✎RT-B1 QUARANTINE proof (load-bearing).
//!
//! Net-free, over the `tests/common` raw-tokio [`FixtureServer`] with the PRODUCTION
//! [`OpenApiAdapter`] + the real metered GET door (`replay_as_metered`) — NOT a stub. Proves the
//! P107 foundation invariants:
//!
//!   - **QUARANTINE (criterion 3):** a REALIZED guessed probe (sent, reserved budget spent) against a
//!     blanket-echo / soft-404 fixture yields ZERO `calibrated_ops` AND ZERO surface promotion
//!     (`recovered_operations()` empty), even though the fixture echoes everything. The executor's
//!     `realize_invokes` quarantine guard (`gene_is_guessed`) isolates guessed genes from the shipped
//!     `canary_echo`→`calibrated_ops`→`recovered_ops_detail` chain; all confirm-crediting is deferred
//!     to the P108/P109 oracles.
//!   - **DISCRIMINATING CONTROL:** a NON-guessed `esm` canary gene against the SAME blanket-echo
//!     fixture DOES credit `calibrated_ops` — proving the fixture genuinely echoes and the quarantine
//!     (not a dead fixture) is what suppresses the guessed credit (non-vacuous).
//!   - **NON-CANARY BINDINGS + CAP + DETERMINISM:** `seed_undoc_op_genes` mints only guessed genes,
//!     each carrying NON-canary bindings (no `esm<digit>` token) so `canary_echo` structurally cannot
//!     fire; capped at `C`; byte-identical across calls at fixed input.
//!   - **PROVENANCE CARRIER:** `DiscoveryProvenance::Guessed` round-trips; `GUESSED_EVIDENCE_TAG` is
//!     the reserved evidence-string carrier (✎RT-M3).

#![cfg(feature = "discover")]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, GUESSED_EVIDENCE_TAG, Gene,
    Sequence, gene_is_guessed, seed_undoc_op_genes,
};
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::protocol::{DiscoveryProvenance, RecoveredOperation};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

mod common;
use common::FixtureServer;

// ── net-free fixture substrate ──────────────────────────────────────────────────

/// Register a BLANKET-ECHO / soft-404 handler at `path`: 200 for any request, reflecting the path +
/// query + the `_disc` param into the body — the exact hazard the quarantine must survive (a target
/// that 200s + echoes every guess would false-confirm any candidate absent the quarantine).
fn register_blanket_echo(server: &FixtureServer, path: &str) {
    let echo = |req: &common::FixtureRequest| {
        let disc = common::query_param(&req.query, "_disc").unwrap_or_default();
        (
            200u16,
            "text/plain".to_string(),
            format!("ok path={} q={} _disc={disc} echo-everything", req.path, req.query),
        )
    };
    server.register(path, Arc::new(echo));
    // v19.0 P108: a TRUE soft-404-everything — the catch-all fallback 200+echoes EVERY path, so the
    // P108 oracle's random calibration-miss probes ALSO 200+echo ⇒ the candidate does NOT differ from
    // the miss baseline ⇒ Unconfirmed ⇒ the quarantine STILL yields zero credit (the fixture is the
    // soft-404 negative control it documents, not a single distinct 200-vs-404 route).
    server.register_fallback(Arc::new(echo));
}

/// A `Harness` scoped to `base` (same-origin allowed) with an observable detect budget.
fn harness_for(base: &str, detect_budget: usize) -> Harness {
    let seed = url::Url::parse(base).unwrap();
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

/// A known openapi op pointing at `{base}/api` — the base `seed_undoc_op_genes` mutates.
fn openapi_known_op(base: &str) -> RecoveredOperation {
    RecoveredOperation {
        adapter: "openapi".to_string(),
        id: format!("GET {base}/api"),
        method: "GET".to_string(),
        endpoint: format!("{base}/api"),
        ..Default::default()
    }
}

/// Whether `s` carries a `ValueGen`/`UploadGen` canary marker (`esm<digit>`) — the exact
/// `is_canary_marker` shape `canary_echo` keys on. A guessed binding VALUE must never carry one.
fn has_canary_marker(s: &str) -> bool {
    let b = s.as_bytes();
    s.match_indices("esm")
        .any(|(i, _)| b.get(i + 3).is_some_and(u8::is_ascii_digit))
}

// ══ QUARANTINE — the load-bearing proof (criterion 3) ════════════════════════════

#[tokio::test]
async fn guessed_probe_yields_zero_calibrated_and_zero_surface() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // Blanket-echo the first path-mutation candidate the corpus mints (`admin` is first in
    // `undoc_rest_wordlist`) ⇒ `GET {base}/api/admin` gets a 200 + full echo. The remaining guessed
    // probes hit the fixture's default 404 — all are quarantined regardless.
    register_blanket_echo(&server, "/api/admin");

    let genes = seed_undoc_op_genes(&[openapi_known_op(&base)], 8);
    assert!(!genes.is_empty(), "seed_undoc_op_genes must mint guessed candidates");
    assert!(
        genes.iter().all(gene_is_guessed),
        "every minted candidate is marked guessed"
    );

    let harness = Arc::new(harness_for(&base, 1000));
    let detect_before = harness.config.budget.load(std::sync::atomic::Ordering::Acquire);
    let reserved = DiscoveryBudget::new(50);
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let out = exec.evaluate(&Sequence::new(genes)).await;

    // QUARANTINE: no confirm/reward-path contribution, even though the fixture blanket-echoes.
    assert_eq!(
        out.calibrated_ops, 0,
        "a guessed probe must NOT credit calibrated_ops (✎RT-B1); got {}",
        out.calibrated_ops
    );
    assert_eq!(
        out.recovered_ops, 0,
        "a guessed probe must NOT be promoted as recovered surface; got {}",
        out.recovered_ops
    );
    assert!(
        exec.recovered_operations().is_empty(),
        "a guessed probe must NOT enter recovered_ops_detail (no surface promotion)"
    );
    // The guessed probes WERE realized (sent) — the quarantine isolates a REALIZED probe, not an
    // un-sent one. The reserved partition was spent; the shared detect budget was UNTOUCHED.
    assert!(
        reserved.remaining() < 50,
        "guessed probes were realized (sent) — the reserved partition was spent"
    );
    assert_eq!(
        harness.config.budget.load(std::sync::atomic::Ordering::Acquire),
        detect_before,
        "the shared detect budget is UNTOUCHED by guessed discovery probing"
    );
}

#[tokio::test]
async fn discriminating_control_non_guessed_canary_does_calibrate() {
    // Against the SAME blanket-echo fixture, a NON-guessed `esm` canary gene DOES calibrate —
    // proving the fixture genuinely echoes and the quarantine (not a dead fixture) is what
    // suppresses the guessed credit (the negative control is not vacuous).
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_blanket_echo(&server, "/api/admin");

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(50);
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    // A non-guessed Invoke gene (no GUESSED_BINDING_KEY) carrying an `esm7` canary the fixture echoes.
    let gene = Gene::new(
        ElementRef::new(format!("op:openapi:GET {base}/api/admin")),
        Action::Invoke,
        Some("{\"_disc\":\"esm7\"}".to_string()),
    );
    assert!(!gene_is_guessed(&gene), "the control gene is NOT guessed");

    let out = exec.evaluate(&Sequence::new(vec![gene])).await;
    assert!(
        out.calibrated_ops > 0,
        "a NON-guessed canary gene DOES calibrate on the echoing fixture (control is not vacuous): got {}",
        out.calibrated_ops
    );
}

// ══ NON-CANARY BINDINGS + CAP + DETERMINISM (criteria 3, 6) ══════════════════════

#[test]
fn seed_undoc_is_guessed_noncanary_capped_and_deterministic() {
    let known = openapi_known_op("http://127.0.0.1:9");
    let a = seed_undoc_op_genes(std::slice::from_ref(&known), 8);
    let b = seed_undoc_op_genes(&[known], 8);

    assert!(!a.is_empty());
    assert!(a.len() <= 8, "the candidate cap C bounds minting: got {}", a.len());
    assert_eq!(a, b, "minting is deterministic (fixed-order corpus) at fixed input");

    for g in &a {
        assert!(gene_is_guessed(g), "every minted gene is guessed");
        assert_eq!(g.action, Action::Invoke, "guessed candidates are Action::Invoke genes");
        let value = g.value.as_deref().unwrap_or("");
        assert!(
            !has_canary_marker(value),
            "a guessed binding must carry NON-canary values (no esm<digit>) so canary_echo cannot fire: {value:?}"
        );
    }
}

#[test]
fn cap_zero_uses_default_and_bounds_large_input() {
    // Many known ops × the corpus would explode combinatorially; the cap bounds the mint.
    let ops: Vec<RecoveredOperation> = (0..50)
        .map(|i| openapi_known_op(&format!("http://127.0.0.1:9/r{i}")))
        .collect();
    let genes = seed_undoc_op_genes(&ops, 0); // 0 ⇒ DEFAULT_UNDOC_CANDIDATE_CAP (64)
    assert!(
        genes.len() <= evocrawl::evo::DEFAULT_UNDOC_CANDIDATE_CAP,
        "cap=0 uses the default cap; got {} > {}",
        genes.len(),
        evocrawl::evo::DEFAULT_UNDOC_CANDIDATE_CAP
    );
    assert!(genes.iter().all(gene_is_guessed));
}

// ══ PROVENANCE CARRIER (criterion 4) ═════════════════════════════════════════════

#[test]
fn guessed_provenance_value_roundtrips_and_tag_is_reserved() {
    let json = serde_json::to_string(&DiscoveryProvenance::Guessed).unwrap();
    let back: DiscoveryProvenance = serde_json::from_str(&json).unwrap();
    assert_eq!(back, DiscoveryProvenance::Guessed, "the Guessed provenance value round-trips");
    assert_eq!(
        GUESSED_EVIDENCE_TAG, "guessed",
        "the reserved RestOperation.provenance evidence-string carrier (✎RT-M3)"
    );
}
