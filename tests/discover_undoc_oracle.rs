//! v19.0 Phase 108 — the REST Confirmed-witness oracle (calibrated differential) + its IN-PHASE
//! discriminating controls (✎RT-M1, UNDOC-03).
//!
//! Net-free, over the `tests/common` raw-tokio [`FixtureServer`] with the PRODUCTION
//! [`OpenApiAdapter`] registered + the real reserved metered door — NOT a stub. Proves:
//!
//!   - **PAIRED POSITIVE (criterion 4):** a real undocumented OP (a distinct 200-vs-404 route), a
//!     real undocumented PARAM (a single-key reflecting endpoint), and a real undocumented METHOD (a
//!     405 route) each reach `Confirmed` — the P107 quarantine LIFTS: `calibrated_ops > 0` AND the
//!     confirmed op folds into `recovered_operations()` tagged `DiscoveryProvenance::Guessed` +
//!     `GUESSED_EVIDENCE_TAG`.
//!   - **FIRING NEGATIVES (criterion 4):** soft-404-everything, WAF/rate-limit-constant-200, and
//!     blanket-echo (all-keys) each yield `Unconfirmed` ⇒ zero credit, zero surface — so the negative
//!     control provably DISCRIMINATES.
//!   - **DISCRIMINATION:** an always-`Unconfirmed` verdict FAILS the positive fixture's inputs while
//!     the real `op_differential_confirmed` confirms them (a broken/always-off oracle would fail the
//!     positive — the control is not vacuous).
//!
//! `status != 404` is NEVER the witness (a distinct 200-vs-404 differs on the CALIBRATED baseline;
//! a soft-404 that 200s everything does NOT). Read-safe: every probe is a GET on the reserved
//! `DiscoveryBudget`; the shared detect budget is untouched.

#![cfg(feature = "discover")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, GUESSED_BINDING_KEY,
    GUESSED_EVIDENCE_TAG, GUESSED_METHOD_KEY, Gene, MissProfile, Sequence, miss_profile,
    op_differential_confirmed, response_fingerprint,
};
use evocrawl::protocol::DiscoveryProvenance;
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

mod common;
use common::{FixtureRequest, FixtureServer, query_param};

// ── net-free fixture substrate ──────────────────────────────────────────────────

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

/// A guessed OP / PARAM candidate gene (path or `?key=` in the ref); marker-only bindings.
fn guessed_gene(op_ref: &str) -> Gene {
    Gene::new(
        ElementRef::new(op_ref.to_string()),
        Action::Invoke,
        Some(format!("{{\"{GUESSED_BINDING_KEY}\":\"1\"}}")),
    )
}

/// A guessed METHOD-widening candidate gene (carries `GUESSED_METHOD_KEY`).
fn guessed_method_gene(op_ref: &str) -> Gene {
    Gene::new(
        ElementRef::new(op_ref.to_string()),
        Action::Invoke,
        Some(format!(
            "{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_METHOD_KEY}\":\"1\"}}"
        )),
    )
}

async fn eval_one(server: &FixtureServer, gene: Gene, reserved: &DiscoveryBudget) -> (usize, DefaultExecutor) {
    let base = server.base_url();
    let harness = Arc::new(harness_for(&base, 1000));
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec.set_discovery_budget(reserved.clone());
    let out = exec.evaluate(&Sequence::new(vec![gene])).await;
    (out.calibrated_ops, exec)
}

// ══ PAIRED POSITIVE — the oracle DOES Confirm (quarantine LIFTS) ══════════════════

#[tokio::test]
async fn positive_op_confirms_credits_and_folds_guessed_surface() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // A real distinct route: 200 + a structurally distinct JSON body. Absent siblings (the oracle's
    // calibration misses) hit the fixture default 404 ⇒ the candidate EXCEEDS the miss baseline.
    server.register(
        "/api/secret",
        Arc::new(|_r: &FixtureRequest| (200u16, "application/json".to_string(), "{\"secret\":true}".to_string())),
    );

    let harness = Arc::new(harness_for(&base, 1000));
    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let reserved = DiscoveryBudget::new(100);
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let gene = guessed_gene(&format!("op:openapi:GET {base}/api/secret"));
    let out = exec.evaluate(&Sequence::new(vec![gene])).await;

    assert!(out.calibrated_ops > 0, "a Confirmed guessed op LIFTS the quarantine ⇒ credits calibrated_ops");
    let ops = exec.recovered_operations();
    assert!(!ops.is_empty(), "the confirmed op folds into recovered surface");
    let op = &ops[0];
    assert_eq!(op.provenance, DiscoveryProvenance::Guessed, "folded as Guessed provenance");
    assert!(
        op.evidence.iter().any(|e| e == GUESSED_EVIDENCE_TAG),
        "carries the reserved Guessed evidence-string (✎RT-M3)"
    );
    assert!(reserved.remaining() < 100, "probes were realized on the reserved partition");
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_before,
        "the shared detect budget is UNTOUCHED (reserved partition only)"
    );
}

#[tokio::test]
async fn positive_param_confirms_on_reflection_with_control() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // Reflects ONLY the `debug` key value — a real param. A random non-param key does NOT reflect.
    server.register(
        "/api/items",
        Arc::new(|r: &FixtureRequest| {
            let d = query_param(&r.query, "debug").unwrap_or_default();
            (200u16, "text/plain".to_string(), format!("items debug={d}"))
        }),
    );
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, _exec) =
        eval_one(&server, guessed_gene(&format!("op:openapi:GET {base}/api/items?debug=undoc")), &reserved).await;
    assert!(calibrated > 0, "≥2-of-3 full-token reflection + non-reflecting control ⇒ Confirmed param");
}

#[tokio::test]
async fn positive_method_confirms_on_405() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // The path exists but rejects GET (405) — an undocumented non-GET method serves it. Absent
    // siblings hit 404 ⇒ the 405-vs-404 differential fires.
    server.register(
        "/api/legacy",
        Arc::new(|_r: &FixtureRequest| (405u16, "text/plain".to_string(), "Method Not Allowed".to_string())),
    );
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, _exec) =
        eval_one(&server, guessed_method_gene(&format!("op:openapi:GET {base}/api/legacy")), &reserved).await;
    assert!(calibrated > 0, "a 405-vs-404-miss differential ⇒ Confirmed method-widening");
}

// ══ FIRING NEGATIVES — all Unconfirmed (the control DISCRIMINATES) ════════════════

#[tokio::test]
async fn negative_soft404_everything_unconfirmed() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // 200 + echo the requested path for EVERY path (soft-404-everything) ⇒ candidate ≈ calibration
    // miss ⇒ no differential.
    server.register_fallback(Arc::new(|r: &FixtureRequest| {
        (200u16, "text/plain".to_string(), format!("ok path={} echo", r.path))
    }));
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, exec) =
        eval_one(&server, guessed_gene(&format!("op:openapi:GET {base}/api/ghost")), &reserved).await;
    assert_eq!(calibrated, 0, "soft-404-everything ⇒ Unconfirmed ⇒ zero credit");
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for an unconfirmed guess");
}

#[tokio::test]
async fn negative_waf_constant_200_unconfirmed() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // WAF/rate-limit allow page: 200 with a CONSTANT body for every path ⇒ candidate == miss.
    server.register_fallback(Arc::new(|_r: &FixtureRequest| {
        (200u16, "text/html".to_string(), "<html>blocked-by-waf</html>".to_string())
    }));
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, _exec) =
        eval_one(&server, guessed_gene(&format!("op:openapi:GET {base}/api/ghost")), &reserved).await;
    assert_eq!(calibrated, 0, "WAF-constant-200 ⇒ Unconfirmed ⇒ zero credit");
}

#[tokio::test]
async fn negative_blanket_echo_param_unconfirmed() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // Reflects the ENTIRE query for every path ⇒ the random non-param control reflects too ⇒ NOT a
    // real param.
    server.register_fallback(Arc::new(|r: &FixtureRequest| {
        (200u16, "text/plain".to_string(), format!("q={}", r.query))
    }));
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, _exec) =
        eval_one(&server, guessed_gene(&format!("op:openapi:GET {base}/api/x?debug=undoc")), &reserved).await;
    assert_eq!(calibrated, 0, "blanket-echo (control also reflects) ⇒ Unconfirmed param");
}

// ══ DISCRIMINATION — an always-Unconfirmed oracle FAILS the positive ═════════════

#[test]
fn discrimination_always_unconfirmed_fails_positive() {
    // The positive fixture's inputs: a 200 distinct route vs a calibrated 404 miss baseline.
    let miss: MissProfile = miss_profile(&[
        response_fingerprint(404, "Not Found"),
        response_fingerprint(404, "Not Found"),
        response_fingerprint(404, "Not Found"),
    ]);
    let distinct = vec![
        response_fingerprint(200, "{\"secret\":true}"),
        response_fingerprint(200, "{\"secret\":true}"),
        response_fingerprint(200, "{\"secret\":true}"),
    ];
    // The REAL oracle Confirms the positive …
    assert!(
        op_differential_confirmed(&distinct, &miss),
        "the calibrated differential Confirms a real distinct 200-vs-404 op"
    );
    // … while an always-Unconfirmed verdict (no confirming trials) FAILS it — proving the negative
    // control genuinely discriminates (a broken always-off oracle would fail the paired positive).
    assert!(
        !op_differential_confirmed(&[], &miss),
        "an always-Unconfirmed oracle fails the positive fixture (discrimination)"
    );
}
