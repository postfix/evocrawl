//! R_submit calibration GATE (EVO-05, RT:MAJOR-4) — the milestone's highest-risk deliverable.
//!
//! We CANNOT read the target DB, so a submission "taking" is *inferred* from black-box signals.
//! This gate runs the [`DefaultExecutor`] R_submit oracle across **two in-process fixture apps**
//! (canned-response driven, like `tests/common`) whose per-form submission ground truth is
//! **manually asserted here** (each form is labelled `takes` / `doesn't take`). It then computes
//! the **precision** of the inferred-submission decision against that ground truth and asserts
//! EITHER `precision >= BAR` OR that the **fallback** engages (R_submit down-weighted below
//! R_surface + R_state so exploration carries the search). Both outcomes PASS the gate — its job
//! is to force an honest, MEASURED decision, not to guarantee a number.
//!
//! Determinism: every response is canned, so the precision is reproducible.
//!
//! ## Ground-truth corpus (6 forms across 2 apps) — all decisions labelled *inferred*
//! - App A "guestbook":
//!   - `/gb/post`   TAKES   — 200 reflects the canary + shows a new reply form → canary_echo (TP)
//!   - `/gb/prg`    TAKES   — 302 post/redirect/get → redirect_3xx (TP)
//!   - `/gb/reject` DOESN'T — 200 "invalid … required" (validation error, no reflection) → (TN)
//! - App B "api":
//!   - `/api/item`  TAKES   — 200 reflects the canary + a new item link → canary_echo (TP)
//!   - `/api/ok`    DOESN'T — 200 bare "OK" (no reflection / no surface) → success_2xx fires (FP)
//!   - `/api/deny`  DOESN'T — 200 "error: not allowed" (validation error) → (TN)
//!
//! Measured precision = TP/(TP+FP) = 3/4 = 0.75; recall = TP/(TP+FN) = 3/3 = 1.0.
//! FP mode: `/api/ok` — a bare 2xx with no reflection/surface trips the noisy `success_2xx` signal.
//! FN mode: none in this corpus. Canary-PRIMARY-only precision = 2/2 = 1.0 (both canary hits are TP),
//! which is exactly why canary-echo is the primary signal and the noisy R_submit is down-weighted.

mod common;

use std::sync::Arc;

use url::Url;

use evocrawl::destructive::default_blocklist;
use evocrawl::detect::harness::{Harness, Identity};
use evocrawl::evo::{DefaultExecutor, EvoEgressConfig, Executor, Sequence, Weights};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input};

use common::{FixtureRequest, FixtureServer};

/// The documented precision pass bar. Chosen at 0.80: with our *inferred*, noisiest-signal
/// submission proxy (RT:MAJOR-5), 0.8 is a defensible "mostly-right" bar. If unmet, the gate
/// requires the fallback (down-weighted R_submit) — which the default weights already provide.
const BAR: f64 = 0.80;

fn text_input(name: &str) -> Input {
    Input {
        name: name.to_string(),
        kind: "text".to_string(),
        value: None,
        placeholder: None,
    }
}

/// Submit a single one-field POST form at `path` and return the INFERRED R_submit decision plus a
/// canary-only decision (the PRIMARY signal in isolation). Fresh executor per form → independent,
/// per-form novelty sets.
async fn infer_submit(server: &FixtureServer, path: &str) -> (bool, bool) {
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}{path}", server.base_url());
    let form = Form {
        method: "POST".to_string(),
        action: action.into(),
        inputs: vec![text_input("comment")],
        enctype: None,
    };
    let scope = Scope::new(&seed, &[], &[], &[]);
    let cfg = EvoEgressConfig {
        submit_forms: true,
        max_requests: 0,
    }
    .to_scan_config(scope, default_blocklist(), HostRateLimiter::new(0));
    let harness = Arc::new(Harness {
        config: Arc::new(cfg),
        identity: Arc::new(Identity::anonymous().unwrap()),
    });
    let mut exec = DefaultExecutor::new(harness, vec![form]);
    let genes = exec.gene_pool(&[]);
    let out = exec.evaluate(&Sequence::new(genes)).await;
    (out.submit_signals.any(), out.submit_signals.canary_echo)
}

/// Register App A (guestbook) routes.
fn build_app_a(server: &FixtureServer) {
    server.register(
        "/gb/post",
        Arc::new(|req: &FixtureRequest| {
            // Reflect the canary AND surface a new reply form (a submit that "took").
            (
                200,
                "text/html".to_string(),
                format!(
                    "<html><body><pre>{}</pre>\
                     <form action=\"/gb/reply\" method=\"post\"><input name=\"reply\"></form>\
                     </body></html>",
                    req.body
                ),
            )
        }),
    );
    server.register(
        "/gb/prg",
        Arc::new(|_req: &FixtureRequest| {
            (
                302,
                "text/html".to_string(),
                "<html>redirecting</html>".to_string(),
            )
        }),
    );
    server.register(
        "/gb/reject",
        Arc::new(|_req: &FixtureRequest| {
            (
                200,
                "text/html".to_string(),
                "<html><body>invalid input: this field is required</body></html>".to_string(),
            )
        }),
    );
}

/// Register App B (api) routes.
fn build_app_b(server: &FixtureServer) {
    server.register(
        "/api/item",
        Arc::new(|req: &FixtureRequest| {
            // Reflect the canary AND surface a new item link (a create that "took").
            (
                200,
                "text/html".to_string(),
                format!(
                    "<html><body>created <a href=\"/api/item/view\">view</a><pre>{}</pre></body></html>",
                    req.body
                ),
            )
        }),
    );
    server.register(
        "/api/ok",
        Arc::new(|_req: &FixtureRequest| {
            // Bare 2xx, no reflection / no surface — a NO-OP probe that does NOT persist.
            (
                200,
                "text/html".to_string(),
                "<html><body>OK</body></html>".to_string(),
            )
        }),
    );
    server.register(
        "/api/deny",
        Arc::new(|_req: &FixtureRequest| {
            (
                200,
                "text/html".to_string(),
                "<html><body>error: not allowed</body></html>".to_string(),
            )
        }),
    );
}

#[tokio::test]
async fn r_submit_calibration_gate() {
    let app_a = FixtureServer::new().await;
    build_app_a(&app_a);
    let app_b = FixtureServer::new().await;
    build_app_b(&app_b);

    // (app, path, ground_truth_takes). Ground truth is MANUALLY asserted (black-box: no DB read).
    let ground_truth: [(&FixtureServer, &str, bool); 6] = [
        (&app_a, "/gb/post", true),
        (&app_a, "/gb/prg", true),
        (&app_a, "/gb/reject", false),
        (&app_b, "/api/item", true),
        (&app_b, "/api/ok", false),
        (&app_b, "/api/deny", false),
    ];

    let (mut tp, mut fp, mut tn, mut fn_, mut canary_tp, mut canary_fp) = (0, 0, 0, 0, 0, 0);
    for (server, path, takes) in ground_truth {
        let (inferred, canary) = infer_submit(server, path).await;
        match (inferred, takes) {
            (true, true) => tp += 1,
            (true, false) => fp += 1,
            (false, false) => tn += 1,
            (false, true) => fn_ += 1,
        }
        match (canary, takes) {
            (true, true) => canary_tp += 1,
            (true, false) => canary_fp += 1,
            _ => {}
        }
    }

    let precision = tp as f64 / (tp + fp).max(1) as f64;
    let recall = tp as f64 / (tp + fn_).max(1) as f64;
    let canary_precision = canary_tp as f64 / (canary_tp + canary_fp).max(1) as f64;

    // Fallback (RT:MAJOR-4): R_submit down-weighted below BOTH R_surface and R_state so the
    // honest surface/state signals carry the search when the submission proxy is unreliable.
    let w = Weights::default();
    let fallback_engaged = w.w_submit < w.w_surface && w.w_submit < w.w_state;
    let branch = if precision >= BAR {
        "pass-bar"
    } else {
        "fallback"
    };

    eprintln!(
        "CALIBRATION: TP={tp} FP={fp} TN={tn} FN={fn_} | precision={precision:.3} \
         recall={recall:.3} canary_precision={canary_precision:.3} | bar={BAR} \
         branch={branch} fallback_engaged={fallback_engaged}"
    );

    // The GATE: precision clears the bar, OR the fallback engages. Either PASSES.
    assert!(
        precision >= BAR || fallback_engaged,
        "calibration gate FAILED: precision {precision:.3} < bar {BAR} AND fallback not engaged"
    );

    // Sanity: the corpus actually exercised both classes (no degenerate all-positive/all-negative).
    assert!(tp + fp + tn + fn_ == 6, "all 6 fixtures must be classified");
    assert!(
        tp >= 1 && tn >= 1,
        "corpus must exercise both takes and non-takes"
    );
    // The PRIMARY signal (canary-echo) must be high precision even when combined R_submit isn't —
    // this is the evidence that justifies down-weighting the noisy combined proxy.
    assert!(
        canary_precision >= BAR,
        "canary-echo (PRIMARY) precision {canary_precision:.3} must clear the bar"
    );
}
