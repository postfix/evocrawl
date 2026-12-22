//! Integration tests for the Phase-22 multipart upload egress (UPLOAD-01..05, SEC-05). All tests
//! use the in-process `FixtureServer` — no external network — and are deterministic (a fixed synth
//! payload; stateless/canned fixture responses, never a live stateful POST; RT:MAJOR-6).
//!
//! Covered:
//! - multipart routes through the IDENTICAL gate chain: gated (no upload without allow_destructive),
//!   gate-denied is NEUTRAL (no request sent, budget untouched) — UPLOAD-05;
//! - an allowed upload sends `multipart/form-data` with the in-memory file part — UPLOAD-01/02;
//! - the semantic repr is byte-identical across runs and carries NO boundary token — UPLOAD-04 (SC4);
//! - Digest × multipart is refused explicitly; Bearer works + redacts auth — UPLOAD-05;
//! - the urlencoded path is unchanged for text-only forms — UPLOAD-02;
//! - `uploaded` is reported and folds into `R_fill` (paper w3) — UPLOAD-03.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::destructive::default_blocklist;
use evocrawl::detect::harness::{Harness, HarnessError, Identity, MultipartFile, ScanConfig};
use evocrawl::evo::default_executor::SynthUpload;
use evocrawl::evo::fitness::{Fitness, WeightedFitness};
use evocrawl::evo::{DefaultExecutor, EvoEgressConfig, Executor, Sequence};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input};

use common::{FixtureRequest, FixtureServer};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn input(name: &str, kind: &str) -> Input {
    Input {
        name: name.to_string(),
        kind: kind.to_string(),
        value: None,
        placeholder: None,
    }
}

/// (hit counter, recorded (content-type, body) pairs) captured by a recording route that ECHOES the
/// received body (so a reflected multipart filename can fire the canary-echo oracle).
type Rec = (Arc<AtomicUsize>, Arc<Mutex<Vec<(String, String)>>>);

fn record_route(server: &FixtureServer, path: &str) -> Rec {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let h = hits.clone();
    let s = seen.clone();
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            h.fetch_add(1, Ordering::SeqCst);
            let ct = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            s.lock().push((ct, req.body.clone()));
            // Echo the received body so a reflected filename can fire the canary-echo signal.
            (200, "text/plain".to_string(), req.body.clone())
        }),
    );
    (hits, seen)
}

fn scan_cfg(seed: &Url, allow_destructive: bool, budget_max: usize) -> ScanConfig {
    let initial = if budget_max == 0 {
        usize::MAX
    } else {
        budget_max
    };
    ScanConfig {
        scope: Scope::new(seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: default_blocklist(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(initial)),
        budget_max,
    }
}

fn anon_harness(cfg: ScanConfig) -> Arc<Harness> {
    Arc::new(Harness {
        config: Arc::new(cfg),
        identity: Arc::new(Identity::anonymous().unwrap()),
    })
}

/// A single synthesized file part for `field`, at the fixed monotonic index-0 filename.
fn synth_file(field: &str) -> MultipartFile {
    let up = SynthUpload::for_filename("esm_upload0.txt");
    MultipartFile {
        field: field.to_string(),
        filename: up.filename,
        content: up.content,
        mime: up.mime,
    }
}

// ── UPLOAD-05: gated — no upload without allow_destructive; gate-denied is neutral ──

#[tokio::test]
async fn multipart_upload_denied_without_destructive_is_neutral() {
    let server = FixtureServer::new().await;
    let (hits, _seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let cfg = scan_cfg(
        &seed, /*allow_destructive=*/ false, /*budget_max=*/ 5,
    );
    let harness = anon_harness(cfg);
    let url = format!("{}/upload", server.base_url());

    let err = harness
        .submit_form_multipart(harness.owner(), &url, &[], &[synth_file("avatar")])
        .await
        .unwrap_err();

    assert!(
        matches!(err, HarnessError::MethodDenied { .. }),
        "must be method-denied: {err:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no request may leave when default-denied"
    );
    // Neutral: the budget decrement (gate 4) runs AFTER the deny gates, so it is untouched.
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        5,
        "budget must be untouched"
    );
}

#[tokio::test]
async fn multipart_upload_destructive_url_blocked_is_neutral() {
    let server = FixtureServer::new().await;
    // Path carries a blocklisted destructive token ("delete") → the destructive-URL gate denies it.
    let (hits, _seen) = record_route(&server, "/delete");
    let seed = Url::parse(&server.base_url()).unwrap();
    let cfg = scan_cfg(
        &seed, /*allow_destructive=*/ true, /*budget_max=*/ 5,
    );
    let harness = anon_harness(cfg);
    let url = format!("{}/delete", server.base_url());

    let err = harness
        .submit_form_multipart(harness.owner(), &url, &[], &[synth_file("avatar")])
        .await
        .unwrap_err();

    assert!(
        matches!(err, HarnessError::DestructiveUrl(_)),
        "must be destructive-URL denied: {err:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        5,
        "budget untouched on destructive deny"
    );
}

#[tokio::test]
async fn multipart_upload_out_of_scope_is_neutral() {
    let server = FixtureServer::new().await;
    let (hits, _seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let cfg = scan_cfg(&seed, true, 5);
    let harness = anon_harness(cfg);

    let err = harness
        .submit_form_multipart(
            harness.owner(),
            "http://other.example/upload",
            &[],
            &[synth_file("avatar")],
        )
        .await
        .unwrap_err();

    assert!(
        matches!(err, HarnessError::OutOfScope(_)),
        "off-scope must be denied: {err:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(harness.config.budget.load(Ordering::Acquire), 5);
}

// ── UPLOAD-01/02: an allowed upload sends multipart/form-data with the file part ──

#[tokio::test]
async fn multipart_upload_allowed_sends_file_part() {
    let server = FixtureServer::new().await;
    let (hits, seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let harness = anon_harness(scan_cfg(&seed, true, 5));
    let url = format!("{}/upload", server.base_url());

    let res = harness
        .submit_form_multipart(
            harness.owner(),
            &url,
            &[("note".to_string(), "hi".to_string())],
            &[synth_file("avatar")],
        )
        .await
        .expect("allowed multipart upload must send");

    assert_eq!(res.status, 200);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "exactly one request reached the fixture"
    );
    let (ct, body) = seen.lock()[0].clone();
    assert!(
        ct.contains("multipart/form-data"),
        "Content-Type must be multipart: {ct}"
    );
    assert!(
        body.contains("name=\"avatar\""),
        "file part field missing: {body}"
    );
    assert!(
        body.contains("esm_upload0.txt"),
        "synthesized filename missing: {body}"
    );
    assert!(body.contains("note"), "text part missing: {body}");
    // The budget was spent exactly once (gate 4 ran because the deny gates passed).
    assert_eq!(harness.config.budget.load(Ordering::Acquire), 4);
}

// ── UPLOAD-04 (SC4): semantic repr byte-identical across runs, NO boundary token ──

#[tokio::test]
async fn multipart_semantic_repr_is_byte_identical_and_boundary_free() {
    let server = FixtureServer::new().await;
    let _ = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let url = format!("{}/upload", server.base_url());
    let text = [("note".to_string(), "hi".to_string())];
    let files = [synth_file("avatar")];

    // Two independent runs (fresh harness each) → identical synthesized inputs → identical repr.
    let run = || async {
        let harness = anon_harness(scan_cfg(&seed, true, 5));
        harness
            .submit_form_multipart(harness.owner(), &url, &text, &files)
            .await
            .expect("send")
            .request
    };
    let a = run().await;
    let b = run().await;

    // Byte-identical semantic repr across the two runs (the boundary is regenerated each time, so
    // any leak of it would break this equality).
    assert_eq!(a.method, b.method);
    assert_eq!(a.url, b.url);
    assert_eq!(a.headers, b.headers);
    assert_eq!(a.body, b.body);
    assert_eq!(a.curl, b.curl);

    // Semantic content, no wire boundary.
    assert_eq!(a.method, "POST");
    assert!(
        a.headers
            .iter()
            .any(|(k, v)| k == "Content-Type" && v == "multipart/form-data"),
        "Content-Type must be the boundary-free semantic form: {:?}",
        a.headers
    );
    let body = a.body.clone().unwrap_or_default();
    assert!(
        body.contains("note=hi"),
        "text field missing from repr: {body}"
    );
    assert!(
        body.contains("file:esm_upload0.txt ("),
        "file summary missing from repr: {body}"
    );
    assert!(
        body.contains("text/plain)"),
        "mime missing from repr: {body}"
    );

    // NO reqwest boundary token anywhere in the reproducible request (RT:MAJOR-3).
    let haystack = format!("{} {} {:?} {}", a.method, a.url, a.headers, a.curl) + &body;
    assert!(
        !haystack.to_lowercase().contains("boundary"),
        "boundary token leaked: {haystack}"
    );
    assert!(
        !haystack.contains("----"),
        "reqwest boundary prefix leaked: {haystack}"
    );
}

// ── UPLOAD-05: Digest × multipart unsupported (explicit); Bearer works ────────────

#[tokio::test]
async fn digest_multipart_is_unsupported_and_sends_nothing() {
    let server = FixtureServer::new().await;
    let (hits, _seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = AuthScope::new(&seed);
    let identity = Arc::new(
        Identity::authenticated(
            "digest-user",
            Auth::Digest {
                user: "u".into(),
                pass: "p".into(),
            },
            scope,
            Default::default(),
            None,
        )
        .unwrap(),
    );
    let harness = Arc::new(Harness {
        config: Arc::new(scan_cfg(&seed, true, 5)),
        identity: identity.clone(),
    });
    let url = format!("{}/upload", server.base_url());

    let err = harness
        .submit_form_multipart(&identity, &url, &[], &[synth_file("avatar")])
        .await
        .unwrap_err();

    // Refused explicitly (a Request error naming the incompatibility), never silently corrupt.
    match err {
        HarnessError::Request(e) => {
            assert!(
                e.to_string().to_lowercase().contains("digest"),
                "must name Digest: {e}"
            );
        }
        other => panic!("expected an explicit Request error, got {other:?}"),
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no corrupt multipart body may be sent under Digest"
    );
}

#[tokio::test]
async fn bearer_multipart_works_and_redacts_authorization() {
    let server = FixtureServer::new().await;
    let (hits, _seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = AuthScope::new(&seed);
    let identity = Arc::new(
        Identity::authenticated(
            "bearer-user",
            Auth::Bearer("secret-token".into()),
            scope,
            Default::default(),
            None,
        )
        .unwrap(),
    );
    let harness = Arc::new(Harness {
        config: Arc::new(scan_cfg(&seed, true, 5)),
        identity: identity.clone(),
    });
    let url = format!("{}/upload", server.base_url());

    let res = harness
        .submit_form_multipart(&identity, &url, &[], &[synth_file("avatar")])
        .await
        .expect("Bearer + multipart must send (body posted once)");

    assert_eq!(res.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // The reproducible request reflects auth as REDACTED (never the token).
    assert!(
        res.request
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "REDACTED"),
        "auth must be redacted: {:?}",
        res.request.headers
    );
    assert!(
        !res.request.curl.contains("secret-token"),
        "token must never appear in the repr"
    );
}

// ── UPLOAD-02: the urlencoded path is unchanged for text-only forms ───────────────

fn build_executor(seed: &Url, submit_forms: bool, form: Form) -> DefaultExecutor {
    let egress = EvoEgressConfig {
        submit_forms,
        max_requests: 0,
    };
    let scope = Scope::new(seed, &[], &[], &[]);
    let cfg = egress.to_scan_config(scope, default_blocklist(), HostRateLimiter::new(0));
    let harness = Arc::new(Harness {
        config: Arc::new(cfg),
        identity: Arc::new(Identity::anonymous().unwrap()),
    });
    DefaultExecutor::new(harness, vec![form])
}

#[tokio::test]
async fn urlencoded_path_unchanged_for_text_only_form() {
    let server = FixtureServer::new().await;
    let (hits, seen) = record_route(&server, "/submit");
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/submit", server.base_url());
    let form = Form {
        method: "POST".to_string(),
        action: action.into(),
        inputs: vec![input("comment", "text")],
        enctype: None, // text-only, no file → urlencoded
    };
    let mut exec = build_executor(&seed, true, form);
    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let out = exec.evaluate(&seq).await;

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let (ct, body) = seen.lock()[0].clone();
    assert!(
        ct.contains("x-www-form-urlencoded"),
        "text-only form must stay urlencoded: {ct}"
    );
    assert!(
        !ct.contains("multipart"),
        "text-only form must NOT be multipart: {ct}"
    );
    assert!(
        body.contains("comment="),
        "urlencoded field missing: {body}"
    );
    assert_eq!(out.filled, 1, "one text field filled");
    assert_eq!(out.uploaded, 0, "no files for a text-only form");
}

// ── UPLOAD-02/03: a file form uploads via multipart; w3 (uploaded) folds into R_fill ─

#[tokio::test]
async fn file_form_uploads_via_multipart_and_reports_uploaded() {
    let server = FixtureServer::new().await;
    let (hits, seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/upload", server.base_url());
    let form = Form {
        method: "POST".to_string(),
        action: action.into(),
        inputs: vec![input("note", "text"), input("avatar", "file")],
        enctype: Some("multipart/form-data".to_string()),
    };
    let mut exec = build_executor(&seed, true, form);
    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let out = exec.evaluate(&seq).await;

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let (ct, body) = seen.lock()[0].clone();
    assert!(
        ct.contains("multipart/form-data"),
        "file form must upload as multipart: {ct}"
    );
    assert!(
        body.contains("esm_upload0.txt"),
        "synthesized file missing from wire: {body}"
    );

    // w3 restored: the attached file is counted (client-side action), the text field filled.
    assert_eq!(out.uploaded, 1, "one file attached");
    assert_eq!(
        out.filled, 1,
        "one text field filled (the file input is NOT a urlencoded text field)"
    );

    // The echoed body reflects the filename canary → canary-echo infers the submission.
    assert!(
        out.submit_signals.canary_echo,
        "reflected filename canary must infer submission"
    );

    // R_fill folds `uploaded` under `w_fill` (paper w3): removing the upload drops exactly w_fill.
    let f = WeightedFitness::default();
    let score_with = f.score(&out);
    let mut without_upload = out.clone();
    without_upload.uploaded = 0;
    let score_without = f.score(&without_upload);
    assert_eq!(
        score_with - score_without,
        f.weights.w_fill,
        "each uploaded file must add exactly w_fill (folded w3), no divergent constant"
    );
}

// ── UPLOAD-05: an upload form is NEUTRAL when destructive is off (via the executor) ─

#[tokio::test]
async fn file_form_neutral_without_submit_forms_flag() {
    let server = FixtureServer::new().await;
    let (hits, _seen) = record_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/upload", server.base_url());
    let form = Form {
        method: "POST".to_string(),
        action: action.into(),
        inputs: vec![input("avatar", "file")],
        enctype: Some("multipart/form-data".to_string()),
    };
    let mut exec = build_executor(&seed, /*submit_forms=*/ false, form);
    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let out = exec.evaluate(&seq).await;

    // Gate-denied upload → fully neutral outcome, no request sent (RT:BLOCKER-3 / UPLOAD-05).
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no upload without the destructive opt-in"
    );
    assert_eq!(
        out,
        evocrawl::evo::SequenceOutcome::default(),
        "denied submit must be neutral"
    );
}
