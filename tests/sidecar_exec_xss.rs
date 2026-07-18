//! P19 acceptance (EVO-10): EXECUTION-confirmed XSS + real MutationObserver dependency tracking via
//! the opt-in Tier-5 `evocrawl-sidecar` driving a REAL Chrome.
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(feature = "sidecar")]` AND every test is `#[ignore]`. Run it explicitly:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar --test sidecar_exec_xss -- --ignored --nocapture
//! ```
//!
//! It uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and the
//! in-crate JS-heavy fixture `tests/fixtures/xss_exec.html`, which the DEFAULT no-browser path can
//! only ever mark `structural`.
#![cfg(feature = "sidecar")]

use std::path::PathBuf;

use evocrawl::evo::{Action, ElementRef, Executor, Gene, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;

/// Locate the built `evocrawl-sidecar` binary: `EVOCRAWL_SIDECAR_BIN`, else the workspace
/// `target/<profile>/evocrawl-sidecar` next to this crate's target dir.
fn sidecar_bin() -> PathBuf {
    if let Ok(p) = std::env::var("EVOCRAWL_SIDECAR_BIN") {
        return PathBuf::from(p);
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for profile in ["debug", "release"] {
        let cand = root.join("target").join(profile).join("evocrawl-sidecar");
        if cand.exists() {
            return cand;
        }
    }
    root.join("target/debug/evocrawl-sidecar")
}

fn fixture_url(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    format!("file://{}", path.display())
}

#[tokio::test]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar --test sidecar_exec_xss -- --ignored --nocapture"]
async fn execution_confirmed_xss_via_sidecar() {
    let bin = sidecar_bin();
    assert!(
        bin.exists(),
        "build the sidecar first: `cargo build -p evocrawl-sidecar` (looked at {bin:?})"
    );

    let mut exec = SidecarExecutor::spawn(
        bin.to_str().unwrap(),
        fixture_url("xss_exec.html"),
        WirePolicy::default(),
        0,
    )
    .expect("spawn sidecar");

    // A payload that EXECUTES when rendered via JS innerHTML (img onerror fires the sentinel).
    let payload = "<img src=x onerror=\"window.__xss('pwned-'+document.title)\">";
    let seq = Sequence::new(vec![
        Gene::new(
            ElementRef::new("msg"),
            Action::TypeText,
            Some(payload.to_string()),
        ),
        Gene::new(ElementRef::new("go"), Action::Click, None),
    ]);

    let outcome = exec.evaluate(&seq).await;
    eprintln!("[exec-xss] outcome = {outcome:?}");
    eprintln!("[exec-xss] execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");
    assert!(
        !exec.execution_xss().is_empty(),
        "expected EXECUTION-confirmed XSS (xss: execution), got none"
    );
    assert!(
        exec.execution_xss()[0]
            .detail
            .iter()
            .any(|d| d.contains("pwned")),
        "sentinel payload should have fired"
    );
    exec.shutdown().await;
}

#[tokio::test]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar --test sidecar_exec_xss -- --ignored --nocapture"]
async fn mutation_observer_dependency_tracking_via_sidecar() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");

    let mut exec = SidecarExecutor::spawn(
        bin.to_str().unwrap(),
        fixture_url("xss_exec.html"),
        WirePolicy::default(),
        0,
    )
    .expect("spawn sidecar");

    // Clicking `reveal` inserts a NEW named input `secret` — the MutationObserver records it as a
    // dependency edge (reveal → secret), driving dependency-ordered mutation faithfully.
    let seq = Sequence::new(vec![Gene::new(
        ElementRef::new("reveal"),
        Action::Click,
        None,
    )]);
    let outcome = exec.evaluate(&seq).await;
    eprintln!("[reveal] outcome = {outcome:?}");
    let reveal = exec.observed_reveal().expect("expected a reveal map");
    let edges = reveal.edges();
    eprintln!(
        "[reveal] edges = {:?}",
        edges
            .iter()
            .map(|(t, r)| (t.as_str(), r.iter().map(|e| e.as_str()).collect::<Vec<_>>()))
            .collect::<Vec<_>>()
    );
    assert!(!exec.failed(), "sidecar reported a failure");
    assert!(
        edges
            .iter()
            .any(|(_, r)| r.iter().any(|e| e.as_str() == "secret")),
        "expected the MutationObserver to reveal the `secret` input"
    );
    exec.shutdown().await;
}

#[tokio::test]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar --test sidecar_exec_xss -- --ignored --nocapture"]
async fn dom_taint_location_hash_to_innerhtml_via_sidecar() {
    // TAINT-04 acceptance: the canonical `location.hash → innerHTML` DOM-XSS flow, proven end-to-end
    // in a REAL Chrome. The core mints a high-entropy `location` marker, the sidecar rides it in the
    // URL fragment, the fixture's JS reads `location.hash` and assigns it to `innerHTML`, and the
    // sidecar's innerHTML sink hook records a `location → innerHTML` flow (full-marker match).
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");

    let mut exec = SidecarExecutor::spawn(
        bin.to_str().unwrap(),
        fixture_url("taint_hash.html"),
        WirePolicy::default(),
        1337,
    )
    .expect("spawn sidecar");

    // The flow fires on page load (no interaction needed); an empty sequence suffices.
    let outcome = exec.evaluate(&Sequence::new(vec![])).await;
    eprintln!("[taint] outcome = {outcome:?}");
    eprintln!("[taint] taint_findings = {:?}", exec.taint_findings());
    assert!(!exec.failed(), "sidecar reported a failure");

    let flow = exec
        .taint_findings()
        .iter()
        .find(|f| f.source == "location" && f.sink == "innerHTML")
        .expect("expected a location → innerHTML taint flow");
    // A plain marker string reaching innerHTML does NOT execute JS → flow-alone → Tentative.
    assert_eq!(
        flow.confidence,
        evocrawl::detect::findings::Confidence::Tentative
    );
    exec.shutdown().await;
}
