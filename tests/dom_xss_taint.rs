//! v20.0 Phase 117 — real-Chrome witnesses for higher-fidelity taint (DOMTAINT-01/02):
//! char/substring (partial) provenance + sanitizer-bypass, each with a FIRING negative control.
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(feature = "sidecar")]` AND every test is `#[ignore]` (the v4 `sidecar_exec_xss.rs`
//! partition). Run them:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_taint -- --ignored --nocapture
//! ```
//!
//! Uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and an
//! in-process raw-tokio HTTP/1.1 loopback server serving the fixtures over an **in-scope**
//! `127.0.0.1` origin — `file://` is denied by the egress gate (SEC-21), so a real crawl target is
//! http(s). Every non-fixture path (esp. the injected `<img src=x>` -> `/x`) 404s so the image load
//! FAILS and its `onerror` fires the execution sentinel.
//!
//! Four fixtures, four tests:
//!   - `/partial`  -> dom_taint_partial.html: only a high-entropy sub-window of the marker reaches
//!     innerHTML -> a `partial` flow, **Tentative** (never Firm).
//!   - `/benign`   -> dom_taint_benign.html: FIRING control — a benign string + a below-threshold
//!     fragment near the sink stay **NotObserved** (no location flow).
//!   - `/bypass`   -> dom_taint_bypass.html: an incomplete sanitizer lets an <img onerror> through;
//!     the full marker reaches the executing sink AND __xss fires -> **Firm** + `sanitizer_bypassed`.
//!   - `/encoded`  -> dom_taint_encoded.html: FIRING control — a correct HTML-encode neutralizes the
//!     payload; the flow stays **Tentative** with NO sanitizer-bypass witness (Firm gate).
//!
//! Set-membership assertions, never order; NOT in the default gate; net-free (loopback only).
#![cfg(feature = "sidecar")]

use std::path::PathBuf;

use evocrawl::detect::findings::Confidence;
use evocrawl::evo::{Executor, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PARTIAL: &str = include_str!("fixtures/dom_taint_partial.html");
const BENIGN: &str = include_str!("fixtures/dom_taint_benign.html");
const BYPASS: &str = include_str!("fixtures/dom_taint_bypass.html");
const ENCODED: &str = include_str!("fixtures/dom_taint_encoded.html");

/// Locate the built `evocrawl-sidecar` binary: `EVOCRAWL_SIDECAR_BIN`, else the workspace target dir.
fn sidecar_bin() -> PathBuf {
    if let Ok(p) = std::env::var("EVOCRAWL_SIDECAR_BIN") {
        return PathBuf::from(p);
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for profile in ["debug", "release"] {
        let cand = root.join(format!("target/{profile}/evocrawl-sidecar"));
        if cand.exists() {
            return cand;
        }
    }
    root.join("target/debug/evocrawl-sidecar")
}

/// Spawn a loopback HTTP/1.1 server. Body varies by request path. Net-free.
async fn spawn_fixture_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                // Serve each fixture ONLY at its own path; 404 everything else (esp. the injected
                // `<img src=x>` -> `/x`) so the image load FAILS and its `onerror` fires the sentinel.
                let body = if path.starts_with("/partial") {
                    Some(PARTIAL)
                } else if path.starts_with("/benign") {
                    Some(BENIGN)
                } else if path.starts_with("/bypass") {
                    Some(BYPASS)
                } else if path.starts_with("/encoded") {
                    Some(ENCODED)
                } else {
                    None
                };
                let resp = match body {
                    Some(b) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        b
                    ),
                    None => "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\n404".to_string(),
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

fn policy(port: u16) -> WirePolicy {
    WirePolicy {
        allowed_hosts: vec![format!("127.0.0.1:{port}"), "127.0.0.1".to_string()],
        ..Default::default()
    }
}

const IGN: &str = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_taint -- --ignored --nocapture";

/// DOMTAINT-01: only a high-entropy sub-window of the marker reaches innerHTML -> a `partial`
/// (char/substring-provenance) flow that is **Tentative**, never Firm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar"]
async fn char_provenance_partial_is_tentative() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?}); {IGN}");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/partial");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 3117)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let findings = exec.taint_findings().to_vec();
    eprintln!("[p117] partial findings = {findings:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    let partial = findings
        .iter()
        .find(|f| f.source == "location" && f.sink == "innerHTML")
        .expect("a location->innerHTML flow was recorded from the sub-window match");
    assert!(partial.partial, "the flow is a char/substring (partial) provenance match");
    assert_eq!(
        partial.confidence,
        Confidence::Tentative,
        "a partial flow is Tentative, never Firm (DOMTAINT-01)"
    );
    assert!(
        !partial.sanitizer_bypassed,
        "a partial flow carries no sanitizer-bypass witness: {partial:?}"
    );
    exec.shutdown().await;
}

/// DOMTAINT-01 FIRING control: a benign string + a below-threshold marker fragment near a sink stay
/// NotObserved — NO location taint flow is recorded (the FP-flood / determinism guard).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar"]
async fn char_provenance_benign_control_stays_notobserved() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?}); {IGN}");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/benign");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 3117)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let findings = exec.taint_findings().to_vec();
    eprintln!("[p117] benign findings = {findings:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    assert!(
        !findings.iter().any(|f| f.source == "location"),
        "a benign string + a below-threshold fragment near the sink must stay NotObserved: {findings:?}"
    );
    exec.shutdown().await;
}

/// DOMTAINT-02: an incomplete sanitizer lets the <img onerror> through; the full marker reaches the
/// executing innerHTML sink AND __xss fires -> **Firm** with `sanitizer_bypassed=true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar"]
async fn sanitizer_bypass_is_firm_only_on_execution() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?}); {IGN}");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/bypass");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 3117)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let findings = exec.taint_findings().to_vec();
    eprintln!("[p117] bypass findings = {findings:?}\n[p117] execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");

    // The bypassed <img onerror> executed -> the per-run execution sentinel fired.
    assert!(
        !exec.execution_xss().is_empty(),
        "the bypassed payload must execute (control premise for a Firm witness)"
    );
    let bypass = findings
        .iter()
        .find(|f| f.source == "location" && f.sink == "innerHTML")
        .expect("a location->innerHTML flow was recorded");
    assert_eq!(
        bypass.confidence,
        Confidence::Firm,
        "a sanitizer-bypass flow that executes is Firm (DOMTAINT-02)"
    );
    assert!(
        bypass.sanitizer_bypassed,
        "the sanitizer-bypass witness is asserted (executing-sink + execution): {bypass:?}"
    );
    exec.shutdown().await;
}

/// DOMTAINT-02 FIRING control: a CORRECT HTML-encode neutralizes the payload, so it never executes.
/// The marker still flows (Tentative), but with NO execution there is NO sanitizer-bypass witness and
/// NO Firm — turns RED if a bypass witness is claimed without execution.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar"]
async fn sanitizer_correct_neutralization_control_stays_tentative() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?}); {IGN}");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/encoded");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 3117)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let findings = exec.taint_findings().to_vec();
    eprintln!("[p117] encoded findings = {findings:?}\n[p117] execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");

    // The correctly-encoded payload must NOT execute.
    assert!(
        exec.execution_xss().is_empty(),
        "a correctly HTML-encoded payload must NOT execute (control premise): {:?}",
        exec.execution_xss()
    );
    // The marker still reaches innerHTML, but stays Tentative with NO witness.
    if let Some(f) = findings.iter().find(|f| f.source == "location" && f.sink == "innerHTML") {
        assert_ne!(
            f.confidence,
            Confidence::Firm,
            "no execution => the flow must NOT be Firm (never Firm without execution): {f:?}"
        );
        assert!(
            !f.sanitizer_bypassed,
            "no execution => NO sanitizer-bypass witness may be asserted: {f:?}"
        );
    }
    assert!(
        !findings
            .iter()
            .any(|f| f.confidence == Confidence::Firm && f.sanitizer_bypassed),
        "no Firm sanitizer-bypass witness may exist when nothing executed: {findings:?}"
    );
    exec.shutdown().await;
}
