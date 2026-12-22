//! v20.0 Phase 112 — DOMFIT-02 proof (2): the real-Chrome E2E witness that the sidecar produces a
//! NON-ZERO `Firm` `taint_flow_count` on a known-injectable fixture (single isolated eval).
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(all(feature = "sidecar", feature = "dom-xss"))]` AND the test is `#[ignore]`. The
//! `taint_flow_count` observation is a `dom-xss` field, so this E2E needs BOTH features. Run it:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sidecar_e2e -- --ignored --nocapture
//! ```
//!
//! It uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and an
//! in-process raw-tokio HTTP/1.1 loopback server (the established `tests/common` pattern) serving the
//! `taint_firm.html` fixture over an **in-scope** `127.0.0.1` origin. `file://` is denied by the CDP
//! Fetch egress gate (SEC-21) by design — a real crawl target is http(s) — so this witness serves the
//! fixture over loopback http (F-01, v20 security-review close fix).
#![cfg(all(feature = "sidecar", feature = "dom-xss"))]

use std::path::PathBuf;

use evocrawl::detect::findings::Confidence;
use evocrawl::evo::{Executor, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TAINT_FIRM: &str = include_str!("fixtures/taint_firm.html");

/// Locate the built `evocrawl-sidecar` binary: `EVOCRAWL_SIDECAR_BIN`, else the workspace
/// `target/<profile>/evocrawl-sidecar` next to this crate's target dir.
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

/// Spawn a loopback HTTP/1.1 server serving `taint_firm.html` at `/taint`. Net-free.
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
                // Serve the fixture ONLY at `/taint`; 404 everything else (esp. the injected
                // `<img src=x>` -> `/x`) so the image load FAILS and its `onerror` fires the sentinel.
                let resp = if path.starts_with("/taint") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        TAINT_FIRM.len(),
                        TAINT_FIRM
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\n404".to_string()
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

/// DOMFIT-02 real-Chrome witness: a single isolated eval against `taint_firm.html` yields a
/// non-zero **Firm** `taint_flow_count`. The location marker reaches innerHTML (flow) AND the injected
/// `<img onerror>` executes on the SAME run, so the per-run mechanism stamps the location -> innerHTML
/// flow Firm — the exact signal `w_dom` rewards. Set-membership (>= 1), NOT an exact multi-eval count
/// (multi-eval delta correctness lands with P113 context isolation — ✎RT-m2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sidecar_e2e -- --ignored --nocapture"]
async fn firm_taint_flow_count_nonzero_via_sidecar() {
    let bin = sidecar_bin();
    assert!(
        bin.exists(),
        "build the sidecar first: `cargo build -p evocrawl-sidecar` (looked at {bin:?})"
    );
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/taint");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 1337)
        .expect("spawn sidecar");

    // The flow + execution fire on page load; a single empty sequence is one isolated eval.
    let outcome = exec.evaluate(&Sequence::new(vec![])).await;
    eprintln!("[dom-firm] outcome = {outcome:?}");
    eprintln!("[dom-firm] taint_findings = {:?}", exec.taint_findings());
    eprintln!("[dom-firm] execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");

    // Real JS executed on this run (the img onerror sentinel fired) — the precondition for Firm.
    assert!(
        !exec.execution_xss().is_empty(),
        "expected execution-confirmed XSS (the injected <img onerror> must fire)"
    );

    // Set-membership: the Firm flow set contains location -> innerHTML.
    let flow = exec
        .taint_findings()
        .iter()
        .find(|f| f.source == "location" && f.sink == "innerHTML")
        .expect("expected a location -> innerHTML taint flow");
    assert_eq!(
        flow.confidence,
        Confidence::Firm,
        "flow co-occurring with real JS execution must be Firm"
    );

    // The centerpiece: a non-zero Firm taint_flow_count surfaced to the fitness layer.
    assert!(
        outcome.taint_flow_count >= 1,
        "expected a non-zero Firm taint_flow_count, got {}",
        outcome.taint_flow_count
    );
    exec.shutdown().await;
}
