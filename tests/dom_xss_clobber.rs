//! v20.0 Phase 115 — real-Chrome witnesses for the DOM-clobbering gadget oracle (DOMSINK-03) with
//! **per-candidate execution-gated `Firm`** (✎RT-B1) and its paired FIRING negative control.
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(feature = "sidecar")]` AND every test is `#[ignore]` (the v4 `sidecar_exec_xss.rs`
//! partition). Run them:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_clobber -- --ignored --nocapture
//! ```
//!
//! Uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and an
//! in-process raw-tokio HTTP/1.1 loopback server (the established `tests/common` pattern) serving the
//! fixtures over an **in-scope** `127.0.0.1` origin — `file://` is denied by the egress gate (SEC-21)
//! by design, so a real crawl target is http(s).
//!
//! Two fixtures, two tests:
//!   - `/gadget`  -> dom_clobber_gadget.html: a consuming gadget reads the clobbered `window.appTemplate`
//!     and writes it to `innerHTML`; the oracle's per-candidate probe fires `__xss` -> per-candidate
//!     `Firm` on `gadget_chain`.
//!   - `/benign`  -> dom_clobber_benign.html: FIRING control. The clobberable name is referenced but
//!     NO gadget consumes it, WHILE an unrelated load-time XSS sets the per-run `xss_execution=true`.
//!     The candidate must stay `executed=false` (NotObserved), NO Firm gadget finding — this turns
//!     RED if the oracle reuses the per-run stamp instead of the per-candidate delta (✎RT-B1).
//!
//! Set-membership assertions, never order; NOT in the default gate; net-free (loopback only).
#![cfg(feature = "sidecar")]

use std::path::PathBuf;

use evocrawl::detect::findings::Confidence;
use evocrawl::evo::{Executor, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const GADGET: &str = include_str!("fixtures/dom_clobber_gadget.html");
const BENIGN: &str = include_str!("fixtures/dom_clobber_benign.html");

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
                let resp = if path.starts_with("/gadget") || path.starts_with("/benign") {
                    let body = if path.starts_with("/benign") { BENIGN } else { GADGET };
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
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

/// DOMSINK-03 / ✎RT-B1: the per-candidate DOM-clobbering oracle drives ONE candidate clobber state
/// and observes `__xss` firing for THAT probe -> a `domClobbering->innerHTML` taint finding carrying
/// a non-empty `gadget_chain` whose step is `executed=true`, tiered **per-candidate `Firm`**.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_clobber -- --ignored --nocapture"]
async fn clobber_gadget_fires_per_candidate_firm() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/gadget");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2115)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let findings = exec.taint_findings().to_vec();
    eprintln!("[p115] gadget findings = {findings:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    let gadget = findings
        .iter()
        .find(|f| f.source == "domClobbering" && !f.gadget_chain.is_empty())
        .expect("a domClobbering gadget flow with a gadget_chain was recorded");
    assert_eq!(gadget.sink, "innerHTML", "the clobbered value reached the innerHTML sink");
    assert!(
        gadget.gadget_chain.iter().any(|g| g.executed && g.family == "dom-clobbering"),
        "at least one per-candidate gadget step executed __xss for its OWN probe: {:?}",
        gadget.gadget_chain
    );
    assert_eq!(
        gadget.confidence,
        Confidence::Firm,
        "a per-candidate executed clobber gadget is Firm (per-candidate execution-gated, ✎RT-B1)"
    );
    exec.shutdown().await;
}

/// DOMSINK-03 / ✎RT-B1: FIRING negative control. The clobberable name is present but NO consuming
/// gadget, WHILE an unrelated load-time XSS makes the per-run `xss_execution=true`. The oracle MUST
/// keep the candidate `executed=false`: NO Firm gadget finding, and a `dom-clobbering`/`NotObserved`
/// capability row. Turns RED if the oracle fires from the per-run stamp instead of the per-candidate
/// delta (the exact ✎RT-B1 defect).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_clobber -- --ignored --nocapture"]
async fn clobber_benign_control_stays_notobserved() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/benign");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2115)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let findings = exec.taint_findings().to_vec();
    let caps = exec.capabilities().to_vec();
    eprintln!("[p115] benign findings = {findings:?}\n[p115] benign caps = {caps:?}");
    eprintln!("[p115] execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");

    // The unrelated load-time XSS DID fire -> the per-run stamp is set. This is the whole point of
    // the control: a per-run-stamp oracle would now wrongly attribute execution to the clobber.
    assert!(
        !exec.execution_xss().is_empty(),
        "the unrelated load-time XSS must fire so the per-run xss_execution is TRUE (control premise)"
    );
    // Yet NO gadget finding is Firm (and none carries an executed step) — the per-candidate delta was
    // zero for the clobber candidate. NotObserved != NotPresent.
    let firm_gadget = findings
        .iter()
        .any(|f| !f.gadget_chain.is_empty() && f.confidence == Confidence::Firm);
    assert!(
        !firm_gadget,
        "no clobber gadget may be Firm when there is no consuming gadget, despite xss_execution=true: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .all(|f| f.gadget_chain.iter().all(|g| !g.executed)),
        "every recorded clobber step must be executed=false in the control: {findings:?}"
    );
    assert!(
        caps.iter()
            .any(|c| c.family == "dom-clobbering" && c.status == "NotObserved"),
        "a dom-clobbering/NotObserved capability row must be recorded for the unconsumed clobberable name: {caps:?}"
    );
    exec.shutdown().await;
}
