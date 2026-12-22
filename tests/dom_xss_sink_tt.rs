//! v20.0 Phase 114 — real-Chrome witnesses for the broadened native sink oracle (DOMSINK-01) and the
//! Trusted-Types-aware honest downgrade with its paired FIRING negative control (DOMSINK-02).
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(feature = "sidecar")]` AND every test is `#[ignore]` (the v4 `sidecar_exec_xss.rs`
//! partition). Run them:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sink_tt -- --ignored --nocapture
//! ```
//!
//! It uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and an
//! in-process raw-tokio HTTP/1.1 loopback server (the established `tests/common` pattern) serving the
//! fixtures over an **in-scope** `127.0.0.1` origin — `file://` is denied by the egress gate (SEC-21)
//! by design, so a real crawl target is http(s). The server varies the response CSP by request path
//! so the SAME `tt_flow.html` fixture drives both TT branches:
//!   - `/broadened`  (no CSP)        -> broadened_sinks.html: every broadened native sink fires;
//!   - `/tt-report`  (report-only)   -> tt_flow.html: the marker->innerHTML flow IS observed live;
//!   - `/tt-enforce` (enforcing)     -> tt_flow.html: the write throws, the flow stays NotObserved.
//!
//! DOMSINK-02 needs BOTH TT branches: the enforcing branch proves the downgrade FIRES (flow absent +
//! a `trusted-types`/`NotObserved` capability row); the report-only branch is the FIRING negative
//! control that turns red if the downgrade OVER-fires (the flow MUST still be observed live). Neither
//! "always downgrade" nor "never downgrade" passes both. Set-membership assertions, never order; NOT
//! in the default gate; net-free (loopback only).
#![cfg(feature = "sidecar")]

use std::path::PathBuf;

use evocrawl::evo::{Executor, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BROADENED: &str = include_str!("fixtures/broadened_sinks.html");
const TT_FLOW: &str = include_str!("fixtures/tt_flow.html");
const DOM_SOURCES: &str = include_str!("fixtures/dom_sources.html");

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

/// Spawn a loopback HTTP/1.1 server. Response body + CSP header vary by request path so one server
/// drives the broadened-sink fixture and both Trusted-Types branches. Net-free.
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
                let (body, csp): (&str, &str) = if path.starts_with("/tt-enforce") {
                    (TT_FLOW, "Content-Security-Policy: require-trusted-types-for 'script'\r\n")
                } else if path.starts_with("/tt-report") {
                    (
                        TT_FLOW,
                        "Content-Security-Policy-Report-Only: require-trusted-types-for 'script'\r\n",
                    )
                } else if path.starts_with("/sources") {
                    (DOM_SOURCES, "")
                } else {
                    (BROADENED, "")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{csp}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = write_all(&mut sock, resp.as_bytes()).await;
            });
        }
    });
    port
}

async fn write_all(sock: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    sock.write_all(bytes).await?;
    sock.flush().await
}

fn policy(port: u16) -> WirePolicy {
    WirePolicy {
        allowed_hosts: vec![format!("127.0.0.1:{port}"), "127.0.0.1".to_string()],
        ..Default::default()
    }
}

/// DOMSINK-01: every broadened NATIVE sink is observed as a distinct labelled source->sink flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sink_tt -- --ignored --nocapture"]
async fn broadened_native_sinks_are_each_observed_via_sidecar() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/broadened");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2114)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let flows = exec.taint_findings().to_vec();
    eprintln!("[p114] broadened flows = {flows:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    let sinks: Vec<&str> = flows.iter().map(|f| f.sink.as_str()).collect();
    for expected in [
        "window.open",
        "fetch",
        "XMLHttpRequest.open",
        "setAttributeNS",
        "iframe.srcdoc",
        "Range.createContextualFragment",
        "script.text",
        "script.textContent",
        "document.writeln",
    ] {
        assert!(
            sinks.contains(&expected),
            "expected a location->{expected} broadened-sink flow; observed sinks = {sinks:?}"
        );
    }
    exec.shutdown().await;
}

/// DOMSINK-02 (a): ENFORCING require-trusted-types-for 'script' — the marker->innerHTML string write
/// throws (throw-on-string-sink), so the flow stays NotObserved and a `trusted-types`/`NotObserved`
/// capability row is recorded. The honest downgrade FIRES.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sink_tt -- --ignored --nocapture"]
async fn trusted_types_enforcing_downgrades_flow_to_notobserved() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/tt-enforce");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2114)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let flows = exec.taint_findings().to_vec();
    let caps = exec.capabilities().to_vec();
    eprintln!("[p114] tt-enforce flows = {flows:?}");
    eprintln!("[p114] tt-enforce caps  = {caps:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    // Downgrade FIRES: no live innerHTML flow under enforcing TT.
    assert!(
        !flows
            .iter()
            .any(|f| f.source == "location" && f.sink == "innerHTML"),
        "TT-enforcing must NOT report the string sink flow as observed live: {flows:?}"
    );
    // ...and the reason is carried on the capability channel (NotObserved != NotPresent).
    assert!(
        caps.iter()
            .any(|c| c.family == "trusted-types" && c.status == "NotObserved"),
        "expected a trusted-types NotObserved capability row under enforcing TT: {caps:?}"
    );
    exec.shutdown().await;
}

/// DOMSINK-02 (b): FIRING negative control. REPORT-ONLY require-trusted-types-for 'script' — the
/// string write still executes, so the marker->innerHTML flow IS observed live. This turns RED if the
/// downgrade over-fires (i.e. wrongly suppresses a report-only flow).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sink_tt -- --ignored --nocapture"]
async fn trusted_types_report_only_still_observes_flow_firing_control() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/tt-report");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2114)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let flows = exec.taint_findings().to_vec();
    let caps = exec.capabilities().to_vec();
    eprintln!("[p114] tt-report flows = {flows:?}");
    eprintln!("[p114] tt-report caps  = {caps:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    // The control: report-only does NOT block, so the flow MUST still be observed live.
    assert!(
        flows
            .iter()
            .any(|f| f.source == "location" && f.sink == "innerHTML"),
        "report-only TT must still observe the flow live (downgrade over-fired?): {flows:?}"
    );
    exec.shutdown().await;
}

/// DOMSINK-01 (source oracle): the NEW `#[cfg(feature="dom-xss")]` taint SOURCES — `document.cookie`,
/// `window.opener`, `location.searchParams` — are each seeded by the sidecar and observed flowing to
/// a sink. Proves the `taint_seed_script`/`taint_nav_url` seed branches AND the `DOM_XSS_TAINT_SOURCES`
/// extension are non-vacuous end-to-end (the counterpart to the nm cfg-coverage symbol proof).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_sink_tt -- --ignored --nocapture"]
async fn dom_xss_extended_sources_are_each_seeded_and_observed() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/sources");

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2114)
        .expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let flows = exec.taint_findings().to_vec();
    eprintln!("[p114] sources flows = {flows:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    let sources: Vec<&str> = flows.iter().map(|f| f.source.as_str()).collect();
    for expected in ["cookie", "opener", "searchParams"] {
        assert!(
            sources.contains(&expected),
            "expected a {expected}->sink flow from the dom-xss source extension; observed = {flows:?}"
        );
    }
    exec.shutdown().await;
}
