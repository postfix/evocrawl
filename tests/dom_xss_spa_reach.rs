//! v20.0 Phase 113 — real-Chrome witnesses for SPA/shadow reach + per-sequence isolation.
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(feature = "sidecar")]` AND the test is `#[ignore]` (the v4 `sidecar_exec_xss.rs`
//! partition). Run it:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_spa_reach -- --ignored --nocapture
//! ```
//!
//! It uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and an
//! in-process raw-tokio HTTP/1.1 loopback server (the established `tests/common` pattern) serving the
//! `spa_shadow.html` fixture over an **in-scope** `127.0.0.1` origin — the file:// scheme is denied by
//! the egress gate (SEC-21) by design, so a real crawl target is http(s). It asserts, over real Chrome:
//!   - DOMSPA-01: `history.pushState`/`replaceState` routes surface (scope-filtered) into the frontier;
//!   - DOMSPA-02: a marker→innerHTML write inside OPEN **and** CLOSED shadow roots is observed via the
//!     shared `Element.prototype.innerHTML` hook (mode-agnostic — ✎I-m4);
//!   - OUT-22: the closed shadow root records a `shadow-dom` `NotObserved` capability row;
//!   - SEC-21 (✎I-M5): per-sequence incognito isolation — eval 1's `localStorage` write does NOT
//!     carry into eval 2's fresh context (the distinct `carryover` sentinel never fires).
//!
//! Set-membership assertions, never order; NOT in the default gate; net-free (loopback only).
#![cfg(feature = "sidecar")]

use std::path::PathBuf;

use evocrawl::evo::{Executor, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FIXTURE: &str = include_str!("fixtures/spa_shadow.html");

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

/// Spawn a loopback HTTP/1.1 server that serves the fixture HTML for every GET (so pushState routes
/// resolve to in-scope same-origin URLs too). Returns the bound ephemeral port. Net-free.
async fn spawn_fixture_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    FIXTURE.len(),
                    FIXTURE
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

fn saw_carryover(exec: &SidecarExecutor) -> bool {
    exec.execution_xss()
        .iter()
        .any(|x| x.detail.iter().any(|d| d.contains("carryover")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_spa_reach -- --ignored --nocapture"]
async fn spa_shadow_reach_and_per_sequence_isolation_via_sidecar() {
    let bin = sidecar_bin();
    assert!(
        bin.exists(),
        "build the sidecar first: `cargo build -p evocrawl-sidecar` (looked at {bin:?})"
    );

    let port = spawn_fixture_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let policy = WirePolicy {
        allowed_hosts: vec![format!("127.0.0.1:{port}"), "127.0.0.1".to_string()],
        ..Default::default()
    };

    let mut exec = SidecarExecutor::spawn(bin.to_str().unwrap(), base, policy, 2026)
        .expect("spawn sidecar");

    // ── Eval 1 (first incognito context) ──
    let o1 = exec.evaluate(&Sequence::new(vec![])).await;
    eprintln!("[p113] eval1 outcome = {o1:?}");
    eprintln!("[p113] eval1 taint_findings = {:?}", exec.taint_findings());
    eprintln!("[p113] eval1 capabilities  = {:?}", exec.capabilities());
    eprintln!("[p113] eval1 discovered    = {:?}", exec.discovered_urls());
    eprintln!("[p113] eval1 execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure on eval 1");

    // DOMSPA-02: the marker→innerHTML write inside the shadow roots is observed via the shared
    // Element.prototype.innerHTML hook (open AND closed — mode-agnostic). Set-membership, not order.
    assert!(
        exec.taint_findings()
            .iter()
            .any(|f| f.source == "location" && f.sink == "innerHTML"),
        "expected a location→innerHTML flow observed inside a shadow root"
    );
    // OUT-22 / DOMSPA-02: the closed shadow root records a NotObserved capability (opaque introspection).
    assert!(
        exec.capabilities()
            .iter()
            .any(|c| c.family == "shadow-dom" && c.status == "NotObserved"),
        "expected a shadow-dom NotObserved capability row for the closed root"
    );
    // DOMSPA-01: the in-page pushState/replaceState routes surface into the frontier, scope-clean.
    assert!(
        exec.discovered_urls().iter().any(|u| u.contains("spa=")),
        "expected a pushState/replaceState SPA route in the frontier feed"
    );
    // The first context is fresh — no carryover sentinel.
    assert!(!saw_carryover(&exec), "eval 1 must not observe a localStorage carryover");

    // ── Eval 2 (a fresh incognito context) ──
    let _o2 = exec.evaluate(&Sequence::new(vec![])).await;
    eprintln!("[p113] eval2 execution_xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure on eval 2");
    // SEC-21 (✎I-M5): per-sequence isolation — eval 1's localStorage write MUST NOT carry into
    // eval 2's context, so the distinct 'carryover' sentinel NEVER fires. A shared-context (broken)
    // build fires it here and turns this red.
    assert!(
        !saw_carryover(&exec),
        "per-sequence isolation broken: eval 2 observed eval 1's localStorage"
    );

    exec.shutdown().await;
}
