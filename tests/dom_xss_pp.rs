//! v20.0 Phase 116 — real-Chrome witnesses for the PROTOTYPE-POLLUTION gadget oracle (DOMSINK-04)
//! with **TWO DISTINCT finding kinds**, both **per-candidate execution-gated** (✎RT-B1), a FIRING
//! negative control PER KIND, and the cross-eval no-leak proof (SEC-21, P113 context isolation).
//!
//! **Non-deterministic (real browser) ⇒ gated OUT of the default `cargo test`:** the whole file is
//! `#![cfg(feature = "sidecar")]` AND every test is `#[ignore]` (the v4 `sidecar_exec_xss.rs`
//! partition). Run them:
//!
//! ```text
//! cargo build -p evocrawl-sidecar
//! cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_pp -- --ignored --nocapture
//! ```
//!
//! Uses the installed `google-chrome`/`chromium` (set `EVOCRAWL_CHROME` to override) and an
//! in-process raw-tokio HTTP/1.1 loopback server (the established `tests/common` pattern) serving the
//! fixtures over an **in-scope** `127.0.0.1` origin — `file://` is denied by the egress gate (SEC-21).
//!
//! Fixtures / tests:
//!   - `/gadget`      -> dom_pp_gadget.html: BOTH kinds fire. kind (a) `dom: prototype-pollution-source`
//!     Firm (the sentinel caught the live `Object.prototype[K]` write); kind (b) a
//!     `prototypePollution -> innerHTML` taint finding with a per-candidate-executed `gadget_chain`.
//!   - `/source_only` -> dom_pp_source_only.html: kind-(b) FIRING control. Source primitive fires but
//!     NO gadget consumes it; an unrelated load XSS sets the per-run `xss_execution=true`. Kind (b)
//!     stays `executed=false` / not Firm.
//!   - `/benign`      -> dom_pp_benign.html: kind-(a) FIRING control. No PP sink at all; an unrelated
//!     load XSS sets the per-run stamp. The source sentinel NEVER fires -> NotObserved.
//!   - `/pp_leak`     -> dom_pp_leak.html: SC3 cross-eval isolation probe (localStorage carryover).
//!
//! Set-membership assertions, never order; NOT in the default gate; net-free (loopback only).
#![cfg(feature = "sidecar")]

use std::path::PathBuf;

use evocrawl::detect::findings::Confidence;
use evocrawl::evo::{Executor, Sequence, SidecarExecutor};
use evocrawl::sidecar_proto::WirePolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const GADGET: &str = include_str!("fixtures/dom_pp_gadget.html");
const SOURCE_ONLY: &str = include_str!("fixtures/dom_pp_source_only.html");
const BENIGN: &str = include_str!("fixtures/dom_pp_benign.html");
const LEAK: &str = include_str!("fixtures/dom_pp_leak.html");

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
                let body = if path.starts_with("/gadget") {
                    Some(GADGET)
                } else if path.starts_with("/source_only") {
                    Some(SOURCE_ONLY)
                } else if path.starts_with("/benign") {
                    Some(BENIGN)
                } else if path.starts_with("/pp_leak") {
                    Some(LEAK)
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

/// DOMSINK-04 (both kinds) / ✎RT-B1: `/gadget` fires BOTH kinds per-candidate. Kind (a): a
/// `ProtoPollutionFinding` of KIND `"dom: prototype-pollution-source"`, `Firm`. Kind (b): a
/// `prototypePollution -> innerHTML` taint finding with a `prototype-pollution` gadget step
/// `executed=true`, tiered per-candidate `Firm`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_pp -- --ignored --nocapture"]
async fn pp_gadget_fires_both_kinds_per_candidate_firm() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/gadget");

    let mut exec =
        SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2116).expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let pp = exec.proto_pollution_findings().to_vec();
    let taint = exec.taint_findings().to_vec();
    eprintln!("[p116] pp source findings = {pp:?}\n[p116] taint findings = {taint:?}");
    assert!(!exec.failed(), "sidecar reported a failure");

    // kind (a): a prototype-pollution SOURCE finding, Firm (the sentinel caught the live write).
    let src = pp
        .iter()
        .find(|f| f.confidence == Confidence::Firm)
        .expect("a Firm dom: prototype-pollution-source finding was recorded");
    assert_eq!(
        evocrawl::evo::ProtoPollutionFinding::KIND,
        "dom: prototype-pollution-source"
    );
    eprintln!("[p116] Firm PP source key = {}", src.key);

    // kind (b): a prototypePollution gadget CHAIN reaching innerHTML, per-candidate executed -> Firm.
    let gadget = taint
        .iter()
        .find(|f| f.source == "prototypePollution" && !f.gadget_chain.is_empty())
        .expect("a prototypePollution gadget flow with a gadget_chain was recorded");
    assert_eq!(gadget.sink, "innerHTML", "the polluted value reached the innerHTML sink");
    assert!(
        gadget
            .gadget_chain
            .iter()
            .any(|g| g.executed && g.family == "prototype-pollution"),
        "at least one per-candidate prototype-pollution gadget step executed __xss for its OWN probe: {:?}",
        gadget.gadget_chain
    );
    assert_eq!(
        gadget.confidence,
        Confidence::Firm,
        "a per-candidate executed PP gadget is Firm (per-candidate execution-gated, ✎RT-B1)"
    );
    exec.shutdown().await;
}

/// DOMSINK-04 / ✎RT-B1: kind-(b) FIRING negative control. The source primitive fires but NO gadget
/// consumes it, WHILE an unrelated load XSS makes `xss_execution=true`. Kind (b) MUST stay
/// `executed=false` / not Firm (a `prototype-pollution-gadget`/`NotObserved` cap). Turns RED if the
/// gadget oracle fires from the per-run stamp instead of the per-candidate delta.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_pp -- --ignored --nocapture"]
async fn pp_source_only_control_gadget_stays_notobserved() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/source_only");

    let mut exec =
        SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2116).expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let taint = exec.taint_findings().to_vec();
    let caps = exec.capabilities().to_vec();
    eprintln!("[p116] source_only taint = {taint:?}\n[p116] caps = {caps:?}\n[p116] xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");

    // The unrelated load XSS fired -> the per-run stamp is set (the whole point of the control).
    assert!(
        !exec.execution_xss().is_empty(),
        "the unrelated load-time XSS must fire so the per-run xss_execution is TRUE (control premise)"
    );
    // Yet NO PP gadget chain is Firm and no recorded PP gadget step executed.
    let firm_gadget = taint
        .iter()
        .any(|f| f.source == "prototypePollution" && !f.gadget_chain.is_empty() && f.confidence == Confidence::Firm);
    assert!(
        !firm_gadget,
        "no PP gadget may be Firm when no gadget consumes the polluted value, despite xss_execution=true: {taint:?}"
    );
    assert!(
        taint
            .iter()
            .filter(|f| f.source == "prototypePollution")
            .all(|f| f.gadget_chain.iter().all(|g| !g.executed)),
        "every recorded PP gadget step must be executed=false in the control: {taint:?}"
    );
    assert!(
        caps.iter()
            .any(|c| c.family == "prototype-pollution-gadget" && c.status == "NotObserved"),
        "a prototype-pollution-gadget/NotObserved capability row must be recorded: {caps:?}"
    );
    exec.shutdown().await;
}

/// DOMSINK-04 / ✎RT-B1: kind-(a) FIRING negative control. No PP sink at all, WHILE an unrelated load
/// XSS makes `xss_execution=true`. The source sentinel MUST never fire -> NO `ProtoPollutionFinding`,
/// a `prototype-pollution-source`/`NotObserved` cap. Turns RED if the SOURCE oracle reports pollution
/// from the per-run stamp rather than the accessor sentinel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_pp -- --ignored --nocapture"]
async fn pp_benign_control_source_stays_notobserved() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/benign");

    let mut exec =
        SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2116).expect("spawn sidecar");
    let _o = exec.evaluate(&Sequence::new(vec![])).await;
    let pp = exec.proto_pollution_findings().to_vec();
    let caps = exec.capabilities().to_vec();
    eprintln!("[p116] benign pp = {pp:?}\n[p116] caps = {caps:?}\n[p116] xss = {:?}", exec.execution_xss());
    assert!(!exec.failed(), "sidecar reported a failure");

    assert!(
        !exec.execution_xss().is_empty(),
        "the unrelated load-time XSS must fire so the per-run xss_execution is TRUE (control premise)"
    );
    // NO prototype-pollution SOURCE finding despite the per-run stamp — the sentinel never fired.
    assert!(
        pp.is_empty(),
        "no prototype-pollution-source finding may be recorded without an observed Object.prototype write, despite xss_execution=true: {pp:?}"
    );
    assert!(
        caps.iter()
            .any(|c| c.family == "prototype-pollution-source" && c.status == "NotObserved"),
        "a prototype-pollution-source/NotObserved capability row must be recorded: {caps:?}"
    );
    exec.shutdown().await;
}

/// SC3 / SEC-21 (P113 isolation, load-bearing here): prototype-pollution state does NOT leak across
/// evals. Two sequences against `/pp_leak` with ONE executor; a fresh incognito context per sequence
/// (P113 DEC-113-1) means the localStorage carryover key set in sequence 1 does NOT survive into
/// sequence 2 — so the distinctive `LEAK:pp_carryover` sentinel NEVER fires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real Chrome + built evocrawl-sidecar; run: cargo build -p evocrawl-sidecar && cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_pp -- --ignored --nocapture"]
async fn pp_state_does_not_leak_across_evals() {
    let bin = sidecar_bin();
    assert!(bin.exists(), "build the sidecar first (looked at {bin:?})");
    let port = spawn_fixture_server().await;
    let url = format!("http://127.0.0.1:{port}/pp_leak");

    let mut exec =
        SidecarExecutor::spawn(bin.to_str().unwrap(), url, policy(port), 2116).expect("spawn sidecar");
    // Two sequences against the SAME pollutable page. If the browser context carried over, sequence 2
    // would see the localStorage key and fire the LEAK sentinel.
    let _o1 = exec.evaluate(&Sequence::new(vec![])).await;
    let _o2 = exec.evaluate(&Sequence::new(vec![])).await;
    assert!(!exec.failed(), "sidecar reported a failure");
    let details: Vec<String> = exec
        .execution_xss()
        .iter()
        .flat_map(|x| x.detail.clone())
        .collect();
    eprintln!("[p116] leak-probe execution details = {details:?}");
    assert!(
        !details.iter().any(|d| d.contains("LEAK:pp_carryover")),
        "prototype-pollution / localStorage state must NOT leak across evals (fresh incognito context per sequence, SEC-21): {details:?}"
    );
    // Non-vacuity: the fixture is a genuine PP page (a Firm source finding is observed at least once).
    assert!(
        exec.proto_pollution_findings()
            .iter()
            .any(|f| f.confidence == Confidence::Firm),
        "the /pp_leak fixture must be a genuine PP page (a Firm source finding is expected)"
    );
    exec.shutdown().await;
}
