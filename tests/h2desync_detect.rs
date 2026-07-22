//! v16.0 P92 (H2-03 / H2DESYNC-01) — hidden-h2 discovery + h2→h1 downgrade fingerprint, NET-FREE.
//!
//! Loopback firing controls that complement the pure verdict-fn unit tests (in-module):
//!   (a) **hidden-h2** — the REAL [`HiddenH2Detector`] driven through the ONE gated door:
//!       against a NET-FREE h2c (prior-knowledge, cleartext) fixture the probe reads back `HTTP/2.0`
//!       ⇒ ONE `DiscoveryOnly` finding (FIRES); against a raw HTTP/1.1 fixture the prior-knowledge
//!       handshake fails ⇒ NO finding (the discriminating negative control — proves it does not
//!       false-fire).
//!   (b) **downgrade** — the real version-readback → verdict pipeline: the h2 leg (prior-knowledge
//!       h2c) reads back `HTTP/2.0`, the h1-pinned leg reads back `HTTP/1.1`; a genuine status/header
//!       delta across the two real legs ⇒ `downgrade_verdict` == `Diverges` (FIRES). The non-divergent
//!       negative control is the deterministic in-module unit test.
//!
//!   cargo test --features h2probe --test h2desync_detect
#![cfg(feature = "h2probe")]

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use bytes::Bytes;
use http::Response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::h2desync::downgrade::normalized_header_delta;
use evocrawl::detect::h2desync::{
    downgrade_verdict, DowngradeSignals, DowngradeVerdict, HiddenH2Detector,
};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::Detector;
use evocrawl::fetch::build_h1_pinned_client;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── NET-FREE fixtures (mirror tests/h2probe_transport.rs) ────────────────────────

/// A NET-FREE h2c (HTTP/2 cleartext, prior-knowledge) fixture: each connection runs an `h2` server
/// handshake and answers every request `200` + a small DATA body. No TLS.
async fn spawn_h2c() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(sock).await else {
                    return;
                };
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let resp = Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut stream) = respond.send_response(resp, false) {
                        let _ = stream.send_data(Bytes::from_static(b"h2c-ok"), true);
                    }
                }
            });
        }
    });
    port
}

/// A NET-FREE raw HTTP/1.1 fixture: reads the request, writes a fixed `200` with a `content-length`.
async fn spawn_h1() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = b"h1-ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

/// Build a read-only Harness scoped to the loopback base (in-scope, no destructive, small budget).
fn harness_for(base: &str) -> Harness {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(64)),
        budget_max: 64,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn get_candidate(url: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::QueryParam("_h2probe".to_string()),
        endpoint_template: url.to_string(),
    }
}

// ── (a) hidden-h2 live firing control ────────────────────────────────────────────

/// The REAL hidden-h2 detector, driven through the gated door, FIRES on an h2c origin: a benign
/// prior-knowledge GET negotiates h2 (`HarnessResult.version == "HTTP/2.0"`) ⇒ one DiscoveryOnly
/// finding. Read-classified GET ⇒ passes gate 2 WITHOUT --allow-destructive.
#[tokio::test]
async fn hidden_h2_detector_fires_on_h2c_origin() {
    let port = spawn_h2c().await;
    let base = format!("http://127.0.0.1:{port}");
    let harness = harness_for(&base);
    let detector = HiddenH2Detector::new();
    let cand = get_candidate(&format!("{base}/"));

    let findings = detector.run(&cand, &harness).await.expect("gated probe");
    assert_eq!(findings.len(), 1, "hidden-h2 must fire on an h2c origin");
    assert_eq!(findings[0].kind, "hidden-h2");

    let cov = detector.family_coverage();
    let v = serde_json::to_value(&cov[0]).unwrap();
    assert_eq!(v["status"], "discovery_only");
}

/// FIRING NEGATIVE CONTROL: an h1-only origin cannot complete the prior-knowledge h2 handshake ⇒ the
/// gated send errs ⇒ NO hidden-h2 finding (proves the detector discriminates, never a false clean).
#[tokio::test]
async fn hidden_h2_detector_does_not_fire_on_h1_origin() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let harness = harness_for(&base);
    let detector = HiddenH2Detector::new();
    let cand = get_candidate(&format!("{base}/"));

    let findings = detector.run(&cand, &harness).await.expect("gated probe");
    assert!(findings.is_empty(), "hidden-h2 must NOT fire on an h1-only origin");

    let cov = detector.family_coverage();
    let v = serde_json::to_value(&cov[0]).unwrap();
    assert_eq!(v["status"], "not_observed");
    assert_ne!(v["status"], "not_present");
}

// ── (b) downgrade real version-readback → verdict pipeline ───────────────────────

/// The h2-vs-h1 differential over the REAL version-pinned legs: the prior-knowledge h2c leg reads
/// back `HTTP/2.0`, the `http1_only` leg reads back `HTTP/1.1`, and a genuine status/header delta
/// across the two real fixtures survives benign normalization ⇒ `downgrade_verdict == Diverges`
/// (FIRES). Proves the `HarnessResult.version` + header readback drives the verdict on real
/// negotiation (the non-divergent negative control is the deterministic in-module unit test).
#[tokio::test]
async fn downgrade_pipeline_diverges_on_real_h2_vs_h1_legs() {
    let h2_port = spawn_h2c().await;
    let h1_port = spawn_h1().await;
    let h2_base = format!("http://127.0.0.1:{h2_port}");
    let h1_base = format!("http://127.0.0.1:{h1_port}");

    // h2 leg — prior-knowledge h2c through the gated door.
    let h2_harness = harness_for(&h2_base);
    let h2_client = evocrawl::fetch::build_h2_prior_knowledge_client().unwrap();
    let h2_id = Identity::anonymous_with_client(h2_client).unwrap();
    let h2_res = h2_harness
        .inject_as(&h2_id, &get_candidate(&format!("{h2_base}/")), "")
        .await
        .expect("h2 leg");

    // h1 leg — the http1_only-pinned twin (a SEPARATE pinned client — MAJOR-2).
    let h1_harness = harness_for(&h1_base);
    let h1_client = build_h1_pinned_client().unwrap();
    let h1_id = Identity::anonymous_with_client(h1_client).unwrap();
    let h1_res = h1_harness
        .inject_as(&h1_id, &get_candidate(&format!("{h1_base}/")), "")
        .await
        .expect("h1 leg");

    assert_eq!(h2_res.version, "HTTP/2.0", "h2 leg must read back HTTP/2.0");
    assert_eq!(h1_res.version, "HTTP/1.1", "h1 leg must read back HTTP/1.1");

    let normalized_divergence = h2_res.status != h1_res.status
        || normalized_header_delta(&h2_res.headers, &h1_res.headers);
    let signals = DowngradeSignals {
        h2_ok: true,
        h1_ok: true,
        h2_version: h2_res.version.clone(),
        h1_version: h1_res.version.clone(),
        raw_divergence: h2_res.status != h1_res.status || h2_res.headers != h1_res.headers,
        normalized_divergence,
    };
    // The h1 fixture returns content-type/content-length; the h2c fixture does not ⇒ a genuine,
    // normalization-surviving header delta ⇒ the differential fingerprint FIRES.
    assert!(normalized_divergence, "real legs diverge after normalization");
    assert_eq!(downgrade_verdict(&signals), DowngradeVerdict::Diverges);
}
