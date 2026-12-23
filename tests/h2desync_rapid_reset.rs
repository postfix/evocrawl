//! v16.0 P94 (H2DESYNC-03) — rapid-reset resilience observation, NET-FREE real-path controls.
//!
//! Complements the pure verdict-fn unit tests (`src/detect/h2desync/contract.rs`, which flip
//! `Degraded`↔`NotObserved` on synthetic outcome vectors) with loopback real-path controls that drive
//! the REAL `RapidResetResilienceDetector` through the ONE gated door:
//!   (a) **PolicyBlocked without `--allow-destructive`** — the destructive gate blocks the reset storm
//!       and NO burst leaves; the family renders `policy_blocked` (never a false clean).
//!   (b) **real-path non-starvation** — running the detector's warming + control/storm/follow-up bursts
//!       (allow_destructive) leaves the shared detect budget BYTE-UNTOUCHED: every unit was drawn from
//!       the reserved `RapidResetBudget` partition (the non-starvation MECHANISM, not a name).
//!   (c) **healthy origin ⇒ NotObserved** — against a well-behaved h1 fixture the follow-up burst does
//!       not degrade vs the control ⇒ no finding (the discriminating real-path negative control).
//!
//!   cargo test --features h2probe --test h2desync_rapid_reset
#![cfg(feature = "h2probe")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::Detector;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::Confidence;
use evocrawl::detect::h2desync::{
    FAMILY_RAPID_RESET, RapidResetKnobs, RapidResetResilienceDetector,
};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

/// A NET-FREE well-behaved HTTP/1.1 fixture: reads the request, writes a fixed `200`, closes.
async fn spawn_h1() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = b"ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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

/// Build a Harness scoped to the loopback base, with the given destructive policy + shared detect
/// budget. The reserved rapid-reset partition is internal to the detector.
fn harness_for(base: &str, allow_destructive: bool, detect_budget: usize) -> Harness {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn origin_candidate(base: &str) -> Candidate {
    let url = format!("{base}/");
    Candidate {
        method: "GET".to_string(),
        url: url.clone(),
        locus: Locus::QueryParam("_h2probe".to_string()),
        endpoint_template: url,
    }
}

fn coverage_status(det: &RapidResetResilienceDetector) -> String {
    let cov = det.family_coverage();
    assert_eq!(cov.len(), 1);
    assert_eq!(cov[0].family, FAMILY_RAPID_RESET);
    serde_json::to_value(&cov[0]).unwrap()["status"]
        .as_str()
        .unwrap()
        .to_string()
}

/// (a) Without `--allow-destructive` the reset storm is destructive-gated: the family renders
/// `policy_blocked`, NO finding, and NO burst leaves.
#[tokio::test]
async fn policy_blocked_without_allow_destructive() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    let harness = harness_for(&base, /* allow_destructive */ false, 64);

    let findings = det.run(&origin_candidate(&base), &harness).await.unwrap();
    assert!(
        findings.is_empty(),
        "PolicyBlocked path must emit no finding"
    );
    assert_eq!(
        coverage_status(&det),
        "policy_blocked",
        "a reset storm is destructive-gated — blocked without --allow-destructive"
    );
}

/// (b) REAL-PATH NON-STARVATION: the detector's warming + control/storm/follow-up bursts draw ONLY
/// from the reserved `RapidResetBudget` partition, so the shared detect budget is byte-untouched.
#[tokio::test]
async fn real_path_burst_does_not_starve_the_shared_detect_budget() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    // A deliberately tiny shared detect budget: a burst that drew from it would exhaust it instantly.
    let detect_budget = 4usize;
    let harness = harness_for(&base, /* allow_destructive */ true, detect_budget);

    let _ = det.run(&origin_candidate(&base), &harness).await.unwrap();

    // The reset storm ran (destructive allowed) — but the shared detect budget is UNTOUCHED: every
    // send metered the reserved partition, never `config.budget` (the non-starvation mechanism).
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_budget,
        "the shared detect budget must be byte-untouched by a real rapid-reset burst"
    );
    // The family was actually probed (not blocked, not unavailable).
    let status = coverage_status(&det);
    assert!(
        status == "not_observed" || status == "degraded" || status == "unassessed",
        "expected a probed status after a real burst, got {status}"
    );
}

/// (c) HEALTHY ORIGIN, REAL-PATH WIRING: the bursts run end-to-end through the gate (never
/// `policy_blocked` / `unavailable`) and the verdict NEVER escalates past the observational ceiling —
/// any finding is a Tentative `rapid-reset`, NEVER a confirmed vuln. The exact healthy verdict is
/// inherently network-timing-dependent (WHY the family tops out at `Degraded`); its determinism is
/// proven by the PURE `contract.rs` verdict tests, so this loopback test asserts only the robust
/// real-path invariants.
#[tokio::test]
async fn healthy_origin_real_path_never_confirms_a_vuln() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    let harness = harness_for(&base, /* allow_destructive */ true, 256);

    let findings = det.run(&origin_candidate(&base), &harness).await.unwrap();
    let status = coverage_status(&det);
    // The burst path executed through the gate — never blocked, never unavailable.
    assert!(
        status == "not_observed" || status == "degraded",
        "a healthy real-path burst renders not_observed (or degraded under load), got {status}"
    );
    // Degraded is the CEILING: any finding is the observational Tentative rapid-reset, never a
    // confirmed vuln (never Firm).
    if status == "not_observed" {
        assert!(findings.is_empty(), "NotObserved must emit no finding");
    }
    for f in &findings {
        assert_eq!(f.kind, FAMILY_RAPID_RESET);
        assert_eq!(
            f.confidence,
            Confidence::Tentative,
            "rapid-reset never confirms a vuln (never Firm)"
        );
    }
}

// ── what reaches the wire (frame counts) ─────────────────────────────────────────────────────────

/// Frames the client sent, counted by a TCP front that parses the HTTP/2 client byte stream.
#[derive(Default)]
struct Frames {
    headers: AtomicUsize,
    rst_stream: AtomicUsize,
    connections: AtomicUsize,
}

impl Frames {
    fn snap(&self) -> (usize, usize) {
        (
            self.headers.load(Ordering::SeqCst),
            self.rst_stream.load(Ordering::SeqCst),
        )
    }
}

/// An h2c origin that answers every request `200`, behind a front that counts the HEADERS and
/// RST_STREAM frames of the client.
async fn spawn_counting_h2c() -> (u16, Arc<Frames>) {
    spawn_counting_h2c_after(0).await
}

/// [`spawn_counting_h2c`] whose origin waits `delay_ms` before it answers, so a stream that is
/// dropped meanwhile is reset while it is still open.
async fn spawn_counting_h2c_after(delay_ms: u64) -> (u16, Arc<Frames>) {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = backend.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(sock).await else {
                    return;
                };
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        if delay_ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        }
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut stream) = respond.send_response(resp, false) {
                            let _ = stream.send_data(bytes::Bytes::from_static(b"ok"), true);
                        }
                    });
                }
            });
        }
    });
    let frames = Arc::new(Frames::default());
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = front.local_addr().unwrap().port();
    let counted = frames.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = front.accept().await {
            let counted = counted.clone();
            counted.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let server = tokio::net::TcpStream::connect(("127.0.0.1", backend_port))
                    .await
                    .unwrap();
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                });
                // client -> server: forward and parse (24-byte preface, then 9-byte frame headers)
                let mut pending: Vec<u8> = Vec::new();
                let mut preface_left = 24usize;
                let mut skip = 0usize; // payload bytes of the current frame still to pass
                let mut buf = [0u8; 8192];
                while let Ok(n) = cr.read(&mut buf).await {
                    if n == 0 || sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let mut data = &buf[..n];
                    let take = preface_left.min(data.len());
                    preface_left -= take;
                    data = &data[take..];
                    while !data.is_empty() {
                        if skip > 0 {
                            let t = skip.min(data.len());
                            skip -= t;
                            data = &data[t..];
                            continue;
                        }
                        let need = 9 - pending.len();
                        let t = need.min(data.len());
                        pending.extend_from_slice(&data[..t]);
                        data = &data[t..];
                        if pending.len() == 9 {
                            let len = ((pending[0] as usize) << 16)
                                | ((pending[1] as usize) << 8)
                                | pending[2] as usize;
                            match pending[3] {
                                1 => {
                                    counted.headers.fetch_add(1, Ordering::SeqCst);
                                }
                                3 => {
                                    counted.rst_stream.fetch_add(1, Ordering::SeqCst);
                                }
                                _ => {}
                            }
                            skip = len;
                            pending.clear();
                        }
                    }
                }
            });
        }
    });
    (port, frames)
}

/// A harness whose client speaks h2 over cleartext (prior knowledge), so the bursts are h2 streams on
/// one connection as they are over TLS with ALPN.
fn h2c_harness(base: &str, per_sec: u32) -> Harness {
    // The product's window is 2 ms on an idle host, scaled up with the lag measured before the
    // storm; a stall after that measurement may leave a stream unwritten, which the storm does not
    // promise to prevent. These tests assert that every stream is opened, so they raise the floor
    // above any plausible scheduling delay (and below the slow origin's 500 ms answer). The scaling
    // itself is covered by the `storm_window` unit tests in `src/detect/harness.rs`.
    evocrawl::detect::harness::set_storm_window_floor(std::time::Duration::from_millis(200));
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(per_sec),
        budget: Arc::new(AtomicUsize::new(256)),
        budget_max: 256,
    });
    let client = evocrawl::fetch::build_h2_prior_knowledge_client().unwrap();
    Harness {
        config,
        identity: Arc::new(Identity::anonymous_with_client(client).unwrap()),
    }
}

/// The frames of one phase: (HEADERS, RST_STREAM) sent by the client during `f`.
async fn phase<F: std::future::Future>(frames: &Frames, f: F) -> (usize, usize) {
    let before = frames.snap();
    let _ = f.await;
    // the front parses on its own task: give it a moment to see the last bytes
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let after = frames.snap();
    (after.0 - before.0, after.1 - before.1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, not a check: prints the frames of each phase (cargo test -- --ignored --nocapture)"]
async fn probe_storm_frames() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for per_sec in [0u32, 1] {
        let (port, frames) = spawn_counting_h2c().await;
        let base = format!("http://127.0.0.1:{port}");
        let harness = h2c_harness(&base, per_sec);
        let cand = origin_candidate(&base);
        let budget = evocrawl::detect::harness::EnumBudget::new(1000);
        let k = 5;
        let warm = phase(&frames, harness.rapid_reset_burst(&cand, 2, false, &budget)).await;
        let control = phase(&frames, harness.rapid_reset_burst(&cand, k, false, &budget)).await;
        let storm = phase(&frames, harness.rapid_reset_burst(&cand, k, true, &budget)).await;
        let follow = phase(&frames, harness.rapid_reset_burst(&cand, k, false, &budget)).await;
        eprintln!(
            "FRAMES rate={per_sec} k={k} connections={} (HEADERS,RST_STREAM): warm(2)={warm:?} control={control:?} storm={storm:?} follow_up={follow:?}",
            frames.connections.load(Ordering::SeqCst)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, not a check: how many polls open and reset the streams"]
async fn probe_storm_variants() {
    use futures::future::{Either, join_all, select};
    let _ = rustls::crypto::ring::default_provider().install_default();
    for (variant, polls, k) in [
        ("poll_once", 1usize, 5usize),
        ("polls_3", 3, 5),
        ("polls_3", 3, 10),
        ("polls_5", 5, 10),
        ("polls_10", 10, 10),
    ] {
        let mut runs = Vec::new();
        for _ in 0..8 {
            let (port, frames) = spawn_counting_h2c().await;
            let base = format!("http://127.0.0.1:{port}");
            let harness = h2c_harness(&base, 0);
            let cand = origin_candidate(&base);
            let budget = evocrawl::detect::harness::EnumBudget::new(1000);
            let _ = harness.rapid_reset_burst(&cand, 2, false, &budget).await; // warm
            let h = &harness;
            let c = &cand;
            let storm = (0..k).map(|_| async move {
                let send = h.inject_as(&h.identity, c, "");
                futures::pin_mut!(send);
                let mut left = polls;
                loop {
                    let tick: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
                        if left > 1 {
                            Box::pin(tokio::task::yield_now())
                        } else {
                            Box::pin(futures::future::ready(()))
                        };
                    match select(&mut send, tick).await {
                        Either::Left(_) => break,
                        Either::Right(_) => {
                            left -= 1;
                            if left == 0 {
                                break;
                            }
                        }
                    }
                }
            });
            runs.push(phase(&frames, join_all(storm)).await);
        }
        eprintln!("VARIANT {variant} polls={polls} k={k}: 8 runs (HEADERS,RST_STREAM)={runs:?}");
    }
}

// ── a rate limit: the family must not claim a storm that was not sent ────────────────────────────

/// With a rate limit nothing is sent (the limiter would space the concurrent burst, and a polled-once
/// storm would stop in the limiter), and the family says "unassessed" with the rate limit as the
/// reason, never "not_observed" and never a finding from the limiter's own latency.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limit_sends_nothing_and_the_family_is_unassessed_because_of_it() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (port, frames) = spawn_counting_h2c().await;
    let base = format!("http://127.0.0.1:{port}");
    let harness = h2c_harness(&base, 20);
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    let findings = det.run(&origin_candidate(&base), &harness).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(findings.is_empty());
    assert_eq!(
        frames.snap(),
        (0, 0),
        "no stream may be opened under a rate limit"
    );
    let cov = serde_json::to_value(&det.family_coverage()[0]).unwrap();
    assert_eq!(cov["status"], "unassessed", "{cov}");
    assert!(
        cov["note"].as_str().unwrap().contains("rate limit"),
        "{cov}"
    );
}

/// Without a rate limit the bursts are sent as before (control, storm, follow-up reach the wire).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_rate_limit_the_bursts_are_still_sent() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (port, frames) = spawn_counting_h2c().await;
    let base = format!("http://127.0.0.1:{port}");
    let harness = h2c_harness(&base, 0);
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    let _ = det.run(&origin_candidate(&base), &harness).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // warming + control + follow-up are completed GETs: at least those streams were opened
    assert!(
        frames.snap().0 >= 2 * RapidResetKnobs::default().k,
        "{:?}",
        frames.snap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, not a check: a time limit instead of one poll"]
async fn probe_storm_time_limit() {
    use futures::future::join_all;
    let _ = rustls::crypto::ring::default_provider().install_default();
    for (ms, k) in [(2u64, 5usize), (2, 10), (10, 10)] {
        let mut runs = Vec::new();
        for _ in 0..8 {
            let (port, frames) = spawn_counting_h2c().await;
            let base = format!("http://127.0.0.1:{port}");
            let harness = h2c_harness(&base, 0);
            let cand = origin_candidate(&base);
            let budget = evocrawl::detect::harness::EnumBudget::new(1000);
            let _ = harness.rapid_reset_burst(&cand, 2, false, &budget).await;
            let (h, c) = (&harness, &cand);
            let storm = (0..k).map(|_| async move {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(ms),
                    h.inject_as(&h.identity, c, ""),
                )
                .await;
            });
            runs.push(phase(&frames, join_all(storm)).await);
        }
        eprintln!("TIMELIMIT {ms}ms k={k}: 8 runs (HEADERS,RST_STREAM)={runs:?}");
    }
}

// ── the storm reaches the wire ───────────────────────────────────────────────────────────────────

/// The frames of `runs` storms of `k` streams, each after a warming burst on a fresh connection.
async fn storms(delay_ms: u64, k: usize, runs: usize) -> Vec<(usize, usize)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut out = Vec::new();
    for _ in 0..runs {
        let (port, frames) = spawn_counting_h2c_after(delay_ms).await;
        let base = format!("http://127.0.0.1:{port}");
        let harness = h2c_harness(&base, 0);
        let cand = origin_candidate(&base);
        let budget = evocrawl::detect::harness::EnumBudget::new(1000);
        let _ = harness.rapid_reset_burst(&cand, 2, false, &budget).await;
        // The front parses on its own task: the HEADERS of the warming burst may not be counted yet,
        // and would then be counted into the storm. Both are completed requests, so wait for them.
        let waited = std::time::Instant::now();
        while frames.snap().0 < 2 {
            assert!(
                waited.elapsed() < std::time::Duration::from_secs(30),
                "warming not counted"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        out.push(phase(&frames, harness.rapid_reset_burst(&cand, k, true, &budget)).await);
    }
    out
}

/// Before: each stream was polled once and dropped, and the poll returned `Pending` before the
/// HEADERS were written, so a storm of 5 opened 0 or 1 streams. Now each stream gets a short time
/// to reach the server: all `k` HEADERS arrive, and, against an origin that is still answering,
/// every one of them is followed by a RST_STREAM.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storm_opens_every_stream_and_resets_each_one() {
    // The origin answers after 500 ms, longer than the window of the storm can ever be (at most
    // 250 ms, it grows with the load of the host): a stream is dropped before its answer.
    for (i, frames) in storms(500, 5, 8).await.into_iter().enumerate() {
        assert_eq!(frames, (5, 5), "run {i}: (HEADERS, RST_STREAM)");
    }
}

/// Against an origin that answers at once, every stream is still opened (a stream answered within
/// the time it was given needs no reset).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storm_opens_every_stream_against_a_fast_origin() {
    for (i, frames) in storms(0, 5, 8).await.into_iter().enumerate() {
        assert_eq!(frames.0, 5, "run {i}: HEADERS (RST_STREAM {})", frames.1);
    }
}

/// A runtime that is stalled when the storm starts (a task that blocks its thread for 40 ms, queued
/// first) is a host that is slow to write the streams. Here the 200 ms floor that `h2c_harness`
/// sets (`set_storm_window_floor`) keeps the window open until every stream reaches the server; it
/// is the floor, not the scaling of the window with the lag, that makes this test pass. (A fixed
/// 2 ms window had expired before the first stream was written.) The scaling with the lag is
/// covered by the `storm_window` unit tests in `src/detect/harness.rs`. A stall that starts after
/// the lag was measured is not covered.
#[tokio::test(flavor = "current_thread")]
async fn a_storm_on_a_stalled_runtime_still_opens_every_stream() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for run in 0..4 {
        let (port, frames) = spawn_counting_h2c_after(0).await;
        let base = format!("http://127.0.0.1:{port}");
        let harness = h2c_harness(&base, 0);
        let cand = origin_candidate(&base);
        let budget = evocrawl::detect::harness::EnumBudget::new(1000);
        let _ = harness.rapid_reset_burst(&cand, 2, false, &budget).await;
        let hog = tokio::spawn(async { std::thread::sleep(std::time::Duration::from_millis(40)) });
        let (headers, _) = phase(&frames, harness.rapid_reset_burst(&cand, 5, true, &budget)).await;
        hog.await.unwrap();
        assert_eq!(headers, 5, "run {run}: HEADERS");
    }
}
