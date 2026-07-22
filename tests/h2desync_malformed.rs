//! v16.0 P94 (H2DESYNC-04) — honest `Unavailable` for the malformed smuggling/DoS families +
//! the empirical WALL PROOF + the passive-fingerprint ceiling. NET-FREE.
//!
//!   (a) Each malformed family (`h2.CL` / `h2.TE` / `h2-header-injection` / `h2-pseudo-injection` /
//!       `continuation-flood` / `rapid-reset-vuln-confirm`) renders `Unavailable` with a precise
//!       source-cited one-line note (raw h2 frame control required; the one gated well-behaved client
//!       cannot emit it; a raw codec = a banned second egress). CWE-444 (smuggling) / CWE-400 (DoS) /
//!       CWE-113 (CRLF), NEVER CWE-840.
//!   (b) THE WALL PROOF (the permanent H2DESYNC-04 negative control, reusing P91's mechanism): through
//!       the gated well-behaved client a contradictory `content-length` + `transfer-encoding: chunked`
//!       pair is rejected/normalized — the CL/TE ambiguity a smuggle requires NEVER crosses the wire.
//!   (c) The passive version-fingerprint CEILING for the DoS families is `NotObserved` — never an
//!       active flood (a behaviour assertion, not a network test).
//!
//!   cargo test --features h2probe --test h2desync_malformed
#![cfg(feature = "h2probe")]

use std::sync::Arc;

use bytes::Bytes;
use http::Response;
use parking_lot::Mutex;
use tokio::net::TcpListener;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::h2desync::{
    passive_dos_fingerprint_ceiling, reserved_detectors, RESERVED_H2DESYNC_FAMILIES,
};

/// The H2DESYNC-04 malformed/DoS families that MUST render `Unavailable` this milestone.
const MALFORMED_FAMILIES: &[&str] = &[
    "h2.CL",
    "h2.TE",
    "h2-header-injection",
    "h2-pseudo-injection",
    "continuation-flood",
    "rapid-reset-vuln-confirm",
];

// ── (a) each malformed family renders Unavailable with a source-cited note ────────

#[test]
fn each_malformed_family_renders_unavailable_with_a_sourced_note() {
    // Every malformed family is still reserved (no real oracle — a raw frame codec would be a banned
    // second egress).
    for &fam in MALFORMED_FAMILIES {
        assert!(
            RESERVED_H2DESYNC_FAMILIES.contains(&fam),
            "malformed family {fam} must stay reserved (Unavailable)"
        );
    }
    // rapid-reset is NOT here — it is the real Degraded oracle after P94.
    assert!(!MALFORMED_FAMILIES.contains(&"rapid-reset"));

    let mut seen = std::collections::HashSet::new();
    for d in reserved_detectors() {
        if !MALFORMED_FAMILIES.contains(&d.name()) {
            continue;
        }
        seen.insert(d.name().to_string());
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1);
        let v = serde_json::to_value(&cov[0]).unwrap();
        assert_eq!(v["status"], "unavailable", "{} must be Unavailable", d.name());
        let note = v["note"].as_str().unwrap();
        assert!(note.contains("Unavailable"), "{} note must state Unavailable: {note}", d.name());
        assert!(note.contains("CWE-"), "{} note must carry a CWE: {note}", d.name());
        assert!(!note.contains("CWE-840"), "CWE-840 is PROHIBITED: {note}");
    }
    assert_eq!(
        seen.len(),
        MALFORMED_FAMILIES.len(),
        "every malformed family must ship a reserved Unavailable detector"
    );
}

// ── (b) THE WALL PROOF — a CL/TE contradiction cannot cross the wire ──────────────

#[derive(Default)]
struct Received {
    headers: Vec<(String, String)>,
}

/// A NET-FREE h2c fixture that records the received request headers.
async fn spawn_h2c_recording() -> (u16, Arc<Mutex<Received>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let rec = Arc::new(Mutex::new(Received::default()));
    let rec2 = rec.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let rec = rec2.clone();
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(sock).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    {
                        let mut g = rec.lock();
                        g.headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())
                            })
                            .collect();
                    }
                    let mut body = req.into_body();
                    while let Some(Ok(_chunk)) = body.data().await {}
                    let resp = Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut stream) = respond.send_response(resp, false) {
                        let _ = stream.send_data(Bytes::from_static(b"ok"), true);
                    }
                }
            });
        }
    });
    (port, rec)
}

fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn h2c_client() -> reqwest::Client {
    reqwest::Client::builder()
        .http2_prior_knowledge()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// THE WALL PROOF (H2DESYNC-04 negative control): a contradictory `content-length` +
/// `transfer-encoding: chunked` pair cannot be transmitted over h2 — `transfer-encoding` (an
/// h2-forbidden connection-specific header) is stripped/rejected, so the peer never sees the CL/TE
/// ambiguity a downgrade smuggle requires. This is WHY h2.CL / h2.TE render `Unavailable`.
#[tokio::test]
async fn contradictory_cl_te_is_walled_through_the_gated_client() {
    install_provider();
    let (port, rec) = spawn_h2c_recording().await;
    let base = format!("http://127.0.0.1:{port}");
    let client = h2c_client();

    let result = client
        .post(format!("{base}/probe"))
        .header("content-length", "0")
        .header("transfer-encoding", "chunked")
        .body("SMUGGLED")
        .send()
        .await;

    match result {
        Ok(resp) => {
            assert_eq!(resp.version(), http::Version::HTTP_2);
            let got = rec.lock();
            let te = got.headers.iter().any(|(k, _)| k == "transfer-encoding");
            assert!(
                !te,
                "WALL BREACH: `transfer-encoding` reached the h2 peer — the CL/TE ambiguity would be \
                 transmittable (h2.CL/h2.TE would no longer be honestly Unavailable). Received: {:?}",
                got.headers
            );
        }
        Err(_e) => { /* send rejected outright: the wall held at the client stack. */ }
    }
}

/// A CRLF-in-header-value request-line injection is rejected UPSTREAM by the `http` crate — the
/// builder never yields a sendable request. This is WHY h2-header-injection / h2-pseudo-injection
/// render `Unavailable`.
#[tokio::test]
async fn crlf_header_value_injection_is_walled() {
    install_provider();
    let (port, _rec) = spawn_h2c_recording().await;
    let base = format!("http://127.0.0.1:{port}");
    let client = h2c_client();

    let result = client
        .get(format!("{base}/probe"))
        .header("x-inject", "a\r\nGET /admin HTTP/1.1\r\nHost: x")
        .send()
        .await;

    assert!(
        result.is_err(),
        "CRLF in a header value MUST be rejected by the `http` crate before send — a request-line \
         injection via a header is not constructible"
    );
}

// ── (c) passive-fingerprint ceiling (behaviour, not a network test) ───────────────

/// The passive version-fingerprint CEILING for the DoS families (`continuation-flood`,
/// `rapid-reset-vuln-confirm`) is `NotObserved` — never an active flood. EvoCrawl builds NO active DoS
/// oracle (both render `Unavailable`), so the honest maximum a black-box scanner could reach is a
/// passive fingerprint, and it tops out here. A pure behaviour assertion (no network).
#[test]
fn passive_dos_fingerprint_ceiling_is_not_observed_never_active() {
    assert_eq!(passive_dos_fingerprint_ceiling(), CapabilityStatus::NotObserved);

    // No active DoS oracle exists: the two DoS families are served by the reserved Unavailable
    // no-op (no probe, no flood). Their reserved detectors render Unavailable.
    for dos in ["continuation-flood", "rapid-reset-vuln-confirm"] {
        let det = reserved_detectors()
            .into_iter()
            .find(|d| d.name() == dos)
            .unwrap_or_else(|| panic!("{dos} must be a reserved family"));
        let v = serde_json::to_value(&det.family_coverage()[0]).unwrap();
        assert_eq!(v["status"], "unavailable", "{dos} must be Unavailable (no active flood)");
    }
}
