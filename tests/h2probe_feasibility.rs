//! v16.0 P91 (H2DESYNC-02) — the net-free h2→h1 tunnelling FEASIBILITY SPIKE (FORK 1 decider).
//!
//! This resolves the load-bearing empirical unknown that gates P93: can the ONE gated h2 client
//! transmit ANY caller-influenced request-framing ambiguity a downgrading back-end could tunnel, and
//! is a self-canary observable? The two proofs below (net-free, over the h2c loopback fixture):
//!
//!   (i)  THE WALL PROOF — a contradictory `content-length` + `transfer-encoding` header pair is
//!        rejected/normalized by the `http`/`h2`/`hyper` stack: `transfer-encoding` (an h2-forbidden
//!        connection-specific header) NEVER reaches the peer, and a CRLF-in-header-value request-line
//!        injection is rejected upstream by the `http` crate. This becomes the permanent H2DESYNC-04
//!        negative control. The transmit side is WALLED.
//!   (ii) SELF-CANARY OBSERVABILITY — a `HTTP/1.1 …\r\n` canary in a DATA-frame body is planted and
//!        read back verbatim, BUT purely as ordinary body bytes: the h2 framing delivers it as a
//!        body, never as a reinterpretable request line, and (per (i)) no caller-influenced ambiguity
//!        can be transmitted to trigger a downgrade tunnel. Byte-echo is NOT a smuggle primitive.
//!
//! Verdict (recorded in SUMMARY.md as a typed `gate_result`): **infeasible** ⇒ P93 renders
//! `Unavailable`. See the module tail for the precise rationale.
//!
//!   cargo test --features h2probe --test h2probe_feasibility
#![cfg(feature = "h2probe")]

use std::sync::Arc;

use parking_lot::Mutex;

use bytes::Bytes;
use http::Response;
use tokio::net::TcpListener;

/// Received-request record the fixture captures so the wall proof can assert what ACTUALLY crossed
/// the wire (not merely that a send returned).
#[derive(Default)]
struct Received {
    headers: Vec<(String, String)>,
}

/// A NET-FREE h2c fixture that records the received request headers and answers with a canary DATA
/// body (`HTTP/1.1 …\r\n` embedded). No TLS.
async fn spawn_h2c_recording(canary: &'static [u8]) -> (u16, Arc<Mutex<Received>>) {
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
                    // Drain the request body so the client's send completes.
                    let mut body = req.into_body();
                    while let Some(Ok(_chunk)) = body.data().await {}
                    let resp = Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut stream) = respond.send_response(resp, false) {
                        let _ = stream.send_data(Bytes::from_static(canary), true);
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

// ── (i) THE WALL PROOF ──────────────────────────────────────────────────────────

/// A contradictory `content-length` + `transfer-encoding: chunked` pair cannot be transmitted over
/// h2: `transfer-encoding` (an h2-forbidden connection-specific header) is stripped/rejected, so the
/// peer never sees the CL/TE ambiguity a downgrade smuggle requires. THE WALL.
#[tokio::test]
async fn contradictory_cl_te_is_walled_on_h2() {
    install_provider();
    let (port, rec) = spawn_h2c_recording(b"ok").await;
    let base = format!("http://127.0.0.1:{port}");
    let client = h2c_client();

    let result = client
        .post(format!("{base}/probe"))
        .header("content-length", "0")
        .header("transfer-encoding", "chunked")
        .body("SMUGGLED")
        .send()
        .await;

    // The stack either (a) rejects the send outright, or (b) strips the forbidden header. EITHER
    // way the contradictory CL/TE pair does NOT reach the peer intact — the transmit side is walled.
    match result {
        Ok(resp) => {
            assert_eq!(resp.version(), http::Version::HTTP_2);
            let got = rec.lock();
            let te = got.headers.iter().any(|(k, _)| k == "transfer-encoding");
            assert!(
                !te,
                "WALL BREACH: `transfer-encoding` reached the h2 peer — the CL/TE ambiguity is \
                 transmittable (feasibility would flip). Received headers: {:?}",
                got.headers
            );
        }
        Err(_e) => { /* send rejected: the wall held at the client stack. */ }
    }
}

/// A CRLF-in-header-value request-line injection is rejected UPSTREAM by the `http` crate — the
/// builder never yields a sendable request, so no smuggled request line can be planted via a header.
#[tokio::test]
async fn crlf_header_value_injection_is_rejected_by_http_crate() {
    install_provider();
    let (port, _rec) = spawn_h2c_recording(b"ok").await;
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

// ── (ii) SELF-CANARY OBSERVABILITY ───────────────────────────────────────────────

/// A `HTTP/1.1 …\r\n` canary in a DATA-frame body is planted + read back verbatim — but PURELY as
/// ordinary body bytes over a canonical h2 frame, never a reinterpretable request line. Byte-echo is
/// observable; a smuggle primitive is NOT (the transmit side is walled — see (i)).
#[tokio::test]
async fn self_canary_is_observable_only_as_body_bytes() {
    install_provider();
    let canary: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let (port, _rec) = spawn_h2c_recording(canary).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = h2c_client();

    let resp = client.get(format!("{base}/probe")).send().await.unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let body = resp.text().await.unwrap();

    // The canary is observable — but it arrived as h2 DATA-frame body content, delivered to the app
    // as a body, NOT reinterpreted by the h2 layer as a new request line. Observability of body
    // bytes is NOT a tunnelling primitive.
    assert_eq!(
        body,
        String::from_utf8_lossy(canary),
        "the self-canary body must be read back verbatim (observable as body bytes only)"
    );
}
