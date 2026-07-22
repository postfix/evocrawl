//! v16.0 P91 (H2-01 / H2-02) — HTTP/2 transport enablement, net-free.
//!
//! Three transport proofs, all through the ONE gated door (`Harness::inject_as` →
//! `inject_as_gated`) — never a 2nd egress:
//!   (a) an in-process **h2c prior-knowledge** (HTTP/2 cleartext, NO TLS ⇒ no rustls/aws-lc in the
//!       DEV graph) loopback server validates the reqwest `http2` CODEC + the gated
//!       `HarnessResult.version` readback (`response.version()` == `HTTP/2.0`);
//!   (b) the **h1-pinned** twin of the version-pinned PAIR (`fetch::build_h1_pinned_client`,
//!       `http1_only`) reads back `HTTP/1.1` off a raw HTTP/1.1 fixture (red-team MAJOR-2: a
//!       separate `http1_only` CLIENT is the only honest way to obtain the h1 leg);
//!   (c) **ALPN-over-TLS negotiation** (the h2c cleartext test structurally CANNOT exercise this —
//!       red-team MAJOR-1) via a dev-dep rustls+ring self-signed TLS loopback fixture: with our
//!       ALPN vector `[h2, http/1.1]` (identical to `fetch::rustls_config`'s gated setting) reqwest
//!       negotiates and speaks `HTTP/2.0` over TLS. No aws-lc; `-e no-dev`-invisible.
//!
//!   cargo test --features h2probe --test h2probe_transport
#![cfg(feature = "h2probe")]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use bytes::Bytes;
use http::Response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::fetch::build_h1_pinned_client;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── Fixtures ─────────────────────────────────────────────────────────────────

/// A NET-FREE h2c (HTTP/2 cleartext, prior-knowledge) fixture: each accepted connection runs an
/// `h2` server handshake and answers every request with `200` + a small DATA body. No TLS.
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

/// A NET-FREE raw HTTP/1.1 fixture: reads the request, writes a fixed `200`.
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
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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

/// Build a Harness over the given base authority (loopback in-scope), read-only budget.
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

// ── (a) h2c codec + version readback ────────────────────────────────────────────

/// The h2 (prior-knowledge) leg of the version-pinned PAIR sends over h2c through the gated door and
/// `HarnessResult.version` reads back `HTTP/2.0` — the ground-truth negotiated protocol.
#[tokio::test]
async fn h2c_codec_and_version_readback_is_http2() {
    let port = spawn_h2c().await;
    let base = format!("http://127.0.0.1:{port}");
    let harness = harness_for(&base);

    // The h2-preferring leg: prior-knowledge h2c (cleartext) client, routed through the gate chain.
    // reqwest's `rustls-no-provider` requires a process-default crypto provider be installed before
    // building ANY client (the real binary supplies ring via `use_preconfigured_tls(rustls_config)`;
    // this cleartext prior-knowledge client does not, so install ring here — idempotent, test-only).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let h2_client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let identity = Identity::anonymous_with_client(h2_client).unwrap();

    let cand = get_candidate(&format!("{base}/probe"));
    let result = harness
        .inject_as(&identity, &cand, "")
        .await
        .expect("gated h2c send");

    assert_eq!(result.status, 200, "h2c fixture returns 200");
    assert_eq!(
        result.version, "HTTP/2.0",
        "the negotiated-version readback must reflect the ACTUAL h2 protocol"
    );
    assert_eq!(result.body, "h2c-ok");
}

// ── (b) h1-pinned leg reads HTTP/1.1 ────────────────────────────────────────────

/// The `http1_only` half of the PAIR reads back `HTTP/1.1` — proving the differential's two legs are
/// obtained from SEPARATE version-pinned clients (MAJOR-2), not a per-request `.version()`.
#[tokio::test]
async fn h1_pinned_leg_reads_back_http11() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let harness = harness_for(&base);

    let h1_client = build_h1_pinned_client().unwrap();
    let identity = Identity::anonymous_with_client(h1_client).unwrap();

    let cand = get_candidate(&format!("{base}/probe"));
    let result = harness
        .inject_as(&identity, &cand, "")
        .await
        .expect("gated h1 send");

    assert_eq!(result.status, 200);
    assert_eq!(
        result.version, "HTTP/1.1",
        "the http1_only-pinned client must read back HTTP/1.1"
    );
}

// ── (c) ALPN-over-TLS negotiation (dev-dep rustls+ring self-signed fixture) ──────

/// Self-signed cert (EC P-256, CA:TRUE, SAN localhost + 127.0.0.1) + PKCS8 key, generated offline.
/// Used ONLY by the net-free ALPN fixture — never a production trust anchor.
const FIXTURE_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBijCCATCgAwIBAgIUGZyrlLZQjoqM4sQyq+wYYN8DU5cwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDcyMjE5MDczNVoYDzIxMjYwNjI4
MTkwNzM1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAT41Cy6QYwnIqqC4ZuVcQHjtU+iaYgx+hjbnXMsn5sHl3CZ7WENamNL
GZL1lUyeml7dIL7MymvE3I3ES4coMOsco14wXDAPBgNVHRMBAf8EBTADAQH/MBoG
A1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAOBgNVHQ8BAf8EBAMCAoQwHQYDVR0O
BBYEFCgEtbXSVn1iHcbdaCeT8ydXvSwIMAoGCCqGSM49BAMCA0gAMEUCIA88rKNR
RiyqAy5Lgo+3e0Bg3TW12fXGs8revgQSXX1qAiEA1ST5mMBq1Fi4PUqXq5KJCOYF
K/FF7e0JWdNMNEfYKj4=
-----END CERTIFICATE-----
";
const FIXTURE_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKi7YzzTUS3WCnBzR
/vn2O4OUATKOWZIKGLatlSuoRiKhRANCAAT41Cy6QYwnIqqC4ZuVcQHjtU+iaYgx
+hjbnXMsn5sHl3CZ7WENamNLGZL1lUyeml7dIL7MymvE3I3ES4coMOsc
-----END PRIVATE KEY-----
";

/// A dangerous "accept any server cert" verifier — SOUND ONLY for a net-free loopback fixture, where
/// the point is to prove ALPN negotiates h2, not to validate a real chain.
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A NET-FREE rustls+ring TLS loopback server advertising ALPN `[h2, http/1.1]`; on an `h2`-selected
/// connection it runs an `h2` handshake and answers `200`.
async fn spawn_tls_h2() -> u16 {
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut FIXTURE_CERT_PEM.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls_pemfile::private_key(&mut FIXTURE_KEY_PEM.as_bytes())
        .unwrap()
        .unwrap();
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let resp = Response::builder().status(200).body(()).unwrap();
                    if let Ok(mut stream) = respond.send_response(resp, false) {
                        let _ = stream.send_data(Bytes::from_static(b"tls-h2-ok"), true);
                    }
                }
            });
        }
    });
    port
}

/// With our ALPN vector `[h2, http/1.1]` set on the client rustls config (the EXACT setting
/// `fetch::rustls_config` applies under `h2probe`), reqwest negotiates and speaks `HTTP/2.0` over
/// TLS — the FORK-2 empirical validation the h2c cleartext leg cannot provide (MAJOR-1).
#[tokio::test]
async fn alpn_over_tls_negotiates_http2() {
    let port = spawn_tls_h2().await;
    let base = format!("https://localhost:{port}");
    let harness = harness_for(&base);

    // Client rustls config: ring provider + our ALPN vector + the loopback-only accept-any verifier.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_cfg =
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let h2_client = reqwest::Client::builder()
        .use_preconfigured_tls(client_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let identity = Identity::anonymous_with_client(h2_client).unwrap();

    let cand = get_candidate(&format!("{base}/probe"));
    let result = harness
        .inject_as(&identity, &cand, "")
        .await
        .expect("gated ALPN-over-TLS send");

    assert_eq!(result.status, 200);
    assert_eq!(
        result.version, "HTTP/2.0",
        "ALPN [h2, http/1.1] over TLS must negotiate h2 (FORK-2 premise, empirically confirmed)"
    );
    assert_eq!(result.body, "tls-h2-ok");
}
