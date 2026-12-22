//! The single piece of real functionality in Phase 1: a rustls HTTPS GET.
//!
//! Uses the lean, self-contained TLS path from `.planning/research/STACK.md`: rustls with
//! the **ring** crypto provider and **webpki-roots** bundled CA store — no system trust
//! store, no OpenSSL, no aws-lc-rs/cmake. This keeps the musl build fully static.

use std::sync::Arc;
use std::time::Duration;

use crate::config::Config;
use crate::error::Result;

/// Build the rustls `ClientConfig` (ring provider + bundled webpki roots) shared by every
/// reqwest client in the crate — the lean, self-contained, OpenSSL-free TLS path.
pub fn rustls_config() -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| anyhow::anyhow!("rustls protocol version setup failed: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();

    // v16.0 H2-01: advertise HTTP/2 via ALPN so h2 negotiates over TLS. reqwest's
    // `use_preconfigured_tls` → `TlsBackend::BuiltRustls` passes this `ClientConfig` THROUGH
    // untouched (FORK 2, source-confirmed), so h2 negotiates ONLY if we set ALPN ourselves. Gated
    // `#[cfg(feature = "h2probe")]` so the DEFAULT ClientHello carries NO ALPN extension and is
    // byte-identical (the nm cfg-coverage + no-source-diff guards enforce it). MAJOR-3: this shared
    // config backs every rustls_config client; ALPN merely ADVERTISES both protocols and h2probe is
    // off by default, so the default binary is untouched.
    #[cfg(feature = "h2probe")]
    let tls = {
        let mut tls = tls;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls
    };

    Ok(tls)
}

/// Build a reqwest client wired to rustls (ring provider + bundled webpki roots).
pub fn build_client(cfg: &Config) -> Result<reqwest::Client> {
    let tls = rustls_config()?;

    let redirect = if cfg.follow_redirects {
        reqwest::redirect::Policy::limited(cfg.max_redirects)
    } else {
        reqwest::redirect::Policy::none()
    };

    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(redirect)
        // the operator's address (it may hold a token) must not go on to another host in a `Referer`
        .referer(false)
        .timeout(Duration::from_secs(cfg.timeout_secs))
        .build()?;

    Ok(client)
}

/// Build a crawl reqwest client: rustls (ring) TLS, **no automatic redirects** (SEC-01 requires
/// manual scope-checked redirect handling), a shared cookie provider (`cookie_provider`) so
/// captured + imported cookies are origin-scoped (AUTH-04 / SEC-02), and the configured user-agent
/// + timeout. The `cookie_provider` is generic so the caller can wrap the jar in an origin gate.
pub fn build_crawl_client<C>(
    user_agent: &str,
    request_timeout: Duration,
    cookie_provider: std::sync::Arc<C>,
) -> Result<reqwest::Client>
where
    C: reqwest::cookie::CookieStore + 'static,
{
    let tls = rustls_config()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(user_agent.to_string())
        .timeout(request_timeout)
        .cookie_provider(cookie_provider)
        .build()?;
    Ok(client)
}

/// Build a form-login reqwest client: rustls (ring) TLS, a shared cookie provider (so captured
/// `Set-Cookie`s authenticate the crawl), and **redirects ON** (login flows depend on the
/// post-login 302, STACK §4a). Distinct from [`build_crawl_client`], which disables redirects for
/// SEC-01 manual scope-checking.
pub fn build_login_client<C>(
    user_agent: &str,
    request_timeout: Duration,
    max_redirects: usize,
    cookie_provider: std::sync::Arc<C>,
) -> Result<reqwest::Client>
where
    C: reqwest::cookie::CookieStore + 'static,
{
    let tls = rustls_config()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::limited(max_redirects))
        // the address of a GET login holds the password: it must not go on in a `Referer`
        .referer(false)
        .user_agent(user_agent.to_string())
        .timeout(request_timeout)
        .cookie_provider(cookie_provider)
        .build()?;
    Ok(client)
}

/// v16.0 H2-02: build the HTTP/2-preferring half of the **version-pinned client PAIR**, on the
/// SHARED [`rustls_config`] (whose ALPN now advertises `[h2, http/1.1]` under `h2probe`). Over TLS
/// this negotiates h2 by ALPN; over cleartext the caller uses prior-knowledge. Its h1 twin
/// ([`build_h1_pinned_client`]) forces HTTP/1.1. Both route through the ONE gated door
/// (`Harness::inject_as_gated`) — an EXTENSION of the existing client set, never a 2nd egress.
#[cfg(feature = "h2probe")]
pub fn build_h2_client() -> Result<reqwest::Client> {
    let tls = rustls_config()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok(client)
}

/// v16.0 H2-03: the **prior-knowledge** half used by the hidden-h2 discovery probe. Forces the h2
/// codec WITHOUT ALPN (`http2_prior_knowledge`) so a benign GET over cleartext h2c — or a
/// prior-knowledge origin — negotiates h2 and `HarnessResult.version` reads back `HTTP/2.0`.
/// `use_preconfigured_tls` supplies the ring provider from the shared [`rustls_config`] (no
/// process-default install side effect). Routes through the SAME gated door
/// (`Harness::inject_as_gated`) as every other pinned client — an extension, never a 2nd egress.
#[cfg(feature = "h2probe")]
pub fn build_h2_prior_knowledge_client() -> Result<reqwest::Client> {
    let tls = rustls_config()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .http2_prior_knowledge()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok(client)
}

/// v16.0 H2-02: the HTTP/1.1-pinned twin of the version-pinned PAIR. `http1_only()` forces every
/// request onto HTTP/1.1 regardless of the shared-config ALPN — red-team MAJOR-2: reqwest routes all
/// non-H3 versions over ONE pooled hyper connection, so an ALPN-negotiated h2 connection carries
/// EVERY request as h2 and a per-request `RequestBuilder::version(HTTP_11)` does NOT downgrade it. A
/// separate `http1_only` CLIENT (its own connection pool) is the only honest way to obtain the h1
/// leg of the differential.
#[cfg(feature = "h2probe")]
pub fn build_h1_pinned_client() -> Result<reqwest::Client> {
    let tls = rustls_config()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok(client)
}

/// The result of a single fetch: the final HTTP status and the final URL after redirects.
#[derive(Debug, Clone)]
pub struct FetchOutcome {
    /// Final HTTP status code.
    pub status: reqwest::StatusCode,
    /// Final URL after any redirects were followed.
    pub final_url: String,
}

/// The request of [`fetch`] with `secretscan` on: a failure is the fixed text `the request failed`,
/// without the URL (the operator's, or one that a redirecting server supplied). A wrapper, so that
/// the always-compiled line of `fetch` stays what it was (the cfg guards compare it with HEAD).
#[cfg(feature = "secretscan")]
struct NoUrlInErrors<'a>(&'a reqwest::Client);

#[cfg(feature = "secretscan")]
struct NoUrlRequest(reqwest::RequestBuilder);

#[cfg(feature = "secretscan")]
impl NoUrlInErrors<'_> {
    fn get(&self, url: &str) -> NoUrlRequest {
        NoUrlRequest(self.0.get(url))
    }
}

#[cfg(feature = "secretscan")]
impl NoUrlRequest {
    async fn send(self) -> Result<reqwest::Response> {
        self.0
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("the request failed"))
    }
}

/// Perform an HTTPS GET and report status + final URL.
pub async fn fetch(client: &reqwest::Client, url: &str) -> Result<FetchOutcome> {
    // with `secretscan` on, the error names no URL (the operator's, or one a redirecting server supplied)
    #[cfg(feature = "secretscan")]
    let client = &NoUrlInErrors(client);
    let resp = client.get(url).send().await?;
    Ok(FetchOutcome {
        status: resp.status(),
        final_url: resp.url().to_string(),
    })
}
