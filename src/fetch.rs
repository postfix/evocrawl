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
        .user_agent(user_agent.to_string())
        .timeout(request_timeout)
        .cookie_provider(cookie_provider)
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

/// Perform an HTTPS GET and report status + final URL.
pub async fn fetch(client: &reqwest::Client, url: &str) -> Result<FetchOutcome> {
    let resp = client.get(url).send().await?;
    Ok(FetchOutcome {
        status: resp.status(),
        final_url: resp.url().to_string(),
    })
}
