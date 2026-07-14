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
