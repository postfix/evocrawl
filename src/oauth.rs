//! OAuth2 token acquisition (AUTH-05, STACK §3).
//!
//! Implements the two crawler-relevant flows from the `oauth2` crate — **client-credentials**
//! (machine-to-machine) and **authorization-code with PKCE** — reusing the crate's single reqwest
//! 0.13 rustls client via a custom [`AsyncHttpClient`] **closure**, so `oauth2` pulls neither a
//! second reqwest (0.12) nor a second TLS stack (`oauth2 = { default-features = false }`). The
//! token client follows **no redirects** ([`reqwest::redirect::Policy::none`]) to avoid SSRF during
//! the token exchange.
//!
//! The obtained access token is attached to crawl requests as a Bearer header by the auth context.

use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, HttpRequest, HttpResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse, TokenUrl,
};

use crate::error::Result;

/// Which OAuth2 grant the crawler uses to obtain its token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OAuth2Grant {
    /// Client-credentials grant — fully automatic (machine-to-machine).
    ClientCredentials,
    /// Authorization-code grant with PKCE — needs a pre-obtained `auth_code` + paired
    /// `pkce_verifier` (from a prior `authorize` step / redirect capture).
    AuthorizationCode,
}

impl OAuth2Grant {
    /// Parse a grant name (`client-credentials` / `authorization-code`, hyphen/underscore tolerant).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "client-credentials" | "client-credential" | "cc" => Some(Self::ClientCredentials),
            "authorization-code" | "auth-code" | "authcode" | "code" | "pkce" => {
                Some(Self::AuthorizationCode)
            }
            _ => None,
        }
    }
}

/// Resolved OAuth2 settings (AUTH-05).
///
/// `Debug` **redacts** the client secret, authorization code, and PKCE verifier.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuth2Settings {
    /// Grant to use.
    pub grant: OAuth2Grant,
    /// OAuth2 client id.
    pub client_id: String,
    /// OAuth2 client secret (may be empty for public clients).
    pub client_secret: Option<String>,
    /// Authorization endpoint (required for the authorization-code grant / `authorize_url`).
    pub auth_url: Option<String>,
    /// Token endpoint (required for every grant).
    pub token_url: String,
    /// Redirect URL registered for the client (authorization-code grant).
    pub redirect_url: Option<String>,
    /// Scopes to request.
    pub scopes: Vec<String>,
    /// Pre-obtained authorization code (authorization-code grant).
    pub auth_code: Option<String>,
    /// PKCE verifier paired with the challenge used to obtain `auth_code`.
    pub pkce_verifier: Option<String>,
}

impl std::fmt::Debug for OAuth2Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2Settings")
            .field("grant", &self.grant)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("auth_url", &self.auth_url)
            .field("token_url", &self.token_url)
            .field("redirect_url", &self.redirect_url)
            .field("scopes", &self.scopes)
            .field("auth_code", &self.auth_code.as_ref().map(|_| "<redacted>"))
            .field(
                "pkce_verifier",
                &self.pkce_verifier.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The most bytes read from a token endpoint: an answer is a few hundred bytes; this is the size
/// of the largest page the crawl reads, so nothing that is read today is cut.
const MAX_TOKEN_ANSWER_BYTES: usize = 10 * 1024 * 1024;

/// Error type for the `AsyncHttpClient` closure — the `oauth2` trait requires `std::error::Error`.
#[derive(Debug, thiserror::Error)]
pub enum OAuthHttpError {
    /// The underlying reqwest request failed.
    #[error("oauth http transport error: {0}")]
    Reqwest(#[from] reqwest::Error),
    /// The answer is larger than the limit, or its transfer failed.
    #[error("oauth http response body error: {0}")]
    Body(#[from] crate::crawl::BodyError),
    /// Reconstructing the `http::Response` from the reqwest response failed.
    #[error("oauth http response build error: {0}")]
    Http(#[from] http::Error),
}

/// Build the SSRF-safe reqwest client used for token exchange: rustls (ring) + **no redirects**.
pub fn build_token_client(
    user_agent: &str,
    timeout: std::time::Duration,
) -> Result<reqwest::Client> {
    let tls = crate::fetch::rustls_config()?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none()) // SSRF guard (STACK §3)
        .user_agent(user_agent.to_string())
        .timeout(timeout)
        .build()?;
    Ok(client)
}

/// The `AsyncHttpClient` closure: map an `oauth2::HttpRequest` (`http::Request<Vec<u8>>`) through the
/// existing reqwest 0.13 client to an `oauth2::HttpResponse` (`http::Response<Vec<u8>>`). This is the
/// integration point that avoids `oauth2` bundling its own reqwest 0.12 + TLS stack.
fn http_client(
    client: reqwest::Client,
) -> impl Fn(
    HttpRequest,
) -> std::pin::Pin<
    Box<dyn Future<Output = std::result::Result<HttpResponse, OAuthHttpError>> + Send>,
> {
    move |req: HttpRequest| {
        let client = client.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let mut rb = client.request(parts.method, parts.uri.to_string());
            for (name, value) in parts.headers.iter() {
                rb = rb.header(name, value);
            }
            let resp = rb.body(body).send().await?;

            let status = resp.status();
            let headers = resp.headers().clone();
            let mut resp = resp;
            let bytes = crate::crawl::read_body_capped(&mut resp, MAX_TOKEN_ANSWER_BYTES).await?;

            let mut builder = http::Response::builder().status(status);
            for (name, value) in headers.iter() {
                builder = builder.header(name, value);
            }
            let response = builder.body(bytes)?;
            Ok(response)
        })
    }
}

/// Build the typed OAuth2 client with the token endpoint set (client-credentials-ready).
fn base_client(
    settings: &OAuth2Settings,
) -> Result<
    BasicClient<
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointSet,
    >,
> {
    let mut client = BasicClient::new(ClientId::new(settings.client_id.clone())).set_token_uri(
        TokenUrl::new(settings.token_url.clone()).map_err(|e| {
            invalid("token_url", &settings.token_url, e)
        })?,
    );
    if let Some(secret) = &settings.client_secret {
        client = client.set_client_secret(ClientSecret::new(secret.clone()));
    }
    Ok(client)
}

/// Generate a PKCE challenge/verifier pair. Returns `(challenge_b64, verifier_secret)`; keep the
/// verifier to pass to [`exchange_code`] after the redirect delivers the authorization code.
pub fn pkce_pair() -> (PkceCodeChallenge, String) {
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    (challenge, verifier.secret().clone())
}

/// Build the authorization URL a user visits to grant access (authorization-code + PKCE). Returns
/// the URL and the CSRF `state` to verify on the redirect back.
pub fn authorize_url(
    settings: &OAuth2Settings,
    challenge: PkceCodeChallenge,
) -> Result<(String, String)> {
    let auth_url = settings
        .auth_url
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("authorization-code grant requires an auth_url"))?;
    let mut client = base_client(settings)?.set_auth_uri(
        AuthUrl::new(auth_url.clone())
            .map_err(|e| invalid("auth_url", auth_url, e))?,
    );
    if let Some(redirect) = &settings.redirect_url {
        client = client.set_redirect_uri(
            RedirectUrl::new(redirect.clone())
                .map_err(|e| invalid("redirect_url", redirect, e))?,
        );
    }
    let mut req = client.authorize_url(CsrfToken::new_random);
    for scope in &settings.scopes {
        req = req.add_scope(Scope::new(scope.clone()));
    }
    let (url, csrf) = req.set_pkce_challenge(challenge).url();
    Ok((url.to_string(), csrf.secret().clone()))
}

/// The error for a setting that does not parse. The default build names the value and the parser's
/// reason; with `secretscan` the operator's URL and the library's text are left out of the error.
fn invalid(name: &str, value: &str, e: impl std::fmt::Display) -> anyhow::Error {
    #[cfg(feature = "secretscan")]
    {
        let _ = (value, e);
        anyhow::anyhow!("invalid oauth {name}")
    }
    #[cfg(not(feature = "secretscan"))]
    anyhow::anyhow!("invalid oauth {name} {value:?}: {e}")
}

/// The error for a failed token exchange; the library's text names the token URL, so with
/// `secretscan` it is left out.
fn failed(what: &str, e: impl std::fmt::Display) -> anyhow::Error {
    #[cfg(feature = "secretscan")]
    {
        let _ = e;
        anyhow::anyhow!("oauth {what} failed")
    }
    #[cfg(not(feature = "secretscan"))]
    anyhow::anyhow!("oauth {what} failed: {e}")
}

/// Client-credentials grant → access token string (AUTH-05).
pub async fn exchange_client_credentials(
    settings: &OAuth2Settings,
    reqwest_client: &reqwest::Client,
) -> Result<String> {
    let client = base_client(settings)?;
    let http = http_client(reqwest_client.clone());
    let mut req = client.exchange_client_credentials();
    for scope in &settings.scopes {
        req = req.add_scope(Scope::new(scope.clone()));
    }
    let token = req
        .request_async(&http)
        .await
        .map_err(|e| failed("client-credentials exchange", e))?;
    Ok(token.access_token().secret().clone())
}

/// Authorization-code + PKCE grant → access token string (AUTH-05). `code` is the authorization
/// code from the redirect; `verifier` is the PKCE verifier paired with the challenge used to obtain
/// `code`.
pub async fn exchange_code(
    settings: &OAuth2Settings,
    code: &str,
    verifier: &str,
    reqwest_client: &reqwest::Client,
) -> Result<String> {
    let mut client = base_client(settings)?;
    if let Some(redirect) = &settings.redirect_url {
        client = client.set_redirect_uri(
            RedirectUrl::new(redirect.clone())
                .map_err(|e| invalid("redirect_url", redirect, e))?,
        );
    }
    let http = http_client(reqwest_client.clone());
    let token = client
        .exchange_code(AuthorizationCode::new(code.to_string()))
        .set_pkce_verifier(PkceCodeVerifier::new(verifier.to_string()))
        .request_async(&http)
        .await
        .map_err(|e| failed("authorization-code exchange", e))?;
    Ok(token.access_token().secret().clone())
}

/// Obtain the access token for the configured grant (AUTH-05). Dispatches:
/// - [`OAuth2Grant::ClientCredentials`] → fully automatic.
/// - [`OAuth2Grant::AuthorizationCode`] → requires `auth_code` + `pkce_verifier` in `settings`.
pub async fn obtain_token(
    settings: &OAuth2Settings,
    reqwest_client: &reqwest::Client,
) -> Result<String> {
    match settings.grant {
        OAuth2Grant::ClientCredentials => {
            exchange_client_credentials(settings, reqwest_client).await
        }
        OAuth2Grant::AuthorizationCode => {
            let code = settings.auth_code.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "authorization-code grant requires an authorization code (--oauth-code); \
                     obtain it by visiting the authorize URL, then re-run with the code + \
                     matching --oauth-pkce-verifier"
                )
            })?;
            let verifier = settings.pkce_verifier.as_ref().ok_or_else(|| {
                anyhow::anyhow!("authorization-code grant requires --oauth-pkce-verifier")
            })?;
            exchange_code(settings, code, verifier, reqwest_client).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> OAuth2Settings {
        OAuth2Settings {
            grant: OAuth2Grant::ClientCredentials,
            client_id: "id".to_string(),
            client_secret: Some("secret".to_string()),
            auth_url: Some("https://host/authorize".to_string()),
            token_url: "https://host/token".to_string(),
            redirect_url: Some("http://127.0.0.1:9999/cb".to_string()),
            scopes: vec!["read".to_string()],
            auth_code: None,
            pkce_verifier: None,
        }
    }

    #[test]
    fn grant_parse() {
        assert_eq!(
            OAuth2Grant::parse("client-credentials"),
            Some(OAuth2Grant::ClientCredentials)
        );
        assert_eq!(
            OAuth2Grant::parse("authorization_code"),
            Some(OAuth2Grant::AuthorizationCode)
        );
        assert_eq!(
            OAuth2Grant::parse("pkce"),
            Some(OAuth2Grant::AuthorizationCode)
        );
        assert_eq!(OAuth2Grant::parse("nope"), None);
    }

    #[test]
    fn authorize_url_carries_pkce_challenge_and_scope() {
        let (challenge, verifier) = pkce_pair();
        assert!(!verifier.is_empty());
        let (url, csrf) = authorize_url(&settings(), challenge).unwrap();
        assert!(url.starts_with("https://host/authorize"));
        assert!(url.contains("code_challenge="));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("scope=read"));
        assert!(url.contains("response_type=code"));
        assert!(!csrf.is_empty());
    }

    /// With `secretscan` the returned errors hold neither the operator's URLs nor the library's text.
    #[cfg(feature = "secretscan")]
    #[tokio::test]
    async fn errors_hold_no_operator_url() {
        let client = build_token_client("t", std::time::Duration::from_secs(5)).unwrap();
        let mut bad = settings();
        bad.token_url = "not a url with-marker-9c1".to_string();
        let e = format!("{:#}", exchange_client_credentials(&bad, &client).await.unwrap_err());
        assert!(!e.contains("marker-9c1"), "token_url error: {e}");

        let mut bad = settings();
        bad.redirect_url = Some("not a url with-marker-9c2".to_string());
        let e = format!("{:#}", authorize_url(&bad, pkce_pair().0).unwrap_err());
        assert!(!e.contains("marker-9c2"), "redirect_url error: {e}");
        let e = format!("{:#}", exchange_code(&bad, "c", "v", &client).await.unwrap_err());
        assert!(!e.contains("marker-9c2"), "redirect_url error: {e}");

        let mut bad = settings();
        bad.auth_url = Some("not a url with-marker-9c3".to_string());
        let e = format!("{:#}", authorize_url(&bad, pkce_pair().0).unwrap_err());
        assert!(!e.contains("marker-9c3"), "auth_url error: {e}");

        // a refused connection: the library's text names the token URL and its port
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port().to_string();
        drop(dead);
        let mut refused = settings();
        refused.token_url = format!("http://127.0.0.1:{port}/token-marker-9c4");
        let e = format!("{:#}", exchange_client_credentials(&refused, &client).await.unwrap_err());
        assert!(!e.contains(&port) && !e.contains("marker-9c4"), "exchange error: {e}");
        let e = format!("{:#}", exchange_code(&refused, "c", "v", &client).await.unwrap_err());
        assert!(!e.contains(&port) && !e.contains("marker-9c4"), "code exchange error: {e}");
    }

    #[test]
    fn debug_redacts_secret_code_and_verifier() {
        let mut s = settings();
        s.client_secret = Some("SEKRETVAL".to_string());
        s.auth_code = Some("AUTHCODE".to_string());
        s.pkce_verifier = Some("VERIFIER".to_string());
        let dbg = format!("{s:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(
            !dbg.contains("SEKRETVAL"),
            "client secret value must not appear"
        );
        assert!(!dbg.contains("AUTHCODE"));
        assert!(!dbg.contains("VERIFIER"));
    }
}
