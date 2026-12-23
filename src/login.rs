//! Form login — the HTTP-first, no-browser path (AUTH-01, STACK §4a).
//!
//! Establishes a session by submitting a login form: GET the login page, parse the `<form>` with
//! `scraper` capturing **every** input value (hidden anti-CSRF tokens included), merge the
//! configured username/password field values, and POST it as `application/x-www-form-urlencoded`.
//! Every `Set-Cookie` the server returns is captured by the shared cookie jar (the login client
//! shares the crawl's `cookie_provider`), so subsequent crawl requests are authenticated.
//!
//! Form detection is **generic** — the login form is located by its password field (configurable
//! field name, falling back to any `type=password` input), never a hardcoded per-app selector (the
//! POC's `login.js` landmine). Redirects are kept ON for the login client because login flows
//! depend on the post-login 302.

use scraper::{Html, Selector};
use url::{Url, form_urlencoded};

use crate::error::Result;

/// The most bytes read from a login page: the size of the largest page the crawl reads, so every
/// login page that works today still works; a larger one is an error, not a cut page.
const MAX_LOGIN_PAGE_BYTES: usize = 10 * 1024 * 1024;

/// Configured form-login parameters (AUTH-01).
///
/// `Debug` **redacts** the password so it never reaches a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct FormLogin {
    /// URL of the page hosting the login form (GET target).
    pub login_url: String,
    /// Name of the username/email input to fill.
    pub user_field: String,
    /// Name of the password input to fill.
    pub pass_field: String,
    /// Username value to submit.
    pub username: String,
    /// Password value to submit (secret).
    pub password: String,
}

impl std::fmt::Debug for FormLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FormLogin")
            .field("login_url", &self.login_url)
            .field("user_field", &self.user_field)
            .field("pass_field", &self.pass_field)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The parsed shape of a login form: where to submit and what to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedForm {
    /// Absolute submission URL (form `action` resolved against the login page).
    pub(crate) action: String,
    /// HTTP method (upper-cased); `POST` for a classic login, `GET` supported too.
    pub(crate) method: String,
    /// All input `name=value` pairs harvested from the form (hidden CSRF tokens included).
    pub(crate) fields: Vec<(String, String)>,
}

/// Submit the login form and return whether authentication appears to have succeeded.
///
/// `client` MUST share the crawl's cookie jar (so captured `Set-Cookie`s authenticate the crawl)
/// and SHOULD follow redirects (login flows depend on the post-login 302). Returns `Ok(true)` when
/// the POST lands on a success (2xx) or a redirect that does **not** point back to a login page;
/// `Ok(false)` when the login clearly bounced back to the login form.
///
/// The credentials go only to the host of the login address ([`LoginGuard`]); this form of the call
/// has no scope hosts and cannot see the redirects of `client` (use [`submit_guarded`] with
/// [`guarded_client`] for those).
pub async fn submit(login: &FormLogin, client: &reqwest::Client) -> Result<bool> {
    submit_guarded(login, client, &LoginGuard::new(&login.login_url, &[])).await
}

/// Where the login may send the user name and password: the origin of the login address (scheme,
/// host and port; the same host on https when the login is on http is allowed too, see
/// [`LoginGuard::allows`]) and the hosts named with `--scope-host`. Any other address is refused,
/// with a warning that names it. One guard serves the crawl login and every re-login.
#[derive(Clone)]
pub struct LoginGuard {
    /// `(scheme, host, port)` of the login address.
    login_origin: Option<(String, String, u16)>,
    scope_hosts: Vec<String>,
    refusal: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl LoginGuard {
    /// A guard for a login at `login_url` that also trusts `scope_hosts` (`host` for any port,
    /// `host:port` for that port).
    pub fn new(login_url: &str, scope_hosts: &[String]) -> Self {
        Self {
            login_origin: Url::parse(login_url).ok().and_then(|u| {
                let host = u.host_str()?.to_ascii_lowercase();
                Some((u.scheme().to_string(), host, u.port_or_known_default()?))
            }),
            scope_hosts: scope_hosts.iter().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect(),
            refusal: Default::default(),
        }
    }

    /// May the credentials go to `url`? Yes to a host named with `--scope-host` (`host`: any port and
    /// scheme; `host:port`: that port), and to the origin of the login address: the same scheme,
    /// host and port. Never down from https to http, and never to another port of the login host.
    /// The one widening of the origin is the upgrade of an http login to https on the same host, on
    /// the https port or on the login's own port. Every caller (the form's action, the redirects of
    /// the login client, the session-fixation gate) asks this.
    pub fn allows(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
            return false;
        };
        let Some(port) = url.port_or_known_default() else {
            return false;
        };
        let authority = format!("{host}:{port}");
        if self.scope_hosts.iter().any(|h| *h == host || *h == authority) {
            return true;
        }
        let Some((scheme, login_host, login_port)) = &self.login_origin else {
            return false;
        };
        host == *login_host
            && (url.scheme() == scheme && port == *login_port
                || scheme == "http" && url.scheme() == "https" && (port == 443 || port == *login_port))
    }

    /// The warning of the last refusal of the current login, if one happened.
    pub fn refusal(&self) -> Option<String> {
        self.refusal.lock().ok().and_then(|r| r.clone())
    }

    /// Refuse `url`: record and log the warning. For an http(s) address it names the host, so that the
    /// operator can see which host to add with `--scope-host`; with `secretscan` a host label that
    /// holds a marker (a key id) is not named. Any other scheme has no host to name: what follows
    /// its `//` is opaque text of the target (the url crate keeps its case, and it can be a token),
    /// and `--scope-host` cannot allow it, so the warning only says that the address is not http.
    fn refuse(&self, url: &Url) {
        let message = if matches!(url.scheme(), "http" | "https") {
            #[cfg(feature = "secretscan")]
            let host = if crate::secretscan::host_holds_marker(url.as_str()) {
                crate::secretscan::REDACTED_LOCATION
            } else {
                url.host_str().unwrap_or("(none)")
            };
            #[cfg(not(feature = "secretscan"))]
            let host = url.host_str().unwrap_or("(none)");
            format!(
                "the login did not send the user name and password to host {host}: it is not the origin (scheme, host and port) of --form-login-url; add the host with --scope-host to allow it"
            )
        } else {
            "the login did not send the user name and password to a non-http address: the login goes only to http and https addresses".to_string()
        };
        tracing::warn!("{message}");
        if let Ok(mut r) = self.refusal.lock() {
            *r = Some(message);
        }
    }

    fn reset(&self) {
        if let Ok(mut r) = self.refusal.lock() {
            *r = None;
        }
    }
}

/// The login client: [`crate::fetch::build_login_client`] with a redirect rule that stops at a host
/// that `guard` refuses (the redirect is not requested, and the guard records the refusal).
pub fn guarded_client<C>(
    user_agent: &str,
    request_timeout: std::time::Duration,
    max_redirects: usize,
    cookie_provider: std::sync::Arc<C>,
    guard: &LoginGuard,
) -> Result<reqwest::Client>
where
    C: reqwest::cookie::CookieStore + 'static,
{
    let guard = guard.clone();
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= max_redirects {
            attempt.error("too many redirects")
        } else if guard.allows(attempt.url()) {
            attempt.follow()
        } else {
            guard.refuse(attempt.url());
            attempt.stop()
        }
    });
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(crate::fetch::rustls_config()?)
        .redirect(policy)
        // the address of a GET login holds the password: it must not go on in a `Referer`
        .referer(false)
        .user_agent(user_agent.to_string())
        .timeout(request_timeout)
        .cookie_provider(cookie_provider)
        .build()?)
}

/// [`submit`] under `guard`: the form's action and every redirect must pass it, or the credentials
/// are not sent and the login counts as failed (`Ok(false)`, with the warning in [`LoginGuard::refusal`]).
pub async fn submit_guarded(login: &FormLogin, client: &reqwest::Client, guard: &LoginGuard) -> Result<bool> {
    guard.reset();
    // 1. GET the login page and read the body. The scraper DOM is `!Send`, so all parsing happens
    //    below in a scope that drops the DOM before the next `.await`.
    let page = client
        .get(&login.login_url)
        .send()
        .await
        .map_err(request_failed)?;
    if guard.refusal().is_some() {
        return Ok(false); // the login page redirected to a host that is refused
    }
    let base = page.url().clone();
    let body = crate::crawl::read_text_capped(page, MAX_LOGIN_PAGE_BYTES).await?;

    let parsed = parse_form(&body, &base, login);

    // 2. Submit the form, only to a host that the guard allows.
    if let Ok(action) = Url::parse(&parsed.action)
        && !guard.allows(&action)
    {
        guard.refuse(&action);
        return Ok(false);
    }
    let resp = submit_form(client, &parsed).await?;
    if guard.refusal().is_some() {
        return Ok(false); // a redirect of the login went to a host that is refused
    }

    Ok(login_succeeded(&resp))
}

/// Send a parsed login form to its action: as `application/x-www-form-urlencoded` by POST, or in the
/// query by GET. The one place that does it for [`submit`] and `session_fixation_probe`.
///
/// A GET puts the credentials into the address, and `reqwest` names the address in its error, so the
/// address is removed from every error of the request ([`request_failed`]).
async fn submit_form(client: &reqwest::Client, parsed: &ParsedForm) -> Result<reqwest::Response> {
    // Built with `url::form_urlencoded` — no extra reqwest feature needed, keeping the static build
    // minimal.
    let action_url = Url::parse(&parsed.action)
        .map_err(|e| anyhow::anyhow!("unparseable login form action: {e}"))?;
    let encoded: String = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parsed.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    let request = if parsed.method == "GET" {
        let mut u = action_url;
        u.set_query(Some(&encoded));
        client.get(u)
    } else {
        client
            .post(action_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(encoded)
    };
    request.send().await.map_err(request_failed)
}

/// A failed request of the login without its address, with its causes: the text of the error is
/// `<error>: <cause>: <cause>` (the chain that `{:#}` would print), because the callers print only
/// the top of an error.
fn request_failed(e: reqwest::Error) -> anyhow::Error {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        text.push_str(": ");
        text.push_str(&c.to_string());
        cause = c.source();
    }
    anyhow::anyhow!(text)
}

/// Parse the login form out of `html`, resolving the action against `base` and merging in the
/// configured credentials. Public-crate-internal ([RT:replay-flow-helper-visibility], MULTISTEP-02)
/// so `Harness::replay_flow` can reuse the shipped GET→parse→POST flow without a live server.
pub(crate) fn parse_form(html: &str, base: &Url, login: &FormLogin) -> ParsedForm {
    let doc = crate::extract::parse_page(html, base);
    let form = select_login_form(&doc, &login.pass_field);

    let (action, method, mut fields) = match form {
        Some(form) => {
            let method = form
                .value()
                .attr("method")
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "POST".to_string());
            let action_raw = form.value().attr("action").unwrap_or("").trim();
            let action = if action_raw.is_empty() {
                base.to_string()
            } else {
                base.join(action_raw)
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| action_raw.to_string())
            };
            (action, method, collect_fields(form))
        }
        // No form found — fall back to POSTing the credentials to the login URL itself.
        None => (base.to_string(), "POST".to_string(), Vec::new()),
    };

    // 3. Merge configured credentials (override any parsed placeholder value).
    set_field(&mut fields, &login.user_field, &login.username);
    set_field(&mut fields, &login.pass_field, &login.password);

    ParsedForm {
        action,
        method,
        fields,
    }
}

/// Generic login-form detection (no hardcoded per-app selectors): prefer the form containing an
/// input named `pass_field`; else the form containing any `type=password` input; else the first
/// `<form>`.
fn select_login_form<'a>(doc: &'a Html, pass_field: &str) -> Option<scraper::ElementRef<'a>> {
    let form_sel = Selector::parse("form").expect("static selector");
    let input_sel = Selector::parse("input").expect("static selector");

    let forms: Vec<scraper::ElementRef<'a>> = doc.select(&form_sel).collect();

    // Preference 1: a form carrying an input named exactly `pass_field`.
    for form in &forms {
        if form
            .select(&input_sel)
            .any(|i| i.value().attr("name") == Some(pass_field))
        {
            return Some(*form);
        }
    }
    // Preference 2: a form carrying any password-typed input.
    for form in &forms {
        if form.select(&input_sel).any(|i| {
            i.value()
                .attr("type")
                .map(|t| t.eq_ignore_ascii_case("password"))
                .unwrap_or(false)
        }) {
            return Some(*form);
        }
    }
    // Fallback: the first form on the page.
    forms.into_iter().next()
}

/// Collect every named input's `name=value` from a form — hidden anti-CSRF tokens included. Inputs
/// without a `name` (unsubmittable) and file inputs are skipped.
fn collect_fields(form: scraper::ElementRef<'_>) -> Vec<(String, String)> {
    let input_sel = Selector::parse("input, textarea, select").expect("static selector");
    let mut out: Vec<(String, String)> = Vec::new();
    // name -> position in `out`: a form may hold hundreds of thousands of names
    let mut position: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for ctrl in form.select(&input_sel) {
        let el = ctrl.value();
        let Some(name) = el.attr("name").filter(|n| !n.is_empty()) else {
            continue;
        };
        // Skip file inputs (cannot urlencode) and unchecked checkboxes/radios.
        if let Some(kind) = el.attr("type") {
            let k = kind.trim().to_ascii_lowercase();
            if k == "file" {
                continue;
            }
            if (k == "checkbox" || k == "radio") && el.attr("checked").is_none() {
                continue;
            }
        }
        let value = el.attr("value").unwrap_or("").to_string();
        // a repeated name keeps its first position and takes the last value
        match position.get(name) {
            Some(&at) => out[at].1 = value,
            None => {
                position.insert(name.to_string(), out.len());
                out.push((name.to_string(), value));
            }
        }
    }
    out
}

/// Insert or overwrite `name`'s value in the field list.
fn set_field(fields: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(slot) = fields.iter_mut().find(|(n, _)| n == name) {
        slot.1 = value.to_string();
    } else {
        fields.push((name.to_string(), value.to_string()));
    }
}

/// Heuristic success test that is robust whether or not the client followed redirects. The reqwest
/// client used for login follows redirects, so a *failed* login that 302s back to the login page
/// ends on a 200 login page — detecting that via the **final URL** (not the status) is what keeps a
/// permanently-failing login from being mistaken for success. Success = the final URL is not a login
/// page AND the final status is a 2xx (or, if redirects were disabled, a redirect away from login).
/// Public-crate-internal ([RT:replay-flow-helper-visibility], MULTISTEP-02) for reuse by
/// `Harness::replay_flow` + the v9 `session_fixation_probe`.
pub(crate) fn login_succeeded(resp: &reqwest::Response) -> bool {
    // Ended back on a login page ⇒ the login did not take.
    if is_login_location(resp.url().as_str()) {
        return false;
    }
    let status = resp.status();
    if status.is_redirection() {
        // Redirects-disabled path: a 3xx whose Location is not a login page is a successful login.
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        return !is_login_location(loc);
    }
    status.is_success()
}

/// Does `loc` look like a login page (used both here and by the re-login guard's detection)?
pub fn is_login_location(loc: &str) -> bool {
    let l = loc.to_ascii_lowercase();
    l.contains("login") || l.contains("signin") || l.contains("sign-in") || l.contains("/auth")
}

/// v9.0 session-fixation observation ([RT:sessfix], SESSFIX-01, `authvuln`).
///
/// A snapshot of the session-cookie jar taken immediately after the pre-auth GET of the login page and
/// again after the login POST, so the session-fixation detector can diff whether the session identifier
/// was **rotated** across authentication (a fixed id ⇒ session fixation, CWE-384).
#[cfg(feature = "authvuln")]
#[derive(Debug, Clone)]
pub struct SessionCookieDiff {
    /// (name, value) of every cookie in the jar after the pre-auth GET of the login page.
    pub pre_auth: Vec<(String, String)>,
    /// (name, value) of every cookie in the jar after the login POST.
    pub post_auth: Vec<(String, String)>,
    /// Whether the login POST appeared to succeed (so a "not rotated" verdict is trustworthy).
    pub authenticated: bool,
}

/// The address rule of a scan (`--include`, `--exclude`, `--destructive`): whether the scan may
/// request `url`. The session-fixation login sends with its own client, outside the gates of the
/// harness, so it asks this rule before each address it requests.
pub type AddressGate = std::sync::Arc<dyn Fn(&Url) -> bool + Send + Sync>;

/// The result of a gated session-fixation login.
#[cfg(feature = "authvuln")]
#[derive(Debug, Clone)]
pub enum SessionProbe {
    /// The login ran; the cookies before and after.
    Done(SessionCookieDiff),
    /// The address rule refused an address, and it was not requested; names which one.
    Refused(&'static str),
}

/// [`session_fixation_probe_gated`] with no address rule: every address is requested, as before the
/// rule existed.
#[cfg(feature = "authvuln")]
pub async fn session_fixation_probe(login: &FormLogin) -> Result<SessionCookieDiff> {
    let allow_all: AddressGate = std::sync::Arc::new(|_| true);
    match session_fixation_probe_gated(login, &allow_all).await? {
        SessionProbe::Done(diff) => Ok(diff),
        SessionProbe::Refused(what) => anyhow::bail!("{what} was refused"),
    }
}

/// Perform a real, NON-DESTRUCTIVE login on a FRESH isolated cookie jar — reusing the shipped
/// GET-login-page → POST flow, injecting nothing — and snapshot the jar's cookies pre- and post-auth
/// ([RT:sessfix], SESSFIX-01). Reuses `parse_form`/`login_succeeded`; needs NO new login-replay door.
///
/// Before the login page, before the form's action and before each redirect, `gate` is asked; an
/// address it refuses is not requested and the result is [`SessionProbe::Refused`].
///
/// All egress here is this module's (auth infrastructure), NOT the detect send-monopoly — the
/// session-fixation detector calls THIS and issues no HTTP request itself, so the one-chokepoint
/// invariant for probe traffic is preserved. Gated `authvuln`.
#[cfg(feature = "authvuln")]
pub async fn session_fixation_probe_gated(login: &FormLogin, scan_gate: &AddressGate) -> Result<SessionProbe> {
    use reqwest_cookie_store::{CookieStore, CookieStoreMutex};
    use std::sync::atomic::{AtomicBool, Ordering};

    // the scan has no --scope-host: only the host of the login address receives the credentials
    let gate: AddressGate = {
        let (scan_gate, origin) = (scan_gate.clone(), LoginGuard::new(&login.login_url, &[]));
        std::sync::Arc::new(move |u: &Url| {
            let ok = origin.allows(u);
            if !ok {
                origin.refuse(u);
            }
            ok && scan_gate(u)
        })
    };
    let gate = &gate;
    let login_url = Url::parse(&login.login_url).map_err(|_| anyhow::anyhow!("unparseable login address"))?;
    if !gate(&login_url) {
        return Ok(SessionProbe::Refused("the login address"));
    }
    let jar = std::sync::Arc::new(CookieStoreMutex::new(CookieStore::new()));
    // set by the redirect rule when it stops at an address that the gate refuses
    let refused_redirect = std::sync::Arc::new(AtomicBool::new(false));
    let policy = {
        let (gate, refused) = (gate.clone(), refused_redirect.clone());
        reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("too many redirects")
            } else if gate(attempt.url()) {
                attempt.follow()
            } else {
                refused.store(true, Ordering::SeqCst);
                attempt.stop()
            }
        })
    };
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(crate::fetch::rustls_config()?)
        .redirect(policy)
        // the address of a GET login holds the password: it must not go on in a `Referer`
        .referer(false)
        .timeout(std::time::Duration::from_secs(30))
        .cookie_provider(jar.clone())
        .build()?;

    // 1. Pre-auth GET of the login page — the server establishes an anonymous session cookie here.
    let page = client
        .get(login_url)
        .send()
        .await
        .map_err(request_failed)?;
    if refused_redirect.load(Ordering::SeqCst) {
        return Ok(SessionProbe::Refused("a redirect of the login page"));
    }
    let base = page.url().clone();
    let body = crate::crawl::read_text_capped(page, MAX_LOGIN_PAGE_BYTES).await?;
    let pre_auth = snapshot_jar(&jar);

    // 2. Authenticate: reuse the shipped parse + submit (POST, or GET for a GET-method form).
    let parsed = parse_form(&body, &base, login);
    if !Url::parse(&parsed.action).is_ok_and(|u| gate(&u)) {
        return Ok(SessionProbe::Refused("the action of the login form"));
    }
    let resp = submit_form(&client, &parsed).await?;
    if refused_redirect.load(Ordering::SeqCst) {
        return Ok(SessionProbe::Refused("a redirect after the login"));
    }
    let authenticated = login_succeeded(&resp);
    let post_auth = snapshot_jar(&jar);

    Ok(SessionProbe::Done(SessionCookieDiff {
        pre_auth,
        post_auth,
        authenticated,
    }))
}

/// Snapshot every cookie currently in the jar as `(name, value)` pairs.
#[cfg(feature = "authvuln")]
fn snapshot_jar(jar: &reqwest_cookie_store::CookieStoreMutex) -> Vec<(String, String)> {
    match jar.lock() {
        Ok(store) => store
            .iter_any()
            .map(|c| (c.name().to_string(), c.value().to_string()))
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guard_allows_the_login_origin_its_https_upgrade_and_the_scope_hosts_only() {
        let guard = LoginGuard::new("http://app.test/login", &["api.test".into(), "files.test:8443".into()]);
        let yes = |u: &str| guard.allows(&Url::parse(u).unwrap());
        // decision 2026-12-20: the origin (scheme, host, port), so another port is refused
        assert!(yes("http://app.test/do") && yes("https://app.test/do") && yes("https://APP.test/x"));
        assert!(!yes("https://APP.test:8443/x") && !yes("http://app.test:8080/x"));
        assert!(yes("https://api.test:1/x") && yes("https://files.test:8443/x"));
        assert!(!yes("https://files.test/x"), "a host:port scope host is exact");
        assert!(!yes("https://evil.test/do") && !yes("https://app.test.evil.test/do") && !yes("ftp://app.test/"));
    }

    fn login() -> FormLogin {
        FormLogin {
            login_url: "http://host/login".to_string(),
            user_field: "username".to_string(),
            pass_field: "password".to_string(),
            username: "alice".to_string(),
            password: "s3cr3t".to_string(),
        }
    }

    #[test]
    fn captures_hidden_csrf_and_merges_credentials() {
        let html = r#"
            <html><body>
              <form action="/do-login" method="post">
                <input type="hidden" name="csrf" value="TOKEN123">
                <input type="text" name="username" value="">
                <input type="password" name="password" value="">
                <button type="submit">Go</button>
              </form>
            </body></html>"#;
        let base = Url::parse("http://host/login").unwrap();
        let parsed = parse_form(html, &base, &login());

        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.action, "http://host/do-login");
        // Hidden CSRF token captured verbatim.
        assert!(
            parsed
                .fields
                .contains(&("csrf".to_string(), "TOKEN123".to_string()))
        );
        // Configured credentials merged over the empty placeholders.
        assert!(
            parsed
                .fields
                .contains(&("username".to_string(), "alice".to_string()))
        );
        assert!(
            parsed
                .fields
                .contains(&("password".to_string(), "s3cr3t".to_string()))
        );
    }

    #[test]
    fn selects_form_with_password_when_multiple_forms_present() {
        // A decoy search form precedes the real login form; detection must pick the one with the
        // password field, not merely the first form (generic, not positional/hardcoded).
        let html = r#"
            <form action="/search"><input name="q" type="text"></form>
            <form action="/login" method="post">
              <input name="user" type="text">
              <input name="pw" type="password">
            </form>"#;
        let base = Url::parse("http://host/login").unwrap();
        let mut lg = login();
        lg.user_field = "user".to_string();
        lg.pass_field = "pw".to_string();
        let parsed = parse_form(html, &base, &lg);
        assert_eq!(parsed.action, "http://host/login");
        assert!(parsed.fields.iter().any(|(n, _)| n == "pw"));
        assert!(!parsed.fields.iter().any(|(n, _)| n == "q"));
    }

    #[test]
    fn empty_action_submits_back_to_login_page() {
        let html = r#"<form method="post"><input name="password" type="password"></form>"#;
        let base = Url::parse("http://host/login").unwrap();
        let parsed = parse_form(html, &base, &login());
        assert_eq!(parsed.action, "http://host/login");
    }

    #[test]
    fn login_location_detection() {
        assert!(is_login_location("/login?next=/"));
        assert!(is_login_location("https://host/account/signin"));
        assert!(!is_login_location("/dashboard"));
    }

    #[test]
    fn debug_redacts_password() {
        let s = format!("{:?}", login());
        assert!(s.contains("<redacted>"));
        assert!(!s.contains("s3cr3t"));
    }

    #[test]
    fn a_page_of_nested_unclosed_elements_is_parsed_in_bounded_time() {
        // `<rt>` outside `<ruby>` nests without limit and made the unbounded parse quadratic.
        let html = format!(
            "{}<form action='/do-login'><input name=username><input type=password name=password></form>",
            "<rt>".repeat(25_000)
        );
        let base = Url::parse("http://host/login").unwrap();
        let t = std::time::Instant::now();
        let parsed = parse_form(&html, &base, &login());
        assert!(
            t.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(parsed.action, "http://host/do-login");
    }
}
