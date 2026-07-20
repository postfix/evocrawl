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
pub async fn submit(login: &FormLogin, client: &reqwest::Client) -> Result<bool> {
    // 1. GET the login page and read the body. The scraper DOM is `!Send`, so all parsing happens
    //    below in a scope that drops the DOM before the next `.await`.
    let page = client.get(&login.login_url).send().await?;
    let base = page.url().clone();
    let body = page.text().await?;

    let parsed = parse_form(&body, &base, login);

    // 2. Submit as application/x-www-form-urlencoded (built with `url::form_urlencoded` — no extra
    //    reqwest feature needed, keeping the static build minimal).
    let action_url = Url::parse(&parsed.action)
        .map_err(|e| anyhow::anyhow!("unparseable login form action {:?}: {e}", parsed.action))?;
    let encoded: String = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parsed.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    let resp = if parsed.method == "GET" {
        let mut u = action_url;
        u.set_query(Some(&encoded));
        client.get(u).send().await?
    } else {
        client
            .post(action_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(encoded)
            .send()
            .await?
    };

    Ok(login_succeeded(&resp))
}

/// Parse the login form out of `html`, resolving the action against `base` and merging in the
/// configured credentials. Public-crate-internal ([RT:replay-flow-helper-visibility], MULTISTEP-02)
/// so `Harness::replay_flow` can reuse the shipped GET→parse→POST flow without a live server.
pub(crate) fn parse_form(html: &str, base: &Url, login: &FormLogin) -> ParsedForm {
    let doc = Html::parse_document(html);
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
        set_field(&mut out, name, &value);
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

/// Perform a real, NON-DESTRUCTIVE login on a FRESH isolated cookie jar — reusing the shipped
/// GET-login-page → POST flow, injecting nothing — and snapshot the jar's cookies pre- and post-auth
/// ([RT:sessfix], SESSFIX-01). Reuses `parse_form`/`login_succeeded`; needs NO new login-replay door.
///
/// All egress here is this module's (auth infrastructure), NOT the detect send-monopoly — the
/// session-fixation detector calls THIS and issues no HTTP request itself, so the one-chokepoint
/// invariant for probe traffic is preserved. Gated `authvuln`.
#[cfg(feature = "authvuln")]
pub async fn session_fixation_probe(login: &FormLogin) -> Result<SessionCookieDiff> {
    use reqwest_cookie_store::{CookieStore, CookieStoreMutex};

    let jar = std::sync::Arc::new(CookieStoreMutex::new(CookieStore::new()));
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(crate::fetch::rustls_config()?)
        .redirect(reqwest::redirect::Policy::limited(10))
        .timeout(std::time::Duration::from_secs(30))
        .cookie_provider(jar.clone())
        .build()?;

    // 1. Pre-auth GET of the login page — the server establishes an anonymous session cookie here.
    let page = client.get(&login.login_url).send().await?;
    let base = page.url().clone();
    let body = page.text().await?;
    let pre_auth = snapshot_jar(&jar);

    // 2. Authenticate: reuse the shipped parse + submit (POST, or GET for a GET-method form).
    let parsed = parse_form(&body, &base, login);
    let action_url = Url::parse(&parsed.action)
        .map_err(|e| anyhow::anyhow!("unparseable login form action {:?}: {e}", parsed.action))?;
    let encoded: String = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parsed.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    let resp = if parsed.method == "GET" {
        let mut u = action_url;
        u.set_query(Some(&encoded));
        client.get(u).send().await?
    } else {
        client
            .post(action_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(encoded)
            .send()
            .await?
    };
    let authenticated = login_succeeded(&resp);
    let post_auth = snapshot_jar(&jar);

    Ok(SessionCookieDiff {
        pre_auth,
        post_auth,
        authenticated,
    })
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
}
