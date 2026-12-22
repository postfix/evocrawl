//! Auth-aware session guard — bounded re-authentication (AUTH-06).
//!
//! During a long crawl a session can expire: the server starts redirecting authenticated requests
//! back to the login page (or renders a logout/login marker). The [`ReloginGuard`] detects that and
//! re-runs the configured mechanism (form login re-POST, or an OAuth2 token re-fetch), with
//! **bounded** attempts and **exponential backoff**. Once the attempt budget is exhausted it gives
//! up cleanly — every later detection returns [`Outcome::GaveUp`] with no further work, so a
//! permanently-failing login can never spin the crawler in an infinite re-login loop (the POC's
//! silent/unbounded-retry landmine, LANDMINES §D-24/26).
//!
//! Coordination: the async mutex is held across the backoff+attempt, so exactly one worker performs
//! a re-auth at a time; peers that detected the same loss block briefly, observe the advanced
//! *generation*, and get [`Outcome::Refreshed`] (retry with the fresh session) instead of piling on
//! redundant logins (no thundering herd).

use parking_lot::RwLock;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use crate::error::Result;
use crate::login::{self, FormLogin};
use crate::oauth::{self, OAuth2Settings};

/// How a session is re-established when auth loss is detected.
pub enum ReAuth {
    /// Re-authentication is not available for the active mechanism (e.g. stateless auth).
    None,
    /// Re-POST the login form (AUTH-01). `client` shares the crawl's cookie jar.
    Form {
        /// The form-login parameters to resubmit.
        login: FormLogin,
        /// A reqwest client sharing the crawl jar (redirects on).
        client: reqwest::Client,
        /// Where the credentials may go (the same guard as the crawl login).
        guard: crate::login::LoginGuard,
    },
    /// Re-fetch an OAuth2 token and publish it into the shared token cell (AUTH-05/06).
    OAuth {
        /// The OAuth2 settings to re-run.
        settings: OAuth2Settings,
        /// The SSRF-safe token client.
        http: reqwest::Client,
        /// The shared token cell the auth context reads on each request.
        token: Arc<RwLock<String>>,
    },
}

/// The result of a re-auth attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Re-login is not configured/enabled — the caller should not retry.
    Disabled,
    /// This call performed a successful re-auth; the caller should retry its request. Carries the
    /// new session generation.
    Reauthed(u64),
    /// A peer already re-authed since the caller's generation; retry with the fresh session.
    Refreshed(u64),
    /// This attempt failed but the budget is not exhausted; the caller should not retry now.
    Failed,
    /// The attempt budget is exhausted (or was already); the caller must NOT retry. Bounded — this
    /// is the state that guarantees no infinite loop.
    GaveUp,
}

#[derive(Default)]
struct GuardState {
    attempts: usize,
    succeeded: usize,
    generation: u64,
    gave_up: bool,
}

/// A shared, bounded re-authentication coordinator (AUTH-06).
pub struct ReloginGuard {
    reauth: ReAuth,
    max_attempts: usize,
    backoff_base: Duration,
    /// Lower-cased marker substrings that, in a redirect `Location` / final URL / body, indicate
    /// auth loss (in addition to the built-in login/signin heuristic).
    markers: Vec<String>,
    state: Mutex<GuardState>,
}

impl ReloginGuard {
    /// Build a guard. `max_attempts == 0` or [`ReAuth::None`] disables re-login.
    pub fn new(
        reauth: ReAuth,
        max_attempts: usize,
        backoff_base: Duration,
        markers: Vec<String>,
    ) -> Self {
        Self {
            reauth,
            max_attempts,
            backoff_base,
            markers: markers.iter().map(|m| m.to_ascii_lowercase()).collect(),
            state: Mutex::new(GuardState::default()),
        }
    }

    /// Is re-login available and within budget conceptually (mechanism present + attempts allowed)?
    pub fn enabled(&self) -> bool {
        self.max_attempts > 0 && !matches!(self.reauth, ReAuth::None)
    }

    /// The configured attempt bound (used by callers to cap per-request local retries).
    pub fn max_attempts(&self) -> usize {
        self.max_attempts
    }

    /// Does this response signal auth loss? A redirect `Location` (or final URL / body) that points
    /// at a login page or matches a configured marker.
    pub fn detects(
        &self,
        redirect_location: Option<&str>,
        final_url: &str,
        body: Option<&str>,
    ) -> bool {
        if !self.enabled() {
            return false;
        }
        if let Some(loc) = redirect_location
            && (login::is_login_location(loc) || self.matches_marker(loc))
        {
            return true;
        }
        if login::is_login_location(final_url) || self.matches_marker(final_url) {
            return true;
        }
        if let Some(body) = body
            && !self.markers.is_empty()
        {
            let lower = body.to_ascii_lowercase();
            if self.markers.iter().any(|m| lower.contains(m)) {
                return true;
            }
        }
        false
    }

    fn matches_marker(&self, s: &str) -> bool {
        if self.markers.is_empty() {
            return false;
        }
        let lower = s.to_ascii_lowercase();
        self.markers.iter().any(|m| lower.contains(m))
    }

    /// Ensure the session is re-authenticated. `seen_gen` is the session generation the caller last
    /// observed; if a peer already advanced past it, the caller is told to retry ([`Outcome::Refreshed`])
    /// without spending an attempt. Otherwise one bounded attempt (with exponential backoff) runs.
    pub async fn ensure(&self, seen_gen: u64) -> Outcome {
        if !self.enabled() {
            return Outcome::Disabled;
        }
        // Serialize: only one re-auth in flight; peers queue and observe the advanced generation.
        let mut st = self.state.lock().await;
        if st.gave_up {
            return Outcome::GaveUp;
        }
        if st.generation > seen_gen {
            return Outcome::Refreshed(st.generation);
        }
        if st.attempts >= self.max_attempts {
            st.gave_up = true; // budget exhausted — bounded stop.
            return Outcome::GaveUp;
        }

        st.attempts += 1;
        let n = st.attempts;
        // Exponential backoff BEFORE the attempt: base * 2^(n-1), shift capped to avoid overflow.
        let shift = (n as u32 - 1).min(16);
        let delay = self
            .backoff_base
            .checked_mul(1u32 << shift)
            .unwrap_or(self.backoff_base);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }

        let ok = self.perform().await.unwrap_or(false);
        if ok {
            st.succeeded += 1;
            st.generation += 1;
            Outcome::Reauthed(st.generation)
        } else if st.attempts >= self.max_attempts {
            st.gave_up = true; // last attempt failed — give up.
            Outcome::GaveUp
        } else {
            Outcome::Failed
        }
    }

    /// Run the configured re-auth mechanism once. `Ok(true)` = session re-established.
    async fn perform(&self) -> Result<bool> {
        match &self.reauth {
            ReAuth::None => Ok(false),
            ReAuth::Form { login, client, guard } => login::submit_guarded(login, client, guard).await,
            ReAuth::OAuth {
                settings,
                http,
                token,
            } => match oauth::obtain_token(settings, http).await {
                Ok(new_token) => {
                    *token.write() = new_token;
                    Ok(true)
                }
                Err(_) => Ok(false),
            },
        }
    }

    /// The current session generation (0 before any re-auth).
    pub async fn generation(&self) -> u64 {
        self.state.lock().await.generation
    }

    /// Final report stats: `(attempts, succeeded, gave_up)`.
    pub async fn stats(&self) -> (usize, usize, bool) {
        let st = self.state.lock().await;
        (st.attempts, st.succeeded, st.gave_up)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_when_no_mechanism() {
        let g = ReloginGuard::new(ReAuth::None, 3, Duration::ZERO, vec![]);
        assert!(!g.enabled());
        assert_eq!(g.ensure(0).await, Outcome::Disabled);
    }

    #[tokio::test]
    async fn bounded_failure_gives_up_after_max_attempts() {
        // ReAuth::Form with an unreachable client always fails → each ensure() consumes one attempt;
        // after `max` the guard gives up and never attempts again (no infinite loop).
        let login = FormLogin {
            login_url: "http://127.0.0.1:1/login".to_string(), // unroutable → transport error
            user_field: "u".into(),
            pass_field: "p".into(),
            username: "a".into(),
            password: "b".into(),
        };
        // reqwest (rustls-no-provider) needs a crypto provider installed before building a client.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
        let g = ReloginGuard::new(ReAuth::Form { guard: crate::login::LoginGuard::new(&login.login_url, &[]), login, client }, 3, Duration::ZERO, vec![]);
        let mut session_gen = 0u64;
        let mut outcomes = Vec::new();
        for _ in 0..6 {
            let o = g.ensure(session_gen).await;
            if let Outcome::Reauthed(n) | Outcome::Refreshed(n) = o {
                session_gen = n;
            }
            outcomes.push(o);
        }
        let (attempts, succeeded, gave_up) = g.stats().await;
        assert_eq!(attempts, 3, "must stop attempting at the bound");
        assert_eq!(succeeded, 0);
        assert!(gave_up, "must give up after exhausting the bound");
        // The tail outcomes are all GaveUp — bounded, no further attempts.
        assert_eq!(outcomes.last(), Some(&Outcome::GaveUp));
    }

    #[tokio::test]
    async fn detects_login_redirect_and_marker() {
        let login = FormLogin {
            login_url: "http://h/login".into(),
            user_field: "u".into(),
            pass_field: "p".into(),
            username: "a".into(),
            password: "b".into(),
        };
        // reqwest (rustls-no-provider) needs a crypto provider installed before building a client.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::new();
        let g = ReloginGuard::new(
            ReAuth::Form { guard: crate::login::LoginGuard::new(&login.login_url, &[]), login, client },
            2,
            Duration::ZERO,
            vec!["session expired".into()],
        );
        assert!(g.detects(Some("/login?next=/x"), "http://h/x", None));
        assert!(g.detects(
            None,
            "http://h/x",
            Some("Your SESSION EXPIRED, please log in")
        ));
        assert!(!g.detects(None, "http://h/dashboard", Some("welcome back")));
    }

    /// The re-login goes through the same guard as the crawl login: a form whose action is on a
    /// host that is not the login host is not sent, and the re-login fails.
    #[tokio::test]
    async fn relogin_refuses_a_form_action_on_another_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn serve(ip: &'static str, page: String) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
            let l = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
            let port = l.local_addr().unwrap().port();
            let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = n.clone();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut b = [0u8; 4096];
                    let _ = s.read(&mut b).await;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
            (port, n)
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (other, other_hits) = serve("127.0.0.2", "in".into()).await;
        let (port, _) = serve("127.0.0.1", format!("<form method=post action='http://127.0.0.2:{other}/do'><input name=u><input type=password name=p></form>")).await;
        let login = FormLogin {
            login_url: format!("http://127.0.0.1:{port}/login"),
            user_field: "u".into(),
            pass_field: "p".into(),
            username: "a".into(),
            password: "b".into(),
        };
        let guard = crate::login::LoginGuard::new(&login.login_url, &[]);
        let client = reqwest::Client::new();
        let g = ReloginGuard::new(ReAuth::Form { login, client, guard }, 1, Duration::ZERO, vec![]);
        assert!(!matches!(g.ensure(0).await, Outcome::Reauthed(_)));
        assert_eq!(other_hits.load(std::sync::atomic::Ordering::SeqCst), 0, "the other host is not requested");
    }
}
