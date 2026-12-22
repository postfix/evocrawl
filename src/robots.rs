//! robots.txt politeness (CRAWL-05).
//!
//! Fetches and caches each origin's `robots.txt` (once per origin), then answers `allowed(url)`
//! for the configured user-agent via [`texting_robots`]. Missing / unreachable / unparseable
//! robots is treated as allow-all (the conventional default). The whole check is toggleable: a
//! disabled cache always answers `true`.
//!
//! The file and the addresses are the server's, so the work they cause is bounded: only the first
//! [`MAX_STAR_RULES`] rules that hold a `*` only and the first [`MAX_DOLLAR_RULES`] with a `$` count
//! (each `$` rule is a regular expression that every address is tested against), a file longer than [`MAX_ROBOTS_BYTES`] is
//! used up to its last full line within the limit, and an address longer than
//! [`MAX_TESTED_URL_BYTES`] is not tested.

use std::sync::Arc;

use dashmap::DashMap;
use texting_robots::Robot;
use url::Url;

/// Maximum robots.txt body bytes to read (avoids unbounded allocation on hostile servers).
const MAX_ROBOTS_BYTES: usize = 512 * 1024; // 512 KiB — robots.txt is conventionally tiny

/// Rules with a `*` or a `$` that count. Rules without either (a prefix comparison) all count. The
/// count is over the whole file, not only the group of our user agent: reading the groups would be
/// a second robots parser.
const MAX_STAR_RULES: usize = 5_000;

/// Rules with a `$` that count, on their own count. Each is a regular expression that keeps working
/// memory per thread, so the limit is lower (5,000 of them needed 1.3 GiB).
const MAX_DOLLAR_RULES: usize = 500;

/// The longest address (in bytes) that is tested against the rules. A longer one can never be sent
/// (the request line of a server is limited long before), so `allowed` answers at once.
const MAX_TESTED_URL_BYTES: usize = 65_534;

/// Per-origin robots.txt cache.
pub struct RobotsCache {
    enabled: bool,
    user_agent: String,
    client: reqwest::Client,
    /// origin (`scheme://host:port`) → parsed robot (or `None` = allow-all).
    cache: DashMap<String, Arc<Option<Robot>>>,
}

impl RobotsCache {
    /// Build a cache. When `enabled` is false, [`allowed`](Self::allowed) always returns `true`.
    pub fn new(enabled: bool, user_agent: impl Into<String>, client: reqwest::Client) -> Self {
        Self {
            enabled,
            user_agent: user_agent.into(),
            client,
            cache: DashMap::new(),
        }
    }

    /// Whether robots.txt is being enforced.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Is `url` allowed for our user-agent? Fetches + caches the origin's robots.txt on first use.
    pub async fn allowed(&self, url: &Url) -> bool {
        if !self.enabled {
            return true;
        }
        if url.as_str().len() > MAX_TESTED_URL_BYTES {
            return true;
        }
        let Some(origin) = origin_of(url) else {
            return true;
        };

        if let Some(entry) = self.cache.get(&origin) {
            return check(entry.value(), url);
        }

        let robot = self.fetch_robot(&origin).await;
        let arc = Arc::new(robot);
        let verdict = check(&arc, url);
        self.cache.insert(origin, arc);
        verdict
    }

    /// Fetch + parse an origin's robots.txt; any failure → `None` (allow-all).
    async fn fetch_robot(&self, origin: &str) -> Option<Robot> {
        let robots_url = format!("{origin}/robots.txt");
        let resp = self.client.get(&robots_url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = read_first_part(resp, MAX_ROBOTS_BYTES).await?;
        let body = limit_wildcard_rules(&body, MAX_STAR_RULES, MAX_DOLLAR_RULES);
        Robot::new(&self.user_agent, &body).ok()
    }
}

/// The first `limit` bytes of the body, cut after the last full line when there is more (with one
/// warning of fixed text); never more than `limit` bytes plus one piece are read. A transfer that
/// fails → `None`.
async fn read_first_part(mut resp: reqwest::Response, limit: usize) -> Option<Vec<u8>> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        body.extend_from_slice(&chunk);
        if body.len() > limit {
            body.truncate(limit);
            // a line that the limit cuts is dropped: half a rule could forbid more than it says
            body.truncate(
                body.iter()
                    .rposition(|b| matches!(b, b'\n' | b'\r'))
                    .map_or(0, |i| i + 1),
            );
            tracing::warn!(
                limit,
                "robots.txt is longer than the limit; only its first part is used"
            );
            break;
        }
    }
    Some(body)
}

/// `body` without the rules that hold a `*` or a `$` beyond the first `star_limit` of those with a `*`
/// only and the first `dollar_limit` of those with a `$` (each count on its own; one warning of fixed
/// text for each limit that was reached, with the number). A rule line is one that starts, after
/// blanks, with `allow` or a spelling of `disallow` (all begin `dis` or `dia`); its value ends at a
/// `#`. A line that is no rule but looks like one is dropped too, which loses nothing: the parser would
/// not read it as a rule.
///
/// A dropped rule is replaced by [`NO_EFFECT`], not removed: agent lines that stand next to each other
/// form one group, so removing every rule of a group would join its agent lines with those of the next
/// group, and the rules of the next group would apply to both.
#[doc(hidden)]
pub fn limit_wildcard_rules(body: &[u8], star_limit: usize, dollar_limit: usize) -> std::borrow::Cow<'_, [u8]> {
    let (mut stars, mut dollars) = (0usize, 0usize);
    let (mut stars_ignored, mut dollars_ignored) = (0usize, 0usize);
    let mut kept: Option<Vec<u8>> = None;
    let mut offset = 0usize;
    // the parser ends a line at \n or \r, and the library turns a NUL into \n first
    for line in body.split_inclusive(|b| matches!(b, b'\n' | b'\r' | 0)) {
        let drop_it = match wildcard_kind(line) {
            Some(Wildcard::Dollar) => {
                dollars += 1;
                dollars > dollar_limit
            }
            Some(Wildcard::Star) => {
                stars += 1;
                stars > star_limit
            }
            None => false,
        };
        if drop_it {
            match wildcard_kind(line) {
                Some(Wildcard::Dollar) => dollars_ignored += 1,
                _ => stars_ignored += 1,
            }
            kept.get_or_insert_with(|| body[..offset].to_vec()).extend_from_slice(NO_EFFECT);
        } else if let Some(k) = kept.as_mut() {
            k.extend_from_slice(line);
        }
        offset += line.len();
    }
    if stars_ignored > 0 {
        tracing::warn!(
            ignored = stars_ignored,
            limit = star_limit,
            "robots.txt has more rules with a `*` than are used; the rest are ignored"
        );
    }
    if dollars_ignored > 0 {
        tracing::warn!(
            ignored = dollars_ignored,
            limit = dollar_limit,
            "robots.txt has more rules with a `$` than are used; the rest are ignored"
        );
    }
    kept.map_or(std::borrow::Cow::Borrowed(body), std::borrow::Cow::Owned)
}

/// The line that takes the place of a dropped rule.
const NO_EFFECT: &[u8] = b"crawl-delay:0\n";

#[derive(Clone, Copy)]
enum Wildcard {
    /// A `*` and no `$`.
    Star,
    /// A `$` (with or without a `*`): a regular expression of its own.
    Dollar,
}

fn wildcard_kind(line: &[u8]) -> Option<Wildcard> {
    let line = line.trim_ascii_start();
    let starts = |p: &[u8]| line.len() >= p.len() && line[..p.len()].eq_ignore_ascii_case(p);
    if !(starts(b"allow") || starts(b"dis") || starts(b"dia")) {
        return None;
    }
    let value = line.split(|b| *b == b'#').next().unwrap_or(line);
    if value.contains(&b'$') {
        Some(Wildcard::Dollar)
    } else if value.contains(&b'*') {
        Some(Wildcard::Star)
    } else {
        None
    }
}

/// `scheme://host:port` origin of a URL.
fn origin_of(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some(format!("{}://{host}:{port}", url.scheme()))
}

/// Consult a cached robot (or allow-all when `None`).
fn check(robot: &Option<Robot>, url: &Url) -> bool {
    match robot {
        Some(r) => r.allowed(url.as_str()),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_cache_allows_everything() {
        // reqwest's default client needs a rustls provider installed (rustls-no-provider feature).
        let _ = rustls::crypto::ring::default_provider().install_default();
        let rc = RobotsCache::new(false, "evocrawl", reqwest::Client::new());
        assert!(!rc.enabled());
        // synchronous check on the disabled fast-path (no network).
        let url = Url::parse("http://ex.com/anything").unwrap();
        let fut = rc.allowed(&url);
        // poll-free: disabled returns immediately; use a runtime to drive the tiny future.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(rt.block_on(fut));
    }

    #[test]
    fn robot_rules_are_honored_when_present() {
        let robot = Robot::new("evocrawl", b"User-agent: *\nDisallow: /private\n").unwrap();
        let some = Some(robot);
        assert!(!check(
            &some,
            &Url::parse("http://ex.com/private/x").unwrap()
        ));
        assert!(check(&some, &Url::parse("http://ex.com/public/x").unwrap()));
        // missing robots → allow-all.
        assert!(check(
            &None,
            &Url::parse("http://ex.com/private/x").unwrap()
        ));
    }
}
