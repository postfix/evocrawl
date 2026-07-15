//! robots.txt politeness (CRAWL-05).
//!
//! Fetches and caches each origin's `robots.txt` (once per origin), then answers `allowed(url)`
//! for the configured user-agent via [`texting_robots`]. Missing / unreachable / unparseable
//! robots is treated as allow-all (the conventional default). The whole check is toggleable: a
//! disabled cache always answers `true`.

use std::sync::Arc;

use dashmap::DashMap;
use texting_robots::Robot;
use url::Url;

/// Maximum robots.txt body bytes to read (avoids unbounded allocation on hostile servers).
const MAX_ROBOTS_BYTES: usize = 512 * 1024; // 512 KiB — robots.txt is conventionally tiny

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
        let body = resp.bytes().await.ok()?;
        if body.len() > MAX_ROBOTS_BYTES {
            return None; // oversized — treat as allow-all
        }
        Robot::new(&self.user_agent, &body).ok()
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
