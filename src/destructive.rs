//! Destructive-action avoidance (CRAWL-06).
//!
//! A security crawler must not become a liability by walking into state-changing links
//! (`/logout`, `/delete/…`, `/account/destroy`, …). Discovered links whose path or query contains
//! a blocklist token are recorded and skipped — never enqueued. The list is configurable and the
//! whole filter is toggleable. Forms are never auto-submitted in this phase, so the "no destructive
//! form submission" half of CRAWL-06 holds by construction.

use url::Url;

/// The default destructive-action token blocklist (case-insensitive substring match on path+query).
pub const DEFAULT_BLOCKLIST: &[&str] = &[
    "logout",
    "signout",
    "sign-out",
    "logoff",
    "log-off",
    "log_out",
    "sign_out",
    "delete",
    "remove",
    "destroy",
    "drop",
    "purge",
    "revoke",
    "deactivate",
    "unsubscribe",
    "disable",
];

/// The default blocklist as owned `String`s (for config defaults).
pub fn default_blocklist() -> Vec<String> {
    DEFAULT_BLOCKLIST.iter().map(|s| s.to_string()).collect()
}

/// Does `url` look destructive under `blocklist`? Matches case-insensitively against the path and
/// query only (never the host, so `logout.example.com` is not falsely flagged by its host).
pub fn is_destructive(url: &Url, blocklist: &[String]) -> bool {
    let mut hay = url.path().to_ascii_lowercase();
    if let Some(q) = url.query() {
        hay.push('?');
        hay.push_str(&q.to_ascii_lowercase());
    }
    blocklist
        .iter()
        .any(|tok| !tok.is_empty() && hay.contains(&tok.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn flags_known_destructive_paths() {
        let bl = default_blocklist();
        assert!(is_destructive(&u("http://a.com/logout"), &bl));
        assert!(is_destructive(&u("http://a.com/user/delete/5"), &bl));
        assert!(is_destructive(&u("http://a.com/x?action=destroy"), &bl));
        assert!(is_destructive(&u("http://a.com/account/DeActivate"), &bl));
    }

    #[test]
    fn passes_benign_paths_and_ignores_host() {
        let bl = default_blocklist();
        assert!(!is_destructive(&u("http://a.com/about"), &bl));
        assert!(!is_destructive(&u("http://a.com/products/1"), &bl));
        // token in host must not trip it.
        assert!(!is_destructive(&u("http://logout.a.com/home"), &bl));
    }

    #[test]
    fn respects_custom_list() {
        let bl = vec!["danger".to_string()];
        assert!(is_destructive(&u("http://a.com/danger"), &bl));
        assert!(!is_destructive(&u("http://a.com/logout"), &bl)); // not in custom list
    }
}
