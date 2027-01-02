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

/// How often a text is percent-decoded when it is compared: a server may decode more than once
/// (`%256cogout`), so the text and each of its first decodings are looked at.
const DECODE_LAYERS: usize = 3;

/// `text` with each `%XX` replaced by its byte; bytes that are not UTF-8 become U+FFFD, and the rest
/// of the text stays whole, so an invalid byte never hides what is next to it.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match (bytes[i], bytes.get(i + 1).and_then(|b| hex(*b)), bytes.get(i + 2).and_then(|b| hex(*b))) {
            (b'%', Some(hi), Some(lo)) => {
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `text` and its decodings, until nothing changes and at most [`DECODE_LAYERS`] times. In the query
/// (`plus`) the first decoding turns `+` into a space, as a form decoder does.
fn layers(text: &str, plus: bool) -> Vec<String> {
    let mut all = vec![text.to_owned()];
    for layer in 0..DECODE_LAYERS {
        let last = all.last().unwrap();
        let next = percent_decode(&if plus && layer == 0 { last.replace('+', " ") } else { last.clone() });
        if next == *last {
            break;
        }
        all.push(next);
    }
    all
}

/// The forms of an address (or of a part of it) that are compared: the text as it is and each decoding
/// of it, the part before the first `?` decoded as a path and the rest as a query.
pub(crate) fn address_forms(text: &str) -> Vec<String> {
    let (path, query) = match text.split_once('?') {
        Some((path, query)) => (layers(path, false), Some(layers(query, true))),
        None => (layers(text, false), None),
    };
    let count = path.len().max(query.as_ref().map_or(0, Vec::len));
    (0..count)
        .map(|i| {
            let mut form = path[i.min(path.len() - 1)].clone();
            if let Some(query) = &query {
                form.push('?');
                form.push_str(&query[i.min(query.len() - 1)]);
            }
            form
        })
        .collect()
}

/// Money-moving path segments — PolicyBlocked for SpecDerived non-negative invariants
/// (declaration = opt-in consent; [FLAG:money-blocked-by-default]).
#[cfg(any(feature = "authvuln", feature = "bizlogic", all(feature = "inject", feature = "proto")))]
const MONEY_MOVING_PATHS: &[&str] = &["/checkout", "/payment", "/transfer", "/refund"];

/// Whether the whole address (the server's own path followed by the operation path) is money-moving.
/// The host name does not count: `payment.example` is an ordinary host. The address is compared in
/// the forms a server sees (`crate::destructive::address_forms`: as written and percent-decoded up to
/// three times), after the URL parser's own changes: tab, CR and LF are dropped and `\` is `/`.
/// Shared by the bizlogic detectors, mass assignment and the JSON-body injection points, so it lives
/// here.
#[cfg(any(feature = "authvuln", feature = "bizlogic", all(feature = "inject", feature = "proto")))]
pub(crate) fn is_money_moving(server: &str, path: &str) -> bool {
    let server_path = match url::Url::parse(server) {
        Ok(u) => u.path().to_string(),
        // No scheme: drop what precedes the first `/` (the host), keep the rest.
        Err(_) => server.find('/').map(|i| server[i..].to_string()).unwrap_or_default(),
    };
    let whole = format!("{}/{}", server_path.trim_end_matches('/'), path.trim_start_matches('/'));
    let whole: String = whole.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).map(|c| if c == '\\' { '/' } else { c }).collect();
    // Only the path counts, not a query.
    let whole = whole.split(['?', '#']).next().unwrap_or("");
    address_forms(whole)
        .iter()
        .map(|form| form.to_ascii_lowercase())
        .any(|form| MONEY_MOVING_PATHS.iter().any(|m| form.contains(m)))
}

/// The forms of a configured word that are compared: the word and its decodings (a word may name an
/// encoded character).
pub(crate) fn word_forms(word: &str) -> Vec<String> {
    layers(word, false)
}

/// Does `text` hold a word of `blocklist`? Case-insensitive, in the text as it is and in its
/// percent-decodings (until nothing changes, at most 3 times); a word of the list may itself hold `/`,
/// a space or an encoded character. After a `?` the text is a query and `+` is a space; a text without
/// `?` (the name or value of a form field) is compared with `+` as it is and as a space.
pub fn has_blocked_word(text: &str, blocklist: &[String]) -> bool {
    let mut forms = address_forms(text);
    if !text.contains('?') {
        forms.extend(layers(text, true).into_iter().skip(1));
    }
    holds_word(&forms, blocklist)
}

/// Whether one of `forms` holds a word of the list (or a decoding of one), ignoring case.
fn holds_word(forms: &[String], blocklist: &[String]) -> bool {
    let forms: Vec<String> = forms.iter().map(|form| form.to_ascii_lowercase()).collect();
    blocklist.iter().filter(|word| !word.is_empty()).any(|word| {
        word_forms(&word.to_ascii_lowercase()).iter().any(|word| !word.is_empty() && forms.iter().any(|form| form.contains(word.as_str())))
    })
}

/// Does `url` look destructive under `blocklist`? Matches case-insensitively against the path and
/// query only (never the host, so `logout.example.com` is not falsely flagged by its host), in the
/// text as sent and in its percent-decodings (a server decodes `/%6cogout` and `?action=%64elete`
/// too); see [`has_blocked_word`]. In the path `+` is a plus.
pub fn is_destructive(url: &Url, blocklist: &[String]) -> bool {
    let mut hay = url.path().to_owned();
    if let Some(q) = url.query() {
        hay.push('?');
        hay.push_str(q);
    }
    holds_word(&address_forms(&hay), blocklist)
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
