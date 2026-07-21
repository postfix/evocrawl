//! Before/after-diff evidence redaction (SEC-16 credential/PII hygiene, red-team MA-5).
//!
//! The `race-limit-overrun` oracle's finding `evidence` carries a before/after **outcome diff** that
//! may quote a slice of the target's response body — and for redeem/balance endpoints that body can
//! contain session cookies, bearer tokens, and PII. [`ReproducibleRequest`](crate::detect::findings::
//! ReproducibleRequest) only scrubs REQUEST headers; there is no response-BODY scrubber. This module
//! is that scrubber, applied to EVERY body snippet before it enters `evidence` (landed with the FIRST
//! oracle that emits a diff — P81 — not deferred to P83, per red-team MA-5).
//!
//! Net-free, pure, deterministic. Redacts (case-insensitive): `Set-Cookie` values; sensitive
//! `key=value` / `key: value` / `"key":"value"` assignments (session / token / csrf / auth /
//! password / secret / api-key / cookie families); `Bearer <token>`; and email-shaped substrings.
//! The snippet is bounded to [`EVIDENCE_MAX`] chars (OUT-17 — bounded evidence).

/// The redaction placeholder.
pub const REDACTED: &str = "REDACTED";

/// Max evidence-snippet length (OUT-17: evidence is bounded).
pub const EVIDENCE_MAX: usize = 200;

/// Value-key prefixes (lower-cased) whose following value must be scrubbed. Matched as a token that
/// is immediately followed (modulo quotes/whitespace) by `=` or `:`.
const SENSITIVE_KEYS: &[&str] = &[
    "set-cookie",
    "cookie",
    "session",
    "sessionid",
    "sid",
    "jsessionid",
    "phpsessid",
    "token",
    "access_token",
    "refresh_token",
    "csrf",
    "xsrf",
    "auth",
    "authorization",
    "password",
    "passwd",
    "pwd",
    "secret",
    "apikey",
    "api_key",
    "api-key",
];

/// Redact a response-body snippet for finding `evidence` (SEC-16 / MA-5). Bounded + credential/PII
/// scrubbed. Deterministic and net-free.
pub fn redact_evidence(body: &str) -> String {
    // Bound first (char-safe), then scrub. Bounding first keeps the scan cheap and the output ≤ MAX.
    let snippet: String = body.chars().take(EVIDENCE_MAX).collect();
    let scrubbed = scrub_kv(&scrub_bearer(&scrub_emails(&snippet)));
    // Bounding may re-grow slightly if a replacement is longer; re-bound to keep the invariant hard.
    scrubbed.chars().take(EVIDENCE_MAX).collect()
}

/// Redact the value that follows a sensitive key + (`=`|`:`) up to a value terminator.
fn scrub_kv(s: &str) -> String {
    let bytes: Vec<char> = s.chars().collect();
    let lower: Vec<char> = s.to_ascii_lowercase().chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Try to match a sensitive key starting at i on a token boundary.
        let at_boundary = i == 0 || !is_key_char(bytes[i - 1]);
        let mut matched: Option<usize> = None; // key length in chars
        if at_boundary {
            for key in SENSITIVE_KEYS {
                let klen = key.chars().count();
                if i + klen <= lower.len()
                    && lower[i..i + klen].iter().collect::<String>() == *key
                    // key must not be a prefix of a longer identifier char (e.g. "sid" in "consider")
                    && (i + klen == bytes.len() || !is_key_char(bytes[i + klen]) || is_assign_lookahead(&bytes, i + klen))
                {
                    matched = Some(klen);
                    break;
                }
            }
        }
        match matched {
            Some(klen) => {
                // Emit the key verbatim.
                for c in &bytes[i..i + klen] {
                    out.push(*c);
                }
                let mut j = i + klen;
                // Skip optional quote/space then require an assignment op to treat as key=value.
                let mut k = j;
                while k < bytes.len() && (bytes[k] == '"' || bytes[k] == '\'' || bytes[k] == ' ') {
                    k += 1;
                }
                if k < bytes.len() && (bytes[k] == '=' || bytes[k] == ':') {
                    // Emit everything up to and including the assignment op + opening quote/space.
                    for c in &bytes[j..=k] {
                        out.push(*c);
                    }
                    j = k + 1;
                    // Skip opening quote/space of the value.
                    while j < bytes.len() && (bytes[j] == '"' || bytes[j] == '\'' || bytes[j] == ' ')
                    {
                        out.push(bytes[j]);
                        j += 1;
                    }
                    // Consume the value token up to a terminator.
                    let start = j;
                    while j < bytes.len() && !is_value_terminator(bytes[j]) {
                        j += 1;
                    }
                    if j > start {
                        out.push_str(REDACTED);
                    }
                    i = j;
                } else {
                    // Not an assignment — leave the key as-is, continue after it.
                    i += klen;
                }
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    out
}

/// Redact `Bearer <token>` (case-insensitive on the scheme).
fn scrub_bearer(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let needle = "bearer ";
    let lc: Vec<char> = lower.chars().collect();
    while i < chars.len() {
        if i + needle.len() <= lc.len()
            && lc[i..i + needle.len()].iter().collect::<String>() == needle
        {
            for c in &chars[i..i + needle.len()] {
                out.push(*c);
            }
            let mut j = i + needle.len();
            let start = j;
            while j < chars.len() && !is_value_terminator(chars[j]) {
                j += 1;
            }
            if j > start {
                out.push_str(REDACTED);
            }
            i = j;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Redact email-shaped substrings (`local@domain.tld`).
fn scrub_emails(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for token in split_keep(s) {
        if looks_like_email(&token) {
            out.push_str(REDACTED);
        } else {
            out.push_str(&token);
        }
    }
    out
}

/// Split into alternating word/separator chunks, keeping separators.
fn split_keep(s: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut cur_wordish = None::<bool>;
    for c in s.chars() {
        let wordish = c.is_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | '+');
        match cur_wordish {
            Some(w) if w == wordish => cur.push(c),
            _ => {
                if !cur.is_empty() {
                    chunks.push(std::mem::take(&mut cur));
                }
                cur.push(c);
                cur_wordish = Some(wordish);
            }
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn looks_like_email(t: &str) -> bool {
    let at = t.find('@');
    match at {
        Some(pos) if pos > 0 && pos + 1 < t.len() => {
            let domain = &t[pos + 1..];
            domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        }
        _ => false,
    }
}

fn is_key_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// After a key token, an assignment op (possibly after quote/space) marks a genuine key=value even if
/// the char right after the key would otherwise be a key char boundary check false-negative.
fn is_assign_lookahead(chars: &[char], mut k: usize) -> bool {
    while k < chars.len() && (chars[k] == '"' || chars[k] == '\'' || chars[k] == ' ') {
        k += 1;
    }
    k < chars.len() && (chars[k] == '=' || chars[k] == ':')
}

fn is_value_terminator(c: char) -> bool {
    matches!(
        c,
        ';' | '&' | ',' | '"' | '\'' | ' ' | '\t' | '\r' | '\n' | '}' | ']' | ')'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_set_cookie_value() {
        let body = "Set-Cookie: session=SUPERSECRET123; Path=/";
        let r = redact_evidence(body);
        assert!(!r.contains("SUPERSECRET123"), "cookie value leaked: {r}");
        assert!(r.contains(REDACTED));
    }

    #[test]
    fn redacts_json_token_and_password() {
        let body = r#"{"token":"abc.DEF.ghi","password":"hunter2","ok":true}"#;
        let r = redact_evidence(body);
        assert!(!r.contains("abc.DEF.ghi"));
        assert!(!r.contains("hunter2"));
        assert!(r.contains(REDACTED));
        // Non-sensitive structure survives.
        assert!(r.contains("ok"));
    }

    #[test]
    fn redacts_bearer_token() {
        let body = "Authorization: Bearer eyJhbGciOiJexampletoken";
        let r = redact_evidence(body);
        assert!(!r.contains("eyJhbGciOiJexampletoken"));
        assert!(r.contains(REDACTED));
    }

    #[test]
    fn redacts_email_pii() {
        let body = "user alice@example.com redeemed";
        let r = redact_evidence(body);
        assert!(!r.contains("alice@example.com"));
        assert!(r.contains(REDACTED));
        assert!(r.contains("redeemed"));
    }

    #[test]
    fn preserves_non_sensitive_body() {
        let body = "status=redeemed count=3 amount=100";
        let r = redact_evidence(body);
        assert!(r.contains("redeemed"));
        assert!(r.contains("100"));
    }

    #[test]
    fn bounds_length() {
        let body = "x".repeat(1000);
        let r = redact_evidence(&body);
        assert!(r.chars().count() <= EVIDENCE_MAX);
    }
}
