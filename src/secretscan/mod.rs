//! Passive secret-exposure scanning (SECRET-01, `secretscan` feature).
//!
//! Runs DURING the crawl, over response bodies while they are live in the worker, then the body is
//! discarded exactly as before — no body is retained on the surface, pooled, or written to disk
//! (SECRET-01). Only the FINDINGS are carried, and a finding is a few hundred bytes, not the
//! megabytes of a body: that distinction is why carrying findings is safe where carrying content
//! is not (BLOCKER-1, dissolved at Gate 2).
//!
//! PRODUCT DECISION (2026-09-07): the credential VALUE is carried in the finding and appears in the
//! serialized report, because the operator needs it to revoke the key. This reverses the original
//! SECRET-02 never-carry clause. It is scoped precisely: the value appears in the REPORT, and never
//! in a log or a `Debug` render — see [`SecretValue`], whose `Debug` is hand-written to redact. A
//! report and a log are different channels reaching different people.
//!
//! Provider signatures and validators are in [`providers`]. JSON/config capture, the syntax walk,
//! cross-source dedup and entropy are later slices.

use crate::detect::findings::{Confidence, Severity};
use serde::{Deserialize, Serialize};

pub(crate) mod providers;

/// A discovered credential.
///
/// Serializes VERBATIM — that is the product decision, so the operator can revoke it — but its
/// `Debug` is REDACTED. Deriving `Debug` would let a stray `{:?}` or a panic message spill a live
/// credential into a terminal or a CI log, a channel nobody decided to carry it into.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretValue(pub String);

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretValue(<redacted, {} bytes>)", self.0.len())
    }
}

impl SecretValue {
    /// The credential itself. Named `expose` rather than offered through `Display`/`AsRef` so every
    /// call site that reaches the raw value is greppable and deliberate.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Where a credential was served from (SECRET-08). A confidence, severity, and dedup signal in
/// later slices; carried from slice 1 so the finding shape does not change under them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    ExternalBundle,
    InlineScript,
    ApiJson,
    ConfigBody,
}

/// One exposed credential, before conversion into the engine's shared `Finding` shape.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Provider label from `providers.rs`, for example `github`.
    pub provider: String,
    /// Where it was served.
    pub source_kind: SourceKind,
    /// The serving URL.
    pub url: String,
    /// The credential. Serialized verbatim; redacted in `Debug`.
    pub value: SecretValue,
    /// Structural evidence: Firm only when the provider's own validator passed.
    #[serde(default = "default_confidence")]
    pub confidence: Confidence,
    /// Impact of the credential class (lower for documented test or publishable keys).
    #[serde(default = "default_severity")]
    pub severity: Severity,
}

/// A surface saved by the tracer has neither field: it was a shape-only match.
fn default_confidence() -> Confidence {
    Confidence::Tentative
}

fn default_severity() -> Severity {
    Severity::High
}

impl std::fmt::Debug for SecretFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretFinding(<redacted>)")
    }
}

pub const WITHHELD_SEED: &str = "[withheld]";
pub(crate) const REDACTED_LOCATION: &str = "https://redacted.invalid/";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    #[default]
    Complete,
    Partial,
    Unavailable,
    PartialUnavailable,
}

impl Coverage {
    pub(crate) fn is_complete(&self) -> bool {
        *self == Self::Complete
    }

    pub(crate) fn is_partial(self) -> bool {
        matches!(self, Self::Partial | Self::PartialUnavailable)
    }

    pub fn unavailable(self) -> Self {
        if self.is_partial() { Self::PartialUnavailable } else { Self::Unavailable }
    }
}

/// The literal that every provider class starts with, or contains for classes recognised by an
/// infix. When coverage is partial a dropped match could be in any ordinary location, so a location
/// holding one of these is redacted. Over-redacting there is acceptable; missing a class is not, so
/// this list must name every class in `providers.rs`.
const PARTIAL_MARKERS: &[&str] = &[
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_", "glpat-", "AKIA", "ASIA", "service_account",
    "T3BlbkFJ", "sk-", "eyJ", "AIza", "sk_", "rk_", "pk_", "xox", "xapp-", "SK", "SG.", "Q~",
];

/// Length of the pieces of a key that are compared with a location: 16 base64 characters carry
/// 96 bits, far more than an ordinary string repeats by chance.
const PIECE: usize = 16;

/// Key text as it can appear in a URL, an attribute or a script: without whitespace, `+` (a space in
/// a query), backslashes and the line-break escapes `\n` and `\r`.
fn key_form(text: &str) -> String {
    let mut form = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next_if(|c| matches!(c, 'n' | 'r'));
            }
            '+' => {}
            c if c.is_whitespace() => {}
            c => form.push(c),
        }
    }
    form
}

/// The key text of a finding in `key_form`, one entry per key string.
fn own_forms(finding: &SecretFinding) -> Vec<String> {
    providers::key_texts(&finding.provider, finding.value.expose()).into_iter().map(key_form).collect()
}

fn is_key(finding: &SecretFinding) -> bool {
    matches!(finding.provider.as_str(), "private-key" | "gcp")
}

/// `value` with its percent escapes decoded once. `None` when what it encodes cannot be told: a
/// control character, an encoded `%` or text that is not UTF-8, and in a URL (`text` false) a
/// malformed escape. In page text (`text` true) a `%` that starts no escape is an ordinary character.
fn decoded(value: &str, text: bool) -> Option<std::borrow::Cow<'_, str>> {
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    if !value.contains('%') {
        return Some(value.into());
    }
    // shortcut: one bounded decode, extend only when nested encodings can be interpreted safely.
    if value.len() > 64 * 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        rest = match rest {
            [b'%', high, low, tail @ ..] if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
                let digit = |b: &u8| char::from(*b).to_digit(16).unwrap_or(0) as u8;
                let byte = (digit(high) << 4) | digit(low);
                if byte == b'%' || byte.is_ascii_control() {
                    return None;
                }
                out.push(byte);
                tail
            }
            [b'%', ..] if !text => return None,
            _ => {
                out.push(first);
                tail
            }
        };
    }
    String::from_utf8(out).ok().map(Into::into)
}

/// Most percent-decoding layers that are compared; escapes left after the last one withhold the text.
const LAYERS: usize = 4;

/// One layer of `bytes` with its valid percent escapes decoded, or `None` when it has none.
fn unescape(bytes: &[u8]) -> Option<Vec<u8>> {
    let digit = |b: &u8| char::from(*b).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(bytes.len());
    let (mut rest, mut changed) = (bytes, false);
    while let Some((&first, tail)) = rest.split_first() {
        rest = match rest {
            [b'%', high, low, tail @ ..] if digit(high).is_some() && digit(low).is_some() => {
                out.push(digit(high)? << 4 | digit(low)?);
                changed = true;
                tail
            }
            _ => {
                out.push(first);
                tail
            }
        };
    }
    changed.then_some(out)
}

/// The layers of `bytes`: itself and each percent-decoding of it, up to `LAYERS`, with `clean` applied
/// to each. `None` when escapes remain after the last layer.
fn layers(bytes: Vec<u8>, clean: fn(Vec<u8>) -> Vec<u8>) -> Option<Vec<Vec<u8>>> {
    let mut layers = vec![clean(bytes)];
    while let Some(next) = unescape(layers.last()?) {
        if layers.len() > LAYERS {
            return None;
        }
        layers.push(clean(next));
    }
    Some(layers)
}

fn without_controls(bytes: Vec<u8>) -> Vec<u8> {
    bytes.into_iter().filter(|b| !b.is_ascii_control()).collect()
}

/// The forms of `value` that are compared: the raw text and each percent-decoding of it, up to
/// `LAYERS`, and of each a copy without control characters (a value split by one is still found).
/// A second chain removes the control characters before each decoding, so an escape cut by one is
/// found as well. Control characters, bytes that are not UTF-8 and a `%` that starts no escape are
/// ordinary. `None` when escapes remain after the last layer: the text cannot be told. Each layer is
/// no longer than the one before and there are two chains, so the time is linear in `value`.
fn forms(value: &str) -> Option<Vec<Vec<u8>>> {
    let raw = layers(value.as_bytes().to_vec(), |bytes| bytes)?;
    let cut = layers(value.as_bytes().to_vec(), without_controls)?;
    let mut forms = Vec::with_capacity(raw.len() * 2 + cut.len());
    for layer in raw {
        if layer.iter().any(u8::is_ascii_control) {
            forms.push(without_controls(layer.clone()));
        }
        forms.push(layer);
    }
    forms.extend(cut);
    Some(forms)
}

/// Whether a host label of `url` has the full shape of a class whose marker is upper case (an AWS
/// ID, a Twilio key), whatever its case: a host name is lower-cased. The marker alone is not
/// enough, so that `asia.example` is an ordinary host.
pub(crate) fn host_holds_marker(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else { return false };
    let Some(host) = url.host_str() else { return false };
    host.split('.').any(|label| {
        let label = label.to_ascii_uppercase();
        let label = label.as_bytes();
        let run = |rest: &[u8], len: usize, ok: fn(&u8) -> bool| rest.len() >= len && rest[..len].iter().all(ok);
        (label.starts_with(b"AKIA") || label.starts_with(b"ASIA")) && run(&label[4..], 16, |b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
            || label.starts_with(b"SK") && run(&label[2..], 32, u8::is_ascii_hexdigit)
    })
}

/// One reported value, as a redaction pass compares it.
struct Value {
    exact: String,
    /// ASCII-lower-cased, the form that is searched for.
    lower: String,
    /// The value is key text.
    key: bool,
    /// Its key text in `key_form`, one entry per key string (empty for other values).
    forms: Vec<String>,
}

impl Value {
    /// Another reported form of key text that `own` already holds: every key string of this value
    /// lies inside a key string of the finding being checked.
    fn inside(&self, own: &[String]) -> bool {
        self.key && !self.forms.is_empty() && self.forms.iter().all(|form| form.chars().count() >= PIECE && own.iter().any(|own| own.contains(form.as_str())))
    }
}

/// Most bytes of values the matcher is built for. The retention limit is 512 KiB; a bigger set is
/// not built and every location is withheld instead.
const MATCHER_LIMIT: usize = 8 << 20;

/// Multi-pattern search (Aho-Corasick) for "does the text hold any of these values": linear in the
/// text whatever the number or size of the values. A regex alternation was measured and rejected: on
/// self-similar text its lazy DFA thrashes and the fallback takes minutes.
struct Matcher {
    /// `(node << 8) | byte` -> child node of the trie of the values.
    edges: std::collections::HashMap<u64, u32>,
    /// The longest proper suffix of a node's text that is also a node.
    fail: Vec<u32>,
    /// A value ends at this node, or at a node on its failure chain.
    ends: Vec<bool>,
}

impl Matcher {
    /// `None` when `values` hold more than `limit` bytes.
    fn new(values: &[&str], limit: usize) -> Option<Self> {
        if values.iter().map(|value| value.len()).sum::<usize>() > limit {
            return None;
        }
        let mut edges = std::collections::HashMap::default();
        let mut ends = vec![false];
        for value in values {
            let mut node = 0u32;
            for &byte in value.as_bytes() {
                let next = u32::try_from(ends.len()).ok()?;
                node = *edges.entry(u64::from(node) << 8 | u64::from(byte)).or_insert(next);
                if node == next {
                    ends.push(false);
                }
            }
            ends[node as usize] = true;
        }
        let mut matcher = Self { edges, fail: vec![0; ends.len()], ends };
        // breadth first, so a node's failure link is known before its children need it
        let mut children: Vec<(u64, u32)> = matcher.edges.iter().map(|(&key, &node)| (key, node)).collect();
        children.sort_unstable();
        let mut queue: std::collections::VecDeque<u32> = std::collections::VecDeque::from([0]);
        while let Some(parent) = queue.pop_front() {
            let first = children.partition_point(|&(key, _)| key < u64::from(parent) << 8);
            for &(key, child) in children[first..].iter().take_while(|&&(key, _)| key >> 8 == u64::from(parent)) {
                let byte = key as u8;
                let fail = if parent == 0 { 0 } else { matcher.step(matcher.fail[parent as usize], byte) };
                matcher.fail[child as usize] = fail;
                matcher.ends[child as usize] |= matcher.ends[fail as usize];
                queue.push_back(child);
            }
        }
        Some(matcher)
    }

    /// The node reached from `node` on `byte`, falling back along the failure links.
    fn step(&self, mut node: u32, byte: u8) -> u32 {
        loop {
            if let Some(&next) = self.edges.get(&(u64::from(node) << 8 | u64::from(byte))) {
                return next;
            }
            if node == 0 {
                return 0;
            }
            node = self.fail[node as usize];
        }
    }

    /// Whether `text`, compared without ASCII case, holds a value. The values are lower case.
    fn is_match(&self, text: &str) -> bool {
        self.is_match_bytes(text.as_bytes())
    }

    fn is_match_bytes(&self, text: &[u8]) -> bool {
        let mut node = 0;
        text.iter().any(|&byte| {
            node = self.step(node, byte.to_ascii_lowercase());
            self.ends[node as usize]
        })
    }
}

/// What one redaction pass compares every location with: the reported values and the text of the
/// reported keys. Built once per pass; each location then costs time proportional to its own size,
/// whatever the number of values: all values are searched in one pass. Values compare
/// without ASCII case, in the raw text of a location and, when it differs, in the decoded text. Key
/// text is compared in `key_form`: a location is withheld when it holds the phrase `PRIVATE KEY` or
/// `PIECE` consecutive characters of a key. Shorter pieces and re-encoded or reversed key text are
/// not recognized. A matcher that cannot be built withholds every location.
pub(crate) struct Secrets {
    partial: bool,
    /// Each reported value (empty values are not compared).
    values: Vec<Value>,
    /// The lower-cased values; `None` when there are none, or when they were too many to build.
    matcher: Option<Matcher>,
    /// The reported values that are key text, so that "another finding is a key" costs no pass
    /// over all of them.
    key_values: std::collections::HashSet<String>,
    /// Every `PIECE`-character window of the lower-cased key text of all reported keys.
    keys: std::collections::HashSet<[u8; PIECE]>,
}

impl Secrets {
    pub(crate) fn new(findings: &[SecretFinding], partial: bool) -> Self {
        Self::with_limit(findings, partial, MATCHER_LIMIT)
    }

    fn with_limit(findings: &[SecretFinding], partial: bool, limit: usize) -> Self {
        let forms: Vec<Vec<String>> = findings.iter().map(own_forms).collect();
        let mut keys = std::collections::HashSet::with_capacity(forms.iter().flatten().map(String::len).sum());
        for form in forms.iter().flatten() {
            keys.extend(form.to_ascii_lowercase().as_bytes().windows(PIECE).filter_map(|w| <[u8; PIECE]>::try_from(w).ok()));
        }
        let values: Vec<Value> = findings
            .iter()
            .zip(forms)
            .filter(|(f, _)| !f.value.expose().is_empty())
            .map(|(f, forms)| Value { exact: f.value.expose().to_owned(), lower: f.value.expose().to_ascii_lowercase(), key: is_key(f), forms })
            .collect();
        let mut lowers: Vec<&str> = values.iter().map(|v| v.lower.as_str()).collect();
        lowers.sort_unstable();
        lowers.dedup();
        let matcher = if lowers.is_empty() {
            None
        } else {
            Matcher::new(&lowers, limit)
        };
        let key_values = values
            .iter()
            .filter(|v| v.key)
            .map(|v| v.exact.clone())
            .collect();
        Self {
            partial,
            values,
            matcher,
            key_values,
            keys,
        }
    }

    fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Key text in `text` beyond `own`, the key text of the record the location belongs to. `phrase`
    /// says whether the phrase `PRIVATE KEY` counts.
    fn key_text(&self, text: &str, phrase: bool, own: &[String]) -> bool {
        // a string shorter than a piece proves nothing about a key and could erase another key's text
        let rest = own.iter().filter(|own| own.chars().count() >= PIECE).fold(key_form(text), |rest, own| rest.replace(own.as_str(), ""));
        if phrase && rest.contains("PRIVATEKEY") {
            return true;
        }
        if self.keys.is_empty() {
            return false;
        }
        // keys of one type share their opening bytes: a piece the finding's own key holds proves nothing
        let own: Vec<String> = own.iter().map(|own| own.to_ascii_lowercase()).collect();
        let shared: std::collections::HashSet<&[u8]> = own.iter().flat_map(|own| own.as_bytes().windows(PIECE)).collect();
        rest.to_ascii_lowercase()
            .as_bytes()
            .windows(PIECE)
            .any(|w| <&[u8; PIECE]>::try_from(w).is_ok_and(|w| self.keys.contains(w)) && !shared.contains(w))
    }

    /// Whether `value`, a location (`text` false) or page text (`text` true), holds a reported value
    /// or key text. A partial surface withholds every ordinary location.
    fn check(&self, value: &str, text: bool) -> bool {
        if self.partial || self.is_empty() {
            return self.partial;
        }
        let Some(plain) = decoded(value, text) else { return true };
        // values to compare exist, so a missing matcher is a build failure: withhold
        let Some(matcher) = &self.matcher else { return true };
        matcher.is_match(value) || (plain != value && matcher.is_match(&plain))
            || self.key_text(&plain, true, &[])
    }

    /// A field of another detector's finding (request URL, command, payload, header, body): compared
    /// in every form of `forms`, so text with control characters, escapes or bytes that are not UTF-8
    /// stays unless a reported value or key text is in it.
    pub(crate) fn redact_field(&self, value: &mut String) {
        if self.partial {
            *value = REDACTED_LOCATION.to_owned();
            return;
        }
        if self.is_empty() {
            return;
        }
        // values to compare exist, so a missing matcher is a build failure: withhold
        let withheld = match (forms(value), &self.matcher) {
            (Some(forms), Some(matcher)) => {
                forms.iter().any(|form| matcher.is_match_bytes(form))
                    || forms.iter().any(|form| self.key_text(&String::from_utf8_lossy(form), true, &[]))
            }
            _ => true,
        };
        if withheld {
            *value = REDACTED_LOCATION.to_owned();
        }
    }

    /// An ordinary location (a URL, a path, a template).
    pub(crate) fn sensitive(&self, value: &str) -> bool {
        self.check(value, false)
    }

    pub(crate) fn redact(&self, value: &mut String) {
        if self.sensitive(value) {
            *value = REDACTED_LOCATION.to_owned();
        }
    }

    /// Page text such as an input name, value or placeholder: a `%` that starts no escape is text.
    pub(crate) fn redact_text(&self, value: &mut String) {
        if self.check(value, true) {
            *value = REDACTED_LOCATION.to_owned();
        }
    }

    /// An attribute that extraction lower-cases: key text (`PRIVATE KEY`) is also looked for in the
    /// upper-cased copy.
    pub(crate) fn redact_normalized(&self, value: &mut String) {
        if self.sensitive(value) || self.sensitive(&value.to_ascii_uppercase()) {
            *value = REDACTED_LOCATION.to_owned();
        }
    }

    /// Whether the exact location of `finding` must be withheld. A finding keeps a location that
    /// holds its own value or its own key text; it loses one that holds another finding's value or
    /// key text, and on a partial surface one that holds a marker of a possible dropped match.
    pub(crate) fn finding(&self, finding: &SecretFinding) -> bool {
        let own = own_forms(finding);
        let others = || self.values.iter().filter(|other| other.exact != finding.value.expose());
        // a key value that is not this finding's own
        let key_elsewhere = self.partial
            || match self.key_values.len() {
                0 => false,
                1 => !self.key_values.contains(finding.value.expose()),
                _ => true,
            };
        // a key that is also reported in another form is not another key
        let compared = || others().filter(|other| !other.inside(&own));
        let Some(plain) = decoded(&finding.url, false) else { return true };
        (self.partial && host_holds_marker(&finding.url))
            || [finding.url.as_str(), &plain].iter().any(|text| {
                let lower = text.to_ascii_lowercase();
                (self.partial && PARTIAL_MARKERS.iter().any(|marker| text.contains(marker)))
                    // The matcher searches all values in one pass; only when it finds one (also the
                    // finding's own) is each compared, to tell whose it is. A missing matcher
                    // compares them all.
                    || (self.matcher.as_ref().is_none_or(|matcher| matcher.is_match(&lower))
                        && compared().any(|other| lower.contains(other.lower.as_str())))
            })
            || (!self.is_empty() && self.key_text(&plain, key_elsewhere, &own))
    }

    /// The origin of `value` as an outward location, or the placeholder when it is not safe.
    pub(crate) fn origin(&self, value: &str) -> String {
        url::Url::parse(value)
            .ok()
            .and_then(|url| {
                let origin = url.origin();
                matches!(origin, url::Origin::Tuple(..)).then(|| origin.ascii_serialization())
            })
            .filter(|origin| !self.sensitive(origin))
            .unwrap_or_else(|| REDACTED_LOCATION.to_owned())
    }
}

/// Scan `body` with the provider corpus. Each admitted finding is charged its full byte cost
/// before retention; a match the budget cannot hold sets the partial flag and the scan continues
/// with the next candidate, so an admitted value is never shortened and a later, smaller finding
/// is still admitted.
pub(crate) fn scan_body_bounded(body: &str, url: &str, kind: SourceKind, limit: usize) -> (Vec<SecretFinding>, bool) {
    let scan = providers::scan(body.as_bytes());
    let mut out = Vec::new();
    let mut remaining = limit;
    let mut partial = scan.partial;
    for candidate in scan.candidates {
        let Some(value) = body.get(candidate.start..candidate.end) else { continue };
        let cost = std::mem::size_of::<SecretFinding>() + url.len() + candidate.provider.len() + value.len();
        if remaining < cost {
            partial = true;
            continue;
        }
        remaining -= cost;
        out.push(SecretFinding {
            provider: candidate.provider.to_owned(),
            source_kind: kind,
            url: url.to_owned(),
            value: SecretValue(value.to_owned()),
            confidence: candidate.confidence,
            severity: candidate.severity,
        });
    }
    (out, partial)
}

pub fn scan_body(body: &str, url: &str, kind: SourceKind) -> Vec<SecretFinding> {
    scan_body_bounded(body, url, kind, WORKER_BUDGET).0
}

pub(crate) fn admit_findings(
    retained: &mut Vec<SecretFinding>,
    incoming: Vec<SecretFinding>,
    budget: usize,
) -> bool {
    retained.extend(incoming);
    let cost = |finding: &SecretFinding| {
        std::mem::size_of::<SecretFinding>() + finding.provider.len()
            + finding.url.len() + finding.value.expose().len()
    };
    retained.sort_unstable_by(|a, b| (cost(a), &a.url, a.value.expose()).cmp(&(cost(b), &b.url, b.value.expose())));
    let mut remaining = budget;
    let keep = retained.iter().take_while(|finding| {
        let cost = cost(finding);
        if remaining < cost {
            return false;
        }
        remaining -= cost;
        true
    }).count();
    let partial = keep < retained.len();
    retained.truncate(keep);
    partial
}

pub(crate) const WORKER_BUDGET: usize = 32 * 1024;


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_value() {
        let s = SecretValue("ghp_0123456789abcdefghij0123456789abcdef".to_string());
        let rendered = format!("{s:?}");
        assert!(!rendered.contains("ghp_0123"), "Debug leaked the value: {rendered}");
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn a_matcher_that_cannot_be_built_withholds_every_location() {
        let token = "ghp_0123456789abcdefghij0123456789abcdef";
        let found = scan_body(token, "https://fixture.invalid/app.js", SourceKind::InlineScript);
        assert!(!Secrets::new(&found, false).sensitive("https://example.invalid/ordinary"));
        let broken = Secrets::with_limit(&found, false, 1);
        assert!(broken.matcher.is_none());
        assert!(broken.sensitive("https://example.invalid/ordinary"));
        let mut text = "ordinary".to_owned();
        broken.redact_text(&mut text);
        assert_eq!(text, REDACTED_LOCATION);
    }

    #[test]
    fn the_matcher_finds_overlapping_and_nested_values_without_regard_to_case() {
        let values = ["he", "she", "his", "hers", "aab"];
        let matcher = Matcher::new(&values, 1 << 10).unwrap();
        // texts and whether a value occurs in them (checked by hand: "ushers" holds she, he, hers)
        for (text, expected) in [("ushers", true), ("USHERS", true), ("hi", false), ("xhix", false), ("ahis", true), ("aaab", true), ("aa", false), ("", false)] {
            assert_eq!(matcher.is_match(text), expected, "{text}");
        }
        // a value that is only a suffix of a longer prefix of another
        assert!(Matcher::new(&["abcd", "bce"], 1 << 10).unwrap().is_match("abce"));
        // the text ends inside a longer value, on a suffix that is a whole value
        assert!(Matcher::new(&["abcd", "bc"], 1 << 10).unwrap().is_match("xabc"));
        assert!(Matcher::new(&["x"], 0).is_none());
    }

    /// Percent-encodes every byte of `text`, `times` times.
    fn encoded(text: &str, times: usize) -> String {
        (0..times).fold(text.to_owned(), |text, _| text.bytes().map(|b| format!("%{b:02x}")).collect())
    }

    fn field_secrets() -> (Secrets, String) {
        let token = "ghp_0123456789abcdefghij0123456789abcdef".to_owned();
        let found = scan_body(&token, "https://fixture.invalid/app.js", SourceKind::InlineScript);
        (Secrets::new(&found, false), token)
    }

    #[test]
    fn a_field_with_escapes_or_control_characters_is_kept_unless_it_holds_a_value() {
        let (secrets, token) = field_secrets();
        let kept = [
            "x\r\nSet-Cookie: a=b", "http://h.invalid/p?q=%0d%0aSet-Cookie:a", "http://h.invalid/p?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "<%= 7*7 %>", "http://h.invalid/p?q=%3C%25%3D+7*7+%25%3E", "50%add", "caf%E9", "a\u{1}b%00c", "plain",
        ];
        for text in kept {
            let mut value = text.to_owned();
            secrets.redact_field(&mut value);
            assert_eq!(value, text, "an ordinary field was withheld");
        }
        let (head, tail) = token.split_at(10);
        let upper = token.to_ascii_uppercase();
        let mut held = vec![
            token.clone(), upper.clone(), format!("a\r\n{token}"), format!("a%0d%0a{token}"), format!("{head}\r\n{tail}"),
            format!("{head}%0d%0a{tail}"), format!("{head}\u{1}{tail}"), format!("q={}", encoded(&token, 5)),
            format!("{head}%25%30%64{tail}"),
        ];
        held.extend((1..=4).map(|n| encoded(&token, n)));
        held.extend((1..=4).map(|n| encoded(&upper, n)));
        for text in held {
            let mut value = text.clone();
            secrets.redact_field(&mut value);
            assert_eq!(value, REDACTED_LOCATION, "a field holding the value was kept (len {})", text.len());
        }
    }

    #[test]
    fn an_escape_cut_by_a_control_character_is_found() {
        let (secrets, token) = field_secrets();
        let cut = |text: &str, at: usize, control: &str| format!("{}{control}{}", &text[..at], &text[at..]);
        for (layers, control) in [(1, "\n"), (1, "\r\n"), (1, "\u{1}"), (2, "\n"), (3, "\u{7f}")] {
            let encoded = encoded(&token, layers);
            // inside the first escape (after `%` and its first digit), and inside a later one
            for at in [2, (encoded.len() / 2) | 1] {
                let mut value = cut(&encoded, at, control);
                secrets.redact_field(&mut value);
                assert_eq!(value, REDACTED_LOCATION, "layers {layers}, control {control:?}, at {at}");
            }
        }
        let mut ordinary = "a%6\n7b%zz\n".to_owned();
        secrets.redact_field(&mut ordinary);
        assert_eq!(ordinary, "a%6\n7b%zz\n");
    }

    /// CPU time used so far by the calling thread (`/proc/thread-self/schedstat`, nanoseconds).
    /// A missing file or a time of 0 fails the test: it must never pass because it measured nothing.
    fn thread_cpu() -> std::time::Duration {
        // The kernel adds the running time of a thread to the counter when the thread is switched
        // out or on a timer tick; a yield makes it current (a new thread reads 0 before a tick).
        std::thread::yield_now();
        let s = std::fs::read_to_string("/proc/thread-self/schedstat")
            .expect("cannot read /proc/thread-self/schedstat: this test measures thread CPU time (Linux only)");
        let ns: u64 = s
            .split_whitespace()
            .next()
            .and_then(|f| f.parse().ok())
            .unwrap_or_else(|| panic!("/proc/thread-self/schedstat has no CPU time: {s:?}"));
        assert!(
            ns > 0,
            "/proc/thread-self/schedstat reports 0 ns of CPU time for this thread: nothing measured"
        );
        std::time::Duration::from_nanos(ns)
    }

    /// `redact_field` runs on this thread: its CPU time for `value` must be under `limit`. The limit
    /// is at least four times the CPU time of a linear comparison and far below a quadratic one.
    fn assert_field_cpu(
        label: &str,
        secrets: &Secrets,
        mut value: String,
        limit: std::time::Duration,
    ) {
        let before = thread_cpu();
        secrets.redact_field(&mut value);
        let took = thread_cpu() - before;
        eprintln!("cpu {label}: {took:?} (limit {limit:?})");
        assert!(
            took < limit,
            "{label}: {took:?} of CPU time, limit {limit:?}"
        );
    }

    #[test]
    fn a_field_is_compared_in_time_linear_in_its_size() {
        let (secrets, _) = field_secrets();
        let secs = std::time::Duration::from_secs;
        // 4.2 s of CPU time in a debug build; a quadratic scan that costs 13 s at this size
        // fails it. The limit is 2.4 times that time, not 4: with 4 times (17 s) that scan would
        // pass, and a larger page makes the test slower without making the margin wider. This one
        // first: a defect of that kind stops the test at the first check.
        assert_field_cpu(
            "one layer",
            &secrets,
            "ab%41\u{1}".repeat(600_000),
            secs(10),
        );
        // 1.4 s of CPU time; a scan of the whole value for every 250 000th byte takes 25 s, for
        // every 1 000 000th byte 7.5 s.
        assert_field_cpu(
            "escapes",
            &secrets,
            "%2525252525a\u{1}".repeat(2_400_000),
            secs(6),
        );
    }

    /// `n` findings of different credentials, none of which holds another, each with its own URL.
    fn many_findings(n: usize) -> Vec<SecretFinding> {
        let (_, token) = field_secrets();
        let one = scan_body(
            &token,
            "https://fixture.invalid/app.js",
            SourceKind::InlineScript,
        )
        .remove(0);
        (0..n)
            .map(|i| SecretFinding {
                url: format!("https://fixture.invalid/s{i}.js"),
                value: SecretValue(format!("ghp_{i:08}0123456789abcdefghij0123456")),
                ..one.clone()
            })
            .collect()
    }

    #[test]
    fn the_pass_over_the_surface_takes_time_linear_in_the_number_of_credentials() {
        // note-v1-3: each finding was compared with every other one (4,000 credentials took 2 s of
        // CPU time in a debug build, 8,000 took 7.8 s). The values go through one matcher first.
        let secs = std::time::Duration::from_secs;
        for (n, limit) in [
            (4_000, std::time::Duration::from_millis(500)),
            (8_000, secs(1)),
        ] {
            let findings = many_findings(n);
            let secrets = Secrets::new(&findings, false);
            let before = thread_cpu();
            let withheld = findings.iter().filter(|f| secrets.finding(f)).count();
            let took = thread_cpu() - before;
            eprintln!("cpu {n} credentials: {took:?} (limit {limit:?})");
            assert_eq!(withheld, 0, "{n} credentials: a location was withheld");
            assert!(
                took < limit,
                "{n} credentials: {took:?} of CPU time, limit {limit:?}"
            );
        }
    }

    #[test]
    fn a_location_that_holds_another_credential_is_still_withheld() {
        let mut findings = many_findings(50);
        // its own value in its own location stays; another finding's value does not
        findings[3].url = format!("https://fixture.invalid/{}", findings[3].value.expose());
        findings[7].url = format!(
            "https://fixture.invalid/{}",
            findings[9].value.expose().to_ascii_uppercase()
        );
        let secrets = Secrets::new(&findings, false);
        let withheld: Vec<usize> = (0..50).filter(|&i| secrets.finding(&findings[i])).collect();
        assert_eq!(withheld, [7]);
    }

    #[test]
    fn finds_an_exact_length_pat() {
        let tok = "ghp_0123456789abcdefghij0123456789abcdef"; // 4 + 36
        let found = scan_body(&format!("var k = '{tok}';"), "http://x/app.js", SourceKind::InlineScript);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value.expose(), tok);
    }

    #[test]
    fn worker_reports_rejected_match() {
        let token = "ghp_0123456789abcdefghij0123456789abcdef";
        let (findings, partial) =
            scan_body_bounded(&format!("{token} {token}"), "https://fixture.invalid", SourceKind::InlineScript, 256);
        assert!(partial);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].value.expose() == token);
    }

    #[test]
    fn aggregate_loss_is_independent_of_worker_order() {
        fn scan(path: &str, token: &str) -> Vec<SecretFinding> {
            scan_body(token, path, SourceKind::InlineScript)
        }
        let first = "ghp_0123456789abcdefghij0123456789abcdef";
        let second = "ghp_QRSTUVWXYZqrstuvwxyzQRSTUVqrstuvwXYZ";
        let a = "https://fixture.invalid/a";
        let b = "https://fixture.invalid/b";
        let mut forward = Vec::new();
        let mut reverse = Vec::new();
        assert!(!admit_findings(&mut forward, scan(a, first), 256));
        assert!(admit_findings(&mut forward, scan(b, second), 256));
        assert!(!admit_findings(&mut reverse, scan(b, second), 256));
        assert!(admit_findings(&mut reverse, scan(a, first), 256));
        assert!(forward == reverse);
        assert_eq!(forward.len(), 1);
        assert!(forward[0].value.expose() == first);
    }

    #[test]
    fn a_service_account_object_over_the_size_cap_sets_the_partial_flag() {
        let object = format!(r#"{{"type": "service_account", "private_key": "{}"}}"#, "a".repeat(70 * 1024));
        let (findings, partial) =
            scan_body_bounded(&object, "https://fixture.invalid", SourceKind::InlineScript, WORKER_BUDGET);
        assert!(partial && findings.is_empty());
    }

    #[test]
    fn rejects_a_too_long_run() {
        // 37 trailing chars: not a valid PAT, must not match a truncated 36-char prefix.
        let tok = "ghp_0123456789abcdefghij0123456789abcdefX";
        assert!(scan_body(tok, "http://x", SourceKind::InlineScript).is_empty());
    }
}
