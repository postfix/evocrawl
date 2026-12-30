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
//! Provider signatures and validators are in [`providers`]. Which bodies are captured is decided by
//! [`body_kind`] (HTML, JavaScript, JSON, config text, and any terminal non-2xx body); [`scan_captured`]
//! runs the provider pass over one captured body and, for JSON, the string walk in [`json`]; the crawl
//! runs it in `spawn_blocking`, on the capture branch and on the 2xx HTML/JS ladder path alike. The
//! coverage table is [`secret_coverage`]. Script string literals are read from the syntax tree by
//! `jsanalyze` and merged per body by [`merge_literals`]; the findings of all bodies become one record
//! per credential with its complete location set in [`admit_findings`]; an equal bundle is scanned once
//! through [`ReuseCache`]; the entropy heuristic for named values is in [`entropy`].

use crate::detect::findings::{Confidence, Severity};
use serde::{Deserialize, Serialize};

pub(crate) mod entropy;
pub(crate) mod json;
pub(crate) mod providers;

/// NEGATIVE CONTROL (SEC-22) — proves that the `review03` send-monopoly source scan of
/// `tests/sec_regression.rs` sees a direct send under `src/secretscan/**`. The scanner sends nothing.
/// Compiled only under `--features secretscan,test-bypass`; the attribute line is exactly
/// `#[cfg(feature = "test-bypass")]`, which is how the source scan tells a control from a violation.
#[cfg(feature = "test-bypass")]
pub async fn _secretscan_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}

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

/// What the string that holds a credential is (SECRET-08). Ranked `NamedValue` > `Literal` > `ByteRun`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceContext {
    /// An object-member value in JSON, or a script literal assigned to a named variable, property or
    /// assignment target.
    NamedValue,
    /// Any other string inside JSON or the script syntax tree.
    Literal,
    /// Found by the raw byte pass only.
    #[default]
    ByteRun,
}

impl SourceContext {
    /// Higher is better: the context a merged finding keeps.
    pub(crate) fn rank(self) -> u8 {
        match self {
            Self::NamedValue => 2,
            Self::Literal => 1,
            Self::ByteRun => 0,
        }
    }

    pub(crate) fn is_byte_run(&self) -> bool {
        *self == Self::ByteRun
    }
}

/// One place a credential was served from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretLocation {
    pub url: String,
    pub source_kind: SourceKind,
    #[serde(default, skip_serializing_if = "SourceContext::is_byte_run")]
    pub context: SourceContext,
    /// The serving authority differs from the authority of the crawl seed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub third_party: bool,
}

impl SecretLocation {
    /// The order of a location set: first party first, then kind (inline, bundle, API JSON, config),
    /// then the better context, then the URL bytes. The first location of a set is its primary.
    pub(crate) fn order_key(&self) -> (bool, u8, std::cmp::Reverse<u8>, &str) {
        let kind = match self.source_kind {
            SourceKind::InlineScript => 0,
            SourceKind::ExternalBundle => 1,
            SourceKind::ApiJson => 2,
            SourceKind::ConfigBody => 3,
        };
        (self.third_party, kind, std::cmp::Reverse(self.context.rank()), &self.url)
    }
}

impl std::fmt::Debug for SecretLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretLocation(<redacted>)")
    }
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
    /// What the primary location's string is.
    #[serde(default, skip_serializing_if = "SourceContext::is_byte_run")]
    pub context: SourceContext,
    /// The primary location is served by an authority other than the crawl seed's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub third_party: bool,
    /// The secondary locations, sorted and unique by `(url, source_kind)`. The complete set is the
    /// primary location (`url`, `source_kind`, `context`, `third_party`) plus these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<SecretLocation>,
}

impl SecretFinding {
    /// The primary location as a location record.
    pub fn primary_location(&self) -> SecretLocation {
        SecretLocation { url: self.url.clone(), source_kind: self.source_kind, context: self.context, third_party: self.third_party }
    }

    /// The complete location set: the primary, then the secondary locations.
    pub fn all_locations(&self) -> Vec<SecretLocation> {
        std::iter::once(self.primary_location()).chain(self.locations.iter().cloned()).collect()
    }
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

/// The code unit of a `\uXXXX` escape at the start of `chars` (after its backslash), consuming it.
fn unit(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<u32> {
    let mut ahead = chars.clone();
    (ahead.next()? == 'u').then_some(())?;
    let digits: String = (&mut ahead).take(4).collect();
    let code = (digits.len() == 4).then(|| u32::from_str_radix(&digits, 16).ok()).flatten()?;
    *chars = ahead;
    Some(code)
}

/// The character of a JSON `\uXXXX` escape at the start of `chars` (after its backslash), with its
/// low surrogate when it is a high one. An invalid escape (short, not hex, a lone surrogate) is left
/// in `chars` untouched.
fn unicode_char(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    let mut ahead = chars.clone();
    let high = unit(&mut ahead)?;
    let code = if (0xD800..0xDC00).contains(&high) {
        (ahead.next()? == '\\').then_some(())?;
        let low = unit(&mut ahead).filter(|low| (0xDC00..0xE000).contains(low))?;
        0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
    } else {
        high
    };
    let c = char::from_u32(code)?;
    *chars = ahead;
    Some(c)
}

/// Key text as it can appear in a URL, an attribute or a script: without whitespace, `+` (a space in
/// a query), backslashes and the line-break escapes `\n` and `\r`; a `\uXXXX` escape (with surrogate
/// pairs) stands for the character it encodes, so a key written with JSON escapes and the same key
/// decoded have one form.
fn key_form(text: &str) -> String {
    let mut form = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let c = if c == '\\' {
            match unicode_char(&mut chars) {
                Some(decoded) => decoded,
                None => {
                    chars.next_if(|c| matches!(c, 'n' | 'r'));
                    continue;
                }
            }
        } else {
            c
        };
        match c {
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
        self.location(finding, &finding.url)
    }

    /// `finding` for one serving location `url` of the record (its primary or a secondary one).
    /// A partial surface also withholds a location that holds a run that could be a dropped entropy
    /// finding.
    pub(crate) fn location(&self, finding: &SecretFinding, url: &str) -> bool {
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
        let Some(plain) = decoded(url, false) else { return true };
        (self.partial && (host_holds_marker(url) || entropy::holds_random_run(&plain)))
            || [url, &plain].iter().any(|text| {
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

/// The bytes a retained record is charged: the record, its provider label, its value, its primary
/// URL and each secondary location with its URL.
pub(crate) fn cost(f: &SecretFinding) -> usize {
    cost_of(&f.provider, &f.url, f.value.expose().len())
        + f.locations.iter().map(|l| std::mem::size_of::<SecretLocation>() + l.url.len()).sum::<usize>()
}

/// `cost` from the length of the value, for a candidate that is not decoded yet.
pub(crate) fn cost_of(provider: &str, url: &str, value_len: usize) -> usize {
    std::mem::size_of::<SecretFinding>() + provider.len() + url.len() + value_len
}

#[cfg(test)]
thread_local! {
    /// How many candidate spans `scan_into` decoded on this thread: pins that a candidate the budget
    /// cannot hold is skipped before any per-span work, without timing anything.
    static DECODED_SPANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The provider pass over `body`. Each admitted finding is charged its full byte cost to `remaining`
/// before retention. The cost comes from the span length and is tested first: a candidate the budget
/// cannot hold sets the returned partial flag and is skipped with no UTF-8 check, key form or dedup
/// lookup, and the scan continues, so an admitted value is never shortened and a later, smaller
/// finding is still admitted. Then `keep` is asked (provider, confidence, value); a candidate it
/// refuses costs nothing. A span that is not UTF-8 sets the flag too (it cannot happen for `&str`).
fn scan_into(
    body: &[u8],
    url: &str,
    kind: SourceKind,
    remaining: &mut usize,
    mut keep: impl FnMut(&str, Confidence, &str) -> bool,
    out: &mut Vec<SecretFinding>,
    mut spans: Option<&mut Vec<(usize, usize)>>,
) -> bool {
    let scan = providers::scan(body);
    let mut partial = scan.partial;
    for candidate in scan.candidates {
        // The cost is known from the span length, so a candidate the budget cannot hold is skipped
        // before any per-span work (UTF-8 check, key form, dedup lookups): work before the budget test
        // is constant per candidate.
        let cost = cost_of(candidate.provider, url, candidate.end - candidate.start);
        if *remaining < cost {
            partial = true;
            continue;
        }
        #[cfg(test)]
        DECODED_SPANS.with(|n| n.set(n.get() + 1));
        let Some(value) = body.get(candidate.start..candidate.end).and_then(|span| std::str::from_utf8(span).ok()) else {
            partial = true;
            continue;
        };
        if !keep(candidate.provider, candidate.confidence, value) {
            continue;
        }
        *remaining -= cost;
        if let Some(spans) = spans.as_deref_mut() {
            spans.push((candidate.start, candidate.end));
        }
        out.push(SecretFinding {
            provider: candidate.provider.to_owned(),
            source_kind: kind,
            url: url.to_owned(),
            value: SecretValue(value.to_owned()),
            confidence: candidate.confidence,
            severity: candidate.severity,
            context: SourceContext::ByteRun,
            third_party: false,
            locations: Vec::new(),
        });
    }
    partial
}

/// Scan `body` with the provider corpus under a budget of `limit` bytes.
pub(crate) fn scan_bytes_bounded(body: &[u8], url: &str, kind: SourceKind, limit: usize) -> (Vec<SecretFinding>, bool) {
    let mut out = Vec::new();
    let mut remaining = limit;
    let partial = scan_into(body, url, kind, &mut remaining, |_, _, _| true, &mut out, None);
    (out, partial)
}

pub(crate) fn scan_body_bounded(body: &str, url: &str, kind: SourceKind, limit: usize) -> (Vec<SecretFinding>, bool) {
    scan_bytes_bounded(body.as_bytes(), url, kind, limit)
}

pub fn scan_body(body: &str, url: &str, kind: SourceKind) -> Vec<SecretFinding> {
    scan_body_bounded(body, url, kind, WORKER_BUDGET).0
}

/// The result of scanning one captured body.
#[derive(Default)]
pub(crate) struct BodyScan {
    pub findings: Vec<SecretFinding>,
    /// A capture, size or finding limit stopped part of the examination.
    pub partial: bool,
    /// The provider pass ran over a complete captured body.
    pub scanned: bool,
    /// Scripts whose string literals were read by the syntax walk (SECRET-06).
    pub literal_scripts: u64,
    /// Some script of the body got no full-script harvest; limits the literal rows only.
    pub literal_incomplete: bool,
}

impl BodyScan {
    /// A body that was refused or whose transfer broke: nothing was scanned, coverage is partial.
    pub(crate) fn rejected() -> Self {
        Self { findings: Vec::new(), partial: true, scanned: false, literal_scripts: 0, literal_incomplete: false }
    }
}

/// Whether a `Content-Encoding` header value names a compression.
pub(crate) fn is_compression(value: &[u8]) -> bool {
    const CODINGS: [&[u8]; 9] = [b"gzip", b"x-gzip", b"deflate", b"compress", b"x-compress", b"br", b"zstd", b"dcb", b"dcz"];
    value.split(|&b| b == b',').any(|coding| CODINGS.iter().any(|known| coding.trim_ascii().eq_ignore_ascii_case(known)))
}

/// Whether the raw pass cannot read `body` as text: it is compressed, or its byte-order mark or
/// `charset` label (in the lower-cased `content_type`) says UTF-16 or UTF-32 and it holds a zero byte
/// (an ASCII credential in either always has one). The UTF-8 mark wins over the label, as in a browser.
fn unreadable(compressed: bool, content_type: &str, body: &[u8]) -> bool {
    const LABELS: [&str; 10] = ["utf-16", "utf16", "utf-32", "utf32", "ucs-2", "ucs2", "ucs-4", "iso-10646-ucs-", "unicode", "csunicode"];
    if body.is_empty() {
        return false;
    }
    if compressed {
        return true;
    }
    if body.starts_with(b"\xef\xbb\xbf") {
        return false;
    }
    let wide = [&b"\xff\xfe"[..], b"\xfe\xff", b"\0\0\xfe\xff"].iter().any(|mark| body.starts_with(mark))
        || content_type.split(';').filter_map(|part| part.split_once('=')).any(|(name, label)| {
            let label = label.trim_matches(|c: char| c == '"' || c == '\'' || c.is_ascii_whitespace());
            name.trim() == "charset" && LABELS.iter().any(|known| label.starts_with(known))
        });
    wide && body.contains(&0)
}

impl BodyScan {
    /// A body in an encoding the scan cannot read: what was found stays, and the body does not count
    /// as examined. Applied to the result of one response, never to what `ReuseCache` holds.
    pub(crate) fn mark_unreadable(&mut self, compressed: bool, content_type: &str, body: &[u8]) {
        if unreadable(compressed, content_type, body) {
            self.partial = true;
            self.scanned = false;
        }
    }
}

/// Which kind of body is worth scanning, from the first matching row: HTML, JSON, JavaScript, then
/// config text. `content_type` is lower-cased; `path` is the URL path.
pub(crate) fn body_kind(is_html: bool, is_js: bool, content_type: &str, path: &str) -> Option<SourceKind> {
    let last = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    if is_html {
        Some(SourceKind::InlineScript)
    } else if content_type.contains("json") || last.ends_with(".json") {
        // JSON precedes JavaScript: the crawler's `is_js` also matches `application/json`
        // (it contains `application/js`), and a `.json` path served as JavaScript is still JSON
        Some(SourceKind::ApiJson)
    } else if is_js {
        Some(SourceKind::ExternalBundle)
    } else if ["yaml", "toml", "xml", "text/plain", "x-sh", "properties"].iter().any(|t| content_type.contains(t))
        || [".env", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config", ".properties", ".xml", ".txt"].iter().any(|e| last.ends_with(e))
        || last.starts_with(".env")
    {
        Some(SourceKind::ConfigBody)
    } else {
        None
    }
}

/// Scan one captured body under `WORKER_BUDGET`. A JSON body gets the raw pass first (it keeps the
/// object and escape handling of the providers), then a walk over its decoded strings, which shares
/// the budget the raw pass left (SECRET-07), and visits every top-level value of the body (NDJSON).
/// Work stays linear in the body: each byte is scanned by the raw pass and at most once more as
/// decoded string text, a candidate that does not fit the budget is skipped before any per-span work
/// (`scan_into`), and a provider scanner collects at most `MAX_CANDIDATES_PER_PROVIDER` candidates.
pub(crate) fn scan_captured(body: &[u8], url: &str, kind: SourceKind) -> BodyScan {
    let mut findings = Vec::new();
    let mut remaining = WORKER_BUDGET;
    // where each raw finding lies in the body, to give it the context of the JSON string that holds it
    let mut spans = Vec::new();
    let mut partial = scan_into(body, url, kind, &mut remaining, |_, _, _| true, &mut findings, Some(&mut spans));
    // strings of a JSON body that a parse error left unread; the raw pass read every byte
    let mut literal_incomplete = false;
    if kind == SourceKind::ApiJson {
        // What the raw pass reported: a walk finding that repeats it, or that is the key text of a
        // raw `gcp` object, is the same credential (a Tentative object does not hide a Firm key).
        // Each keeps the best context of an escaped string that repeats it: such a string has no range.
        let mut raw: std::collections::HashMap<(String, String), SourceContext> =
            findings.iter().map(|f| ((f.provider.clone(), key_form(f.value.expose())), SourceContext::ByteRun)).collect();
        let raw_count = findings.len();
        let mut hidden_by: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
        for finding in findings.iter().filter(|f| f.provider == "gcp") {
            for form in own_forms(finding) {
                *hidden_by.entry(form).or_default() |= finding.confidence == Confidence::Firm;
            }
        }
        let mut by_start: Vec<usize> = (0..spans.len()).collect();
        by_start.sort_by_key(|&i| spans[i]);
        let mut walked = Vec::new();
        // entropy candidates wait for the provider findings of the whole body (a value that holds
        // one is dropped), within a cap of their own so that a hostile body cannot grow them
        let mut entropy_values: Vec<String> = Vec::new();
        let mut entropy_room = WORKER_BUDGET;
        let mut entropy_overflow = false;
        let walked_json = json::walk_members(body, |text| {
            let context = if text.member { SourceContext::NamedValue } else { SourceContext::Literal };
            if let Some(range) = &text.range {
                // a string without an escape lies in the body: the raw findings inside it
                let first = by_start.partition_point(|&i| spans[i].0 < range.start);
                for &i in by_start[first..].iter().take_while(|&&i| spans[i].0 < range.end) {
                    if spans[i].1 <= range.end && findings[i].context.rank() < context.rank() {
                        findings[i].context = context;
                    }
                }
            } else {
                let keep = |provider: &str, confidence: Confidence, value: &str| {
                    let form = key_form(value);
                    let hidden = hidden_by.get(&form).is_some_and(|firm| *firm || confidence != Confidence::Firm);
                    if let Some(best) = raw.get_mut(&(provider.to_owned(), form)) {
                        if best.rank() < context.rank() {
                            *best = context;
                        }
                        return false;
                    }
                    !hidden
                };
                let before = walked.len();
                if scan_into(text.text.as_bytes(), url, kind, &mut remaining, keep, &mut walked, None) {
                    partial = true;
                }
                walked[before..].iter_mut().for_each(|f| f.context = context);
            }
            if text.member && text.class == entropy::NameClass::Named && entropy::verdict(text.class, text.text) == entropy::Verdict::Candidate {
                let cost = cost_of("entropy", url, text.text.len());
                if entropy_room < cost {
                    entropy_overflow = true;
                } else if !entropy_values.iter().any(|v| v == text.text) {
                    entropy_room -= cost;
                    entropy_values.push(text.text.to_owned());
                }
            }
        });
        partial |= walked_json.deep | entropy_overflow;
        literal_incomplete = walked_json.malformed;
        for finding in &mut findings[..raw_count] {
            if let Some(&context) = raw.get(&(finding.provider.clone(), key_form(finding.value.expose())))
                && finding.context.rank() < context.rank()
            {
                finding.context = context;
            }
        }
        findings.extend(walked);
        for value in entropy_values {
            // only a provider's value hides an entropy value: two custom secrets never hide each other
            if findings.iter().any(|f| f.provider != "entropy" && (f.value.expose().contains(&value) || value.contains(f.value.expose()))) {
                continue;
            }
            let cost = cost_of("entropy", url, value.len());
            if remaining < cost {
                partial = true;
                continue;
            }
            remaining -= cost;
            findings.push(entropy_finding(url, kind, value));
        }
    }
    BodyScan { findings, partial, scanned: true, literal_scripts: 0, literal_incomplete }
}

/// A finding of the entropy heuristic: Tentative, Medium, never Firm, always a named value.
fn entropy_finding(url: &str, kind: SourceKind, value: String) -> SecretFinding {
    SecretFinding {
        provider: "entropy".to_owned(),
        source_kind: kind,
        url: url.to_owned(),
        value: SecretValue(value),
        confidence: Confidence::Tentative,
        severity: Severity::Medium,
        context: SourceContext::NamedValue,
        third_party: false,
        locations: Vec::new(),
    }
}

/// Whether a body that gets no script analysis (an error page or script) holds script text. A JSON
/// body is not asked: its walk owns it. The search only moves forward, so it is linear.
pub(crate) fn unwalked_scripts(body: &[u8], kind: SourceKind) -> bool {
    let text = |part: &[u8]| part.iter().any(|b| !b.is_ascii_whitespace());
    let find = |part: &[u8], needle: &[u8]| part.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle));
    match kind {
        SourceKind::ExternalBundle => text(body),
        SourceKind::InlineScript => {
            let mut pos = 0;
            while let Some(found) = find(&body[pos..], b"<script") {
                pos += found + "<script".len();
                // `<scripted>` is another element
                if !body.get(pos).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>')) {
                    continue;
                }
                let Some(open) = body[pos..].iter().position(|&b| b == b'>') else { return true };
                pos += open + 1;
                let end = find(&body[pos..], b"</script").map_or(body.len(), |end| pos + end);
                if text(&body[pos..end]) {
                    return true;
                }
                pos = end;
            }
            false
        }
        SourceKind::ApiJson | SourceKind::ConfigBody => false,
    }
}

impl LiteralScan {
    /// Add what was read from one script (or from the data scripts of a page) under the document's
    /// own budget, charged as served from `base`. A credential already held is not held twice. The
    /// count of scripts is the caller's.
    pub(crate) fn add(&mut self, other: LiteralScan, base: &str) {
        self.partial |= other.partial;
        self.incomplete |= other.incomplete;
        let mut spent: usize = self.hits.iter().map(|h| cost_of(&h.provider, base, h.value.expose().len())).sum();
        for hit in other.hits {
            if self.hits.iter().any(|h| h.provider == hit.provider && h.value == hit.value) {
                continue;
            }
            let cost = cost_of(&hit.provider, base, hit.value.expose().len());
            if spent + cost > WORKER_BUDGET {
                self.partial = true;
                continue;
            }
            spent += cost;
            self.hits.push(hit);
        }
    }

    /// Read one data script of the page at `base`: a JSON one is walked like a JSON body, the text
    /// of any other type is not walked. A data script is no script of the syntax walk (`scripts`).
    pub(crate) fn add_data_script(&mut self, json: bool, text: &str, base: &str) {
        if text.trim().is_empty() {
            return;
        }
        if !json {
            self.incomplete = true;
            return;
        }
        let scan = scan_captured(text.as_bytes(), "", SourceKind::ApiJson);
        let found = LiteralScan { hits: literal_hits(&scan.findings), scripts: 0, partial: scan.partial, incomplete: scan.literal_incomplete };
        self.add(found, base);
    }
}

/// The findings of a scan without their URLs.
fn literal_hits(findings: &[SecretFinding]) -> Vec<LiteralHit> {
    findings
        .iter()
        .map(|f| LiteralHit { provider: f.provider.clone(), value: f.value.clone(), confidence: f.confidence, severity: f.severity, context: f.context })
        .collect()
}

/// The JSON walk over `body` as a library call, for the memory witness.
pub fn scan_json_body(body: &[u8], url: &str) -> Vec<SecretFinding> {
    scan_captured(body, url, SourceKind::ApiJson).findings
}

/// One place one credential was served from, while `admit_findings` orders and charges them.
struct Occurrence {
    /// Index of the credential identity (`provider`, `value`).
    identity: usize,
    /// Index of the record that carried it, for the provider, value, confidence and severity.
    record: usize,
    location: SecretLocation,
}

/// Where the admission of one crawl stopped, which makes it independent of the order of the bodies.
///
/// `admit_findings` rebuilds the admitted set from `retained` plus the new bodies on every call, and
/// what an earlier call dropped is gone. Without memory, a later call could admit a cheaply charged
/// location that sorts after an occurrence dropped earlier, and the result would depend on which
/// body arrived first. The cut is the smallest key of any group of occurrences rejected so far;
/// every occurrence at or after it is rejected from then on, so the admitted set is the longest
/// prefix of the order over everything seen, in any arrival order. The key is `(record cost,
/// location order)`: numbers and an address. The address is kept as served, so it can contain a
/// credential: the cut stays in memory and is never serialized or logged.
#[derive(Clone, Debug, Default)]
pub(crate) struct AdmissionCut {
    cut: Option<CutKey>,
}

/// `(record cost, location order)` of the first group of occurrences that did not fit.
#[derive(Clone, Debug)]
struct CutKey {
    cost: usize,
    order: (bool, u8, std::cmp::Reverse<u8>, String),
}

/// Merge `incoming` into `retained` under `budget` bytes (SECRET-08): one record per credential
/// (equal provider and value), with every place it was served from; returns whether anything was
/// dropped. Records are split into occurrences, one per location; occurrences of one credential are
/// found by a one-way fingerprint (`hash_one` under a random key that lives only for this call) and
/// confirmed by exact comparison, so a collision cannot merge two credentials and a value is never a
/// map key. Occurrences are ordered by `(record cost, location order)`; those equal in both (other
/// credentials at the same address) form a group that is admitted whole or not at all. The longest
/// prefix of groups that fits is admitted: the first occurrence of a credential costs its record,
/// each further one only its location. `cut` remembers the first group that did not fit and rejects
/// everything at or after it in later calls, so the admitted set does not depend on the order
/// workers finished in. Locations equal in `(url, source_kind)` collapse and
/// keep the better context. A location whose authority is not in `first_party` (the seed's and those of
/// its redirect chain) is marked third party; `None` marks nothing.
pub(crate) fn admit_findings(
    retained: &mut Vec<SecretFinding>,
    incoming: Vec<SecretFinding>,
    budget: usize,
    first_party: Option<&[String]>,
    cut: &mut AdmissionCut,
) -> bool {
    use std::hash::BuildHasher;
    let records: Vec<SecretFinding> = std::mem::take(retained).into_iter().chain(incoming).collect();
    let hasher = std::collections::hash_map::RandomState::new();
    let mut by_fingerprint: std::collections::HashMap<u64, Vec<usize>> = std::collections::HashMap::new();
    // the first record of each identity
    let mut identities: Vec<usize> = Vec::new();
    let mut occurrences: Vec<Occurrence> = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let fingerprint = hasher.hash_one((&record.provider, record.value.expose()));
        let candidates = by_fingerprint.entry(fingerprint).or_default();
        let same = |id: &usize| {
            let first = &records[identities[*id]];
            first.provider == record.provider && first.value == record.value
        };
        let identity = match candidates.iter().copied().find(|id| same(id)) {
            Some(id) => id,
            None => {
                identities.push(index);
                candidates.push(identities.len() - 1);
                identities.len() - 1
            }
        };
        for mut location in record.all_locations() {
            if let Some(first_party) = first_party
                && let Ok(url) = url::Url::parse(&location.url)
            {
                location.third_party = !crate::scope::authority(&url).is_some_and(|own| first_party.contains(&own));
            }
            occurrences.push(Occurrence { identity, record: index, location });
        }
    }
    // equal locations collapse and keep the better context
    occurrences.sort_by(|a, b| {
        (a.identity, &a.location.url, a.location.source_kind as u8, std::cmp::Reverse(a.location.context.rank()))
            .cmp(&(b.identity, &b.location.url, b.location.source_kind as u8, std::cmp::Reverse(b.location.context.rank())))
    });
    occurrences.dedup_by(|later, kept| {
        (later.identity, &later.location.url, later.location.source_kind) == (kept.identity, &kept.location.url, kept.location.source_kind)
    });
    let total = occurrences.len();
    let value_of = |o: &Occurrence| &records[identities[o.identity]].value;
    let provider_of = |o: &Occurrence| &records[identities[o.identity]].provider;
    let record_cost = |o: &Occurrence| cost_of(provider_of(o), &o.location.url, value_of(o).expose().len());
    // the credential only orders occurrences inside a group, which is admitted whole or not at all
    occurrences.sort_by(|a, b| {
        (record_cost(a), a.location.order_key(), provider_of(a), value_of(a).expose())
            .cmp(&(record_cost(b), b.location.order_key(), provider_of(b), value_of(b).expose()))
    });
    let mut remaining = budget;
    let mut seen = vec![false; identities.len()];
    let mut admitted: Vec<Occurrence> = Vec::new();
    let mut pending = occurrences.into_iter().peekable();
    while let Some(first) = pending.next() {
        let (kind_a, kind_b, kind_c, url) = first.location.order_key();
        let group_cost = record_cost(&first);
        let group_order = (kind_a, kind_b, kind_c, url.to_owned());
        let same = |o: &Occurrence| {
            let (a, b, c, u) = o.location.order_key();
            record_cost(o) == group_cost && (a, b, c, u) == (group_order.0, group_order.1, group_order.2, group_order.3.as_str())
        };
        let past_cut = cut.cut.as_ref().is_some_and(|c| {
            (group_cost, (group_order.0, group_order.1, group_order.2, group_order.3.as_str()))
                >= (c.cost, (c.order.0, c.order.1, c.order.2, c.order.3.as_str()))
        });
        let mut group = vec![first];
        while let Some(next) = pending.next_if(same) {
            group.push(next);
        }
        // credentials in one group differ, so what each is charged does not depend on their order
        let charge = |o: &Occurrence| {
            if seen[o.identity] { std::mem::size_of::<SecretLocation>() + o.location.url.len() } else { record_cost(o) }
        };
        let total_charge: usize = group.iter().map(charge).sum();
        if past_cut || remaining < total_charge {
            if !past_cut {
                cut.cut = Some(CutKey { cost: group_cost, order: group_order });
            }
            break;
        }
        remaining -= total_charge;
        for occurrence in group {
            seen[occurrence.identity] = true;
            admitted.push(occurrence);
        }
    }
    let partial = admitted.len() < total;
    // one record per identity, in the order of its first admitted occurrence
    let mut order: Vec<usize> = Vec::new();
    let mut places: Vec<Vec<Occurrence>> = (0..identities.len()).map(|_| Vec::new()).collect();
    for occurrence in admitted {
        if places[occurrence.identity].is_empty() {
            order.push(occurrence.identity);
        }
        places[occurrence.identity].push(occurrence);
    }
    for identity in order {
        let mut set = std::mem::take(&mut places[identity]);
        set.sort_by(|a, b| a.location.order_key().cmp(&b.location.order_key()));
        let mut set = set.into_iter();
        let Some(primary) = set.next() else { continue };
        let source = &records[primary.record];
        retained.push(SecretFinding {
            provider: source.provider.clone(),
            source_kind: primary.location.source_kind,
            url: primary.location.url,
            value: source.value.clone(),
            confidence: source.confidence,
            severity: source.severity,
            context: primary.location.context,
            third_party: primary.location.third_party,
            locations: set.map(|o| o.location).collect(),
        });
    }
    partial
}

/// A credential read from a string literal of a script, before it has a URL (SECRET-06).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiteralHit {
    pub provider: String,
    pub value: SecretValue,
    pub confidence: Confidence,
    pub severity: Severity,
    pub context: SourceContext,
}

/// What the syntax walk of the scripts of one document found. It crosses the child-process boundary
/// as JSON; `Debug` stays redacted through `SecretValue`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiteralScan {
    pub hits: Vec<LiteralHit>,
    /// Scripts whose literals were read in full.
    pub scripts: u64,
    /// Some script, or some hit, was left out.
    pub partial: bool,
    /// Some script got no full-script harvest (skipped, regex only, no tree walk). The raw pass
    /// still read every byte, so only the literal rows are limited by it.
    #[serde(default)]
    pub incomplete: bool,
}

/// Shortest string literal that is read: no credential class is shorter.
const MIN_LITERAL: usize = 16;

/// Read one script string literal: the provider pass over its text and, when `name` is the class of
/// the name it is assigned to and says "credential", the entropy rule. A hit costs `cost_of` against
/// `room`; one that does not fit sets `partial`. `name` is `None` for a literal that is not the
/// direct right-hand side of a named target; any name makes the context `NamedValue`.
pub(crate) fn scan_literal(text: &str, name: Option<entropy::NameClass>, room: &mut usize, out: &mut LiteralScan) {
    if text.len() < MIN_LITERAL {
        return;
    }
    let context = if name.is_some() { SourceContext::NamedValue } else { SourceContext::Literal };
    let scan = providers::scan(text.as_bytes());
    out.partial |= scan.partial;
    let found = !scan.candidates.is_empty();
    for candidate in scan.candidates {
        let cost = cost_of(candidate.provider, "", candidate.end - candidate.start);
        let Some(value) = text.get(candidate.start..candidate.end) else {
            out.partial = true;
            continue;
        };
        if *room < cost {
            out.partial = true;
            continue;
        }
        *room -= cost;
        out.hits.push(LiteralHit {
            provider: candidate.provider.to_owned(),
            value: SecretValue(value.to_owned()),
            confidence: candidate.confidence,
            severity: candidate.severity,
            context,
        });
    }
    // a literal that holds a provider's credential is that provider's, not an entropy hit
    if !found && let Some(class) = name && entropy::verdict(class, text) == entropy::Verdict::Candidate {
        let cost = cost_of("entropy", "", text.len());
        if *room < cost {
            out.partial = true;
            return;
        }
        *room -= cost;
        out.hits.push(LiteralHit {
            provider: "entropy".to_owned(),
            value: SecretValue(text.to_owned()),
            confidence: Confidence::Tentative,
            severity: Severity::Medium,
            context: SourceContext::NamedValue,
        });
    }
}

/// Merge the credentials read from the script literals of one body into its raw scan (SECRET-06/08).
/// `literals` is what the ladder's script walk sent back for this body; `None` is a body whose ladder
/// run panicked or was cancelled. A hit with the provider and key form of a raw finding raises that
/// finding's context and costs nothing; any other hit is admitted under what the body's budget has
/// left, or sets `partial`. An entropy hit that holds, or lies inside, a provider finding's value of
/// the same body is dropped. A JSON or config body keeps its raw scan: the JSON walk owns JSON.
pub(crate) fn merge_literals(mut scan: BodyScan, literals: Option<LiteralScan>, url: &str, kind: SourceKind) -> BodyScan {
    if !matches!(kind, SourceKind::InlineScript | SourceKind::ExternalBundle) {
        return scan;
    }
    let Some(literals) = literals else {
        scan.partial = true;
        return scan;
    };
    scan.literal_scripts = scan.literal_scripts.saturating_add(literals.scripts);
    scan.partial |= literals.partial;
    scan.literal_incomplete |= literals.incomplete;
    let mut remaining = WORKER_BUDGET.saturating_sub(scan.findings.iter().map(cost).sum());
    // the key text of a raw `gcp` object is that finding's own (a Tentative object does not hide a Firm key)
    let mut hidden_by: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for finding in scan.findings.iter().filter(|f| f.provider == "gcp") {
        for form in own_forms(finding) {
            *hidden_by.entry(form).or_default() |= finding.confidence == Confidence::Firm;
        }
    }
    // provider hits first, so that an entropy hit is judged against all of them
    let (entropy, providers): (Vec<LiteralHit>, Vec<LiteralHit>) = literals.hits.into_iter().partition(|h| h.provider == "entropy");
    for hit in providers.into_iter().chain(entropy) {
        let form = key_form(hit.value.expose());
        if hidden_by.get(&form).is_some_and(|firm| *firm || hit.confidence != Confidence::Firm) {
            continue;
        }
        if let Some(raw) = scan.findings.iter_mut().find(|f| f.provider == hit.provider && key_form(f.value.expose()) == form) {
            if raw.context.rank() < hit.context.rank() {
                raw.context = hit.context;
            }
            continue;
        }
        if hit.provider == "entropy"
            && scan.findings.iter().any(|f| f.provider != "entropy" && (hit.value.expose().contains(f.value.expose()) || f.value.expose().contains(hit.value.expose())))
        {
            continue;
        }
        let cost = cost_of(&hit.provider, url, hit.value.expose().len());
        if remaining < cost {
            scan.partial = true;
            continue;
        }
        remaining -= cost;
        scan.findings.push(rebound(hit, url, kind));
    }
    scan
}

/// A literal hit as a finding served from `url`.
fn rebound(hit: LiteralHit, url: &str, kind: SourceKind) -> SecretFinding {
    SecretFinding {
        provider: hit.provider,
        source_kind: kind,
        url: url.to_owned(),
        value: hit.value,
        confidence: hit.confidence,
        severity: hit.severity,
        context: hit.context,
        third_party: false,
        locations: Vec::new(),
    }
}

/// The most bytes the content-hash reuse state may hold; it never takes from the finding budget.
pub(crate) const REUSE_BUDGET: usize = 256 * 1024;

/// Complete bundle scans by content (BUILD-40), so that a bundle served from many URLs is scanned
/// once. Per crawl; holds the hits of a scan without URLs and never a body. The key is the body
/// length and two 64-bit hashes under two random per-crawl keys, so that two different bodies meet
/// only by a collision of both (the crawl-local risk this accepts).
pub(crate) struct ReuseCache {
    states: (std::collections::hash_map::RandomState, std::collections::hash_map::RandomState),
    inner: std::sync::Mutex<ReuseInner>,
}

#[derive(Default)]
struct ReuseInner {
    entries: std::collections::HashMap<(usize, u64, u64), Vec<LiteralHit>>,
    bytes: usize,
}

impl ReuseCache {
    pub(crate) fn new() -> Self {
        Self { states: Default::default(), inner: Default::default() }
    }

    fn key(&self, body: &[u8]) -> (usize, u64, u64) {
        use std::hash::BuildHasher;
        (body.len(), self.states.0.hash_one(body), self.states.1.hash_one(body))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReuseInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    fn entries(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.lock().bytes
    }
}

/// `scan_captured`, reusing the complete scan of an equal bundle seen before in this crawl. Only an
/// `ExternalBundle` is looked up or stored. A hit is rebound to `url` and used only when the rebound
/// findings fit one body's budget; otherwise, and for a partial scan, the body is scanned.
pub(crate) fn scan_reusing(cache: &ReuseCache, body: &[u8], url: &str, kind: SourceKind) -> BodyScan {
    if kind != SourceKind::ExternalBundle {
        return scan_captured(body, url, kind);
    }
    let key = cache.key(body);
    let reused = cache.lock().entries.get(&key).map(|hits| {
        hits.iter().cloned().map(|hit| rebound(hit, url, kind)).collect::<Vec<_>>()
    });
    if let Some(findings) = reused
        && findings.iter().map(cost).sum::<usize>() <= WORKER_BUDGET
    {
        return BodyScan { findings, partial: false, scanned: true, literal_scripts: 0, literal_incomplete: false };
    }
    let scan = scan_captured(body, url, kind);
    if scan.scanned && !scan.partial {
        let hits = literal_hits(&scan.findings);
        // the entry, its key bytes and the record cost of each hit
        let entry = std::mem::size_of::<Vec<LiteralHit>>() + 16 + hits.iter().map(|h| cost_of(&h.provider, "", h.value.expose().len())).sum::<usize>();
        let mut inner = cache.lock();
        if inner.bytes + entry <= REUSE_BUDGET && !inner.entries.contains_key(&key) {
            inner.bytes += entry;
            inner.entries.insert(key, hits);
        }
    }
    scan
}

/// For `skip_serializing_if` on the count of scanned bodies.
pub(crate) fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// The classes with a signature and no structural validator: never Firm.
const PREFIX_ONLY: [&str; 7] = ["google", "stripe", "slack", "twilio", "sendgrid", "azure", "anthropic"];

const PARTIAL_NOTE: &str = "; partial: a capture, size or finding limit stopped part of the examination";

/// The OUT-23 coverage table: 15 provider rows, then `script-literals`, `entropy` and `validity`.
/// `script-literals` is `supported` once the syntax walk read a script (`literal_scripts`), `entropy`
/// `degraded` once a body scan ran (a heuristic: Tentative only); `partial` appends the limit note to both.
/// Capability decides a provider row, not hit count: it is `supported` once a body scan ran during the
/// crawl (`scanned_bodies`), whether or not anything was found, and `unavailable` for a surface that
/// records none. `partial` appends the limit note to the provider rows.
pub(crate) fn secret_coverage(scanned_bodies: u64, literal_scripts: u64, literal_incomplete: bool, partial: bool) -> Vec<crate::capability::AdapterCapability> {
    use crate::capability::{AdapterCapability, CapabilityStatus};
    let row = |capability: &str, status, note: &str| AdapterCapability::new("secretscan", capability, status, note);
    let mut rows: Vec<AdapterCapability> = providers::PROVIDER_LABELS
        .iter()
        .map(|label| {
            let (status, note) = if scanned_bodies == 0 {
                (CapabilityStatus::Unavailable, "no captured body: this surface records no in-crawl body scan")
            } else if PREFIX_ONLY.contains(label) {
                (CapabilityStatus::Supported, "prefix signature ran over the bodies captured during the crawl; no structural validator, never Firm")
            } else {
                (CapabilityStatus::Supported, "signature and structural validator ran over the bodies captured during the crawl")
            };
            let note = if partial { format!("{note}{PARTIAL_NOTE}") } else { note.to_owned() };
            row(label, status, &note)
        })
        .collect();
    let noted = |note: &str| if partial || literal_incomplete { format!("{note}{PARTIAL_NOTE}") } else { note.to_owned() };
    rows.push(if literal_scripts > 0 {
        row("script-literals", CapabilityStatus::Supported, &noted("syntax extraction of script string literals ran over the scripts parsed during the crawl"))
    } else {
        row("script-literals", CapabilityStatus::Unavailable, &noted("no script literal extraction is recorded for this surface"))
    });
    rows.push(if scanned_bodies > 0 {
        row("entropy", CapabilityStatus::Degraded, &noted("entropy heuristic ran over named script and JSON values; Tentative only, never Firm"))
    } else {
        row("entropy", CapabilityStatus::Unavailable, &noted("no captured body: this surface records no in-crawl body scan"))
    });
    rows.push(row("validity", CapabilityStatus::NotObserved, "credential validity is never tested: the scan sends no request"));
    rows
}

pub(crate) const WORKER_BUDGET: usize = 32 * 1024;


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_body_with_a_byte_order_mark_is_walked_and_one_that_does_not_parse_is_noted() {
        let value = ["kQ7xV2mN9pL4", "wR8tY3uZ6aB1cD5eF0g"].concat();
        let scanned = |prefix: &str| {
            let body = format!("{prefix}{{\"clientSecret\":\"{value}\"}}");
            scan_captured(body.as_bytes(), "https://fixture.invalid/c.json", SourceKind::ApiJson)
        };
        let marked = scanned("\u{feff}");
        assert!(marked.findings.len() == 1 && marked.findings[0].value.expose() == value, "the named value is reported");
        assert!(!marked.partial && !marked.literal_incomplete);
        let prefixed = scanned(")]}',\n");
        assert!(prefixed.findings.is_empty());
        assert!(prefixed.literal_incomplete, "the strings were not read");
        assert!(!prefixed.partial, "the raw pass read every byte");
    }

    #[test]
    fn a_script_element_with_content_is_an_unwalked_script() {
        let html = |body: &str| unwalked_scripts(body.as_bytes(), SourceKind::InlineScript);
        for body in ["<script>a</script>", "<SCRIPT\n>a", "<script/x>a</script>", "<script", "<script></script><script>b</script>", "<script src=x></script><p><Script type=a>1</SCRIPT>"] {
            assert_eq!(html(body), body != "<script", "{body:?}");
        }
        assert!(html("<script x"), "an unclosed start tag");
        for body in ["", "<p>a</p>", "<scripted>a</scripted>", "<script></script>", "<script src=x></script>", "<script> \n\t </SCRIPT> a", "<script >", "<script>\n"] {
            assert!(!html(body), "{body:?}");
        }
        assert!(unwalked_scripts(b" a", SourceKind::ExternalBundle));
        assert!(!unwalked_scripts(b" \r\n", SourceKind::ExternalBundle));
        assert!(!unwalked_scripts(b"<script>a</script>", SourceKind::ApiJson));
        assert!(!unwalked_scripts(b"<script>a</script>", SourceKind::ConfigBody));
    }

    #[test]
    fn only_the_listed_codings_are_compression() {
        for value in ["gzip", "x-gzip", "deflate", "compress", "x-compress", "br", "zstd", "dcb", "dcz", " GZip ", "identity, br", "br,identity"] {
            assert!(is_compression(value.as_bytes()), "{value:?}");
        }
        for value in ["", "identity", "aws-chunked", "utf-8", "none", "identity, aws-chunked", "gzipped"] {
            assert!(!is_compression(value.as_bytes()), "{value:?}");
        }
    }

    #[test]
    fn a_body_is_unreadable_when_compressed_or_wide() {
        let cannot = |content_type: &str, body: &[u8]| unreadable(false, content_type, body);
        assert!(unreadable(true, "text/plain", b"a"));
        assert!(!unreadable(true, "text/plain", b""));
        for mark in [&[0xff, 0xfe][..], &[0xfe, 0xff], &[0, 0, 0xfe, 0xff]] {
            assert!(cannot("text/plain", &[mark, b"a\0"].concat()));
        }
        assert!(!cannot("text/plain", &[0xff, 0xfe, b'a']), "no zero byte");
        for label in ["utf-16", "utf16le", "utf-32be", "utf32", "ucs-2", "ucs2", "ucs-4", "iso-10646-ucs-2", "unicode", "csunicode", "\" utf-16 \"", "'utf-16'"] {
            let content_type = format!("text/html; charset={label}");
            assert!(cannot(&content_type, b"a\0"), "{label}");
            assert!(!cannot(&content_type, b"ascii"), "{label}");
            assert!(!cannot(&content_type, b"\xef\xbb\xbfa\0"), "{label}: the UTF-8 mark wins");
        }
        assert!(!cannot("text/html; charset=utf-8", b"a\0"));
        assert!(!cannot("application/octet-stream", b"a\0"));
    }

    #[test]
    fn a_reused_bundle_is_marked_for_its_own_response_only() {
        let cache = ReuseCache::new();
        let body = format!("f(\"{}\");", ["ghp", "_", "0123456789abcdefghij0123456789abcdef"].concat());
        let scanned = |compressed| {
            let mut scan = scan_reusing(&cache, body.as_bytes(), "https://fixture.invalid/a.js", SourceKind::ExternalBundle);
            scan.mark_unreadable(compressed, "application/javascript", body.as_bytes());
            (scan.partial, scan.scanned, scan.findings.len())
        };
        assert_eq!(scanned(true), (true, false, 1), "the finding is kept");
        assert_eq!(cache.entries(), 1);
        assert_eq!(scanned(false), (false, true, 1));
    }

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
    fn body_kind_takes_the_first_matching_row() {
        let k = |html, js, ct: &str, path: &str| body_kind(html, js, ct, path);
        assert_eq!(k(true, true, "", "/a.json"), Some(SourceKind::InlineScript));
        assert_eq!(k(false, true, "application/javascript", "/a.json"), Some(SourceKind::ApiJson), "JSON row precedes JavaScript for a .json path");
        assert_eq!(k(false, true, "application/javascript", "/A.JSON"), Some(SourceKind::ApiJson));
        assert_eq!(k(false, true, "application/javascript", "/a.js"), Some(SourceKind::ExternalBundle));
        assert_eq!(k(false, true, "text/javascript", "/a.json.js"), Some(SourceKind::ExternalBundle));
        assert_eq!(k(false, true, "application/json", "/x"), Some(SourceKind::ApiJson), "application/json also trips the crawler's is_js");
        assert_eq!(k(false, false, "application/octet-stream", "/x/A.JSON"), Some(SourceKind::ApiJson));
        assert_eq!(k(false, false, "application/vnd.api+json", "/x"), Some(SourceKind::ApiJson));
        for path in ["/.env", "/.env.local", "/a.yml", "/a.properties", "/dir/a.txt"] {
            assert_eq!(k(false, false, "application/octet-stream", path), Some(SourceKind::ConfigBody), "{path}");
        }
        assert_eq!(k(false, false, "text/yaml", "/x"), Some(SourceKind::ConfigBody));
        assert_eq!(k(false, false, "image/png", "/a.png"), None);
        assert_eq!(k(false, false, "application/octet-stream", "/env"), None);
    }

    #[test]
    fn the_coverage_table_has_18_fixed_rows_and_follows_capability_not_hits() {
        use crate::capability::CapabilityStatus::*;
        let table = secret_coverage(0, 0, false, false);
        assert_eq!(table.len(), 18);
        assert!(table[..17].iter().all(|r| r.status == Unavailable));
        assert_eq!(table[15].note, "no script literal extraction is recorded for this surface");
        assert_eq!(table[16].note, "no captured body: this surface records no in-crawl body scan");
        assert_eq!(table[17].status, NotObserved);
        let scanned = secret_coverage(2, 0, false, true);
        assert!(scanned[..15].iter().all(|r| r.status == Supported && r.note.ends_with(PARTIAL_NOTE)));
        assert_eq!((scanned[15].status, scanned[16].status), (Unavailable, Degraded));
        assert!(scanned[15..17].iter().all(|r| r.note.ends_with(PARTIAL_NOTE)) && !scanned[17].note.ends_with(PARTIAL_NOTE));
        let read = secret_coverage(2, 1, false, false);
        assert_eq!((read[15].status, read[16].status), (Supported, Degraded));
        assert_eq!(read[15].note, "syntax extraction of script string literals ran over the scripts parsed during the crawl");
        assert_eq!(read[16].note, "entropy heuristic ran over named script and JSON values; Tentative only, never Firm");
        // a literal walk without a scanned body does not make entropy available
        assert_eq!(secret_coverage(0, 1, false, false)[16].status, Unavailable);
        // an incomplete literal harvest limits only the two literal rows, never the provider rows
        let incomplete = secret_coverage(2, 1, true, false);
        assert!(incomplete[..15].iter().all(|r| !r.note.ends_with(PARTIAL_NOTE)));
        assert!(incomplete[15..17].iter().all(|r| r.note.ends_with(PARTIAL_NOTE)));
        assert_eq!(scanned[8].capability, "google");
        assert!(scanned[8].note.starts_with("prefix signature ran"));
        assert!(scanned[0].note.starts_with("signature and structural validator ran"));
    }

    #[test]
    fn a_walk_finding_equal_to_a_raw_one_is_dropped_and_costs_nothing() {
        let token = "ghp_0123456789abcdefghij0123456789abcdef";
        let body = format!(r#"{{"a":"{token}","b":"x
{token}","c":"ghp_0123456789abcdefghij0123456789abcdeg"}}"#);
        let scan = scan_captured(body.as_bytes(), "https://fixture.invalid/", SourceKind::ApiJson);
        let values: Vec<&str> = scan.findings.iter().map(|f| f.value.expose()).collect();
        // the raw pass reports both occurrences; the walk adds only the escaped one
        assert_eq!(values, [token, token, "ghp_0123456789abcdefghij0123456789abcdeg"]);
        assert!(scan.scanned && !scan.partial);
    }

    #[test]
    fn an_escaped_token_on_the_second_ndjson_line_is_reported_once() {
        let token = "ghp_0123456789abcdefghij0123456789abcdef";
        let escaped = token.replacen('p', "\\u0070", 1);
        let body = format!("{{\"a\":\"x\"}}\n{{\"b\":\"{escaped}\"}}\n");
        let scan = scan_captured(body.as_bytes(), "https://fixture.invalid/", SourceKind::ApiJson);
        let values: Vec<&str> = scan.findings.iter().map(|f| f.value.expose()).collect();
        assert_eq!(values, [token]);
        assert!(scan.scanned && !scan.partial);
    }

    fn planted(n: u32) -> String {
        ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", &format!("{n:06}")].concat()
    }

    #[test]
    fn raw_and_escaped_tokens_share_one_budget_and_a_dropped_duplicate_costs_nothing() {
        let url = "https://fixture.invalid/";
        let one = cost_of("github", url, planted(0).len());
        let slots = WORKER_BUDGET / one;
        let (raw, escaped_distinct) = (100u32, 200u32);
        assert!(raw < slots as u32 && slots as u32 + 1 < raw + escaped_distinct, "the fixture must overflow one budget");
        let raw_strings: Vec<String> = (0..raw).map(|n| format!("\"{}\"", planted(n))).collect();
        // the first escaped string repeats an admitted raw token: it is dropped and must cost nothing
        let escaped_strings: Vec<String> = (0..=escaped_distinct)
            .map(|n| format!("\"{}\"", planted(if n == 0 { 0 } else { 1000 + n }).replacen('p', "\\u0070", 1)))
            .collect();
        let body = format!(r#"{{"raw":[{}],"esc":[{}]}}"#, raw_strings.join(","), escaped_strings.join(","));
        let scan = scan_captured(body.as_bytes(), url, SourceKind::ApiJson);
        let total: usize = scan.findings.iter().map(cost).sum();
        assert!(total <= WORKER_BUDGET, "the walk gets what the raw pass left, not a fresh budget");
        assert!(scan.partial);
        // every slot is used by a distinct token: a duplicate that was charged would leave one empty
        assert_eq!(scan.findings.len(), slots);
        let values: std::collections::HashSet<&str> = scan.findings.iter().map(|f| f.value.expose()).collect();
        assert_eq!(values.len(), slots, "the escaped copy of a raw token is not reported twice");
    }

    #[test]
    fn a_firm_escaped_key_is_still_reported_under_a_tentative_service_account_object() {
        let object = |client_email: &str| {
            format!(
                r#"{{"type":"service_account","client_email":"{client_email}","private_key_id":"id1","private_key":"-----BEGIN PRIVATE KEY-----\nMAMCAQA=\n-----END PRIVATE KEY-----\n"}}"#
            )
        };
        let keys = |body: &str| -> Vec<Confidence> {
            let scan = scan_captured(body.as_bytes(), "https://fixture.invalid/", SourceKind::ApiJson);
            scan.findings.iter().filter(|f| f.provider == "private-key").map(|f| f.confidence).collect()
        };
        // No client_email: the object is Tentative and does not hide the Firm key, whichever pass
        // reports it (the raw pass sees the `\n` escapes, so the walk's copy is dropped as its repeat).
        assert_eq!(keys(&object("")), [Confidence::Firm]);
        // a Firm object owns its key
        assert!(keys(&object("a@b.invalid")).is_empty());
    }

    #[test]
    fn a_firm_service_account_with_a_unicode_escape_in_its_key_adds_no_second_key_finding() {
        // the `\u004d` escape hides the PEM block from the raw pass; the walk decodes it
        let body = r#"{"type":"service_account","client_email":"a@b.invalid","private_key_id":"id1","private_key":"-----BEGIN PRIVATE KEY-----\n\u004dAMCAQA=\n-----END PRIVATE KEY-----\n"}"#;
        let scan = scan_captured(body.as_bytes(), "https://fixture.invalid/", SourceKind::ApiJson);
        let providers: Vec<&str> = scan.findings.iter().map(|f| f.provider.as_str()).collect();
        assert_eq!(providers, ["gcp"], "the object owns its key, escaped or not");
    }

    #[test]
    fn a_firm_key_only_the_walk_sees_is_reported_under_a_tentative_object() {
        // the `\u004d` escape hides the PEM block from the raw pass, so only the walk can report the
        // Firm key; the object has no client_email, so it is Tentative and does not hide that key
        let object = |client_email: &str| {
            format!(
                r#"{{"type":"service_account","client_email":"{client_email}","private_key_id":"id1","private_key":"-----BEGIN PRIVATE KEY-----\n\u004dAMCAQA=\n-----END PRIVATE KEY-----\n"}}"#
            )
        };
        let found = |body: String| -> Vec<(String, Confidence)> {
            let scan = scan_captured(body.as_bytes(), "https://fixture.invalid/", SourceKind::ApiJson);
            scan.findings.into_iter().map(|f| (f.provider, f.confidence)).collect()
        };
        assert_eq!(found(object("")), [("gcp".to_owned(), Confidence::Tentative), ("private-key".to_owned(), Confidence::Firm)]);
        assert_eq!(found(object("a@b.invalid")), [("gcp".to_owned(), Confidence::Firm)]);
    }

    #[test]
    fn key_form_decodes_unicode_escapes_and_keeps_an_invalid_one_literal() {
        assert_eq!(key_form(r"AB\u0043D"), "ABCD");
        assert_eq!(key_form(r"A\u000aB\u002bC"), "ABC", "an escaped line break or plus drops like a raw one");
        assert_eq!(key_form(r"\ud83d\ude00"), "\u{1f600}", "a surrogate pair is one character");
        // invalid: too short, not hex, lone surrogates; the backslash drops as before and the text stays
        assert_eq!(key_form(r"A\u12"), "Au12");
        assert_eq!(key_form(r"A\u00zzB"), "Au00zzB");
        assert_eq!(key_form(r"A\ud83dB"), "Aud83dB");
        assert_eq!(key_form(r"A\ude00B"), "Aude00B");
    }

    #[test]
    fn a_candidate_the_budget_cannot_hold_is_skipped_without_being_decoded() {
        // nested service-account objects: every level is one `gcp` candidate and each span is longer
        // than the one inside it, so the outer ones outgrow the budget the inner ones leave
        let levels = 700;
        let body = format!("{}{}", r#"{"type":"service_account","private_key":"x","n":"#.repeat(levels), "}".repeat(levels));
        DECODED_SPANS.with(|n| n.set(0));
        let scan = scan_captured(body.as_bytes(), "https://fixture.invalid/", SourceKind::ConfigBody);
        let decoded = DECODED_SPANS.with(std::cell::Cell::get);
        let total: usize = scan.findings.iter().map(cost).sum();
        assert!(total <= WORKER_BUDGET && scan.partial, "the budget holds and the skipped candidates read as partial");
        assert!(scan.findings.len() < levels, "the fixture must overflow the budget");
        assert_eq!(decoded, scan.findings.len(), "a span that does not fit is never decoded");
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
        let mut forward_cut = AdmissionCut::default();
        let mut reverse_cut = AdmissionCut::default();
        assert!(!admit_findings(&mut forward, scan(a, first), 256, None, &mut forward_cut));
        assert!(admit_findings(&mut forward, scan(b, second), 256, None, &mut forward_cut));
        assert!(!admit_findings(&mut reverse, scan(b, second), 256, None, &mut reverse_cut));
        assert!(admit_findings(&mut reverse, scan(a, first), 256, None, &mut reverse_cut));
        assert!(forward == reverse);
        assert_eq!(forward.len(), 1);
    }

    #[test]
    fn admission_across_urls_is_the_same_in_any_order_once_the_budget_overflows() {
        fn scan(url_len: usize, token: &str) -> Vec<SecretFinding> {
            scan_body(token, &"u".repeat(url_len), SourceKind::InlineScript)
        }
        let x = "ghp_0123456789abcdefghij0123456789abcdef";
        let y = "ghp_QRSTUVWXYZqrstuvwxyzQRSTUVqrstuvwXYZ";
        let record = cost_of("github", "", x.len());
        let location = std::mem::size_of::<SecretLocation>();
        assert!(record > location + 5, "the counterexample needs a record dearer than a location");
        // room for X@20 and a location of X@30, but not for X@20 and Y@25
        let budget = (record + 20) + (location + 30);
        assert!(budget < (record + 20) + (record + 25));
        let bodies: [(usize, &str); 3] = [(20, x), (25, y), (30, x)];
        let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        let mut outcomes = Vec::new();
        for order in orders {
            let mut retained = Vec::new();
            let mut cut = AdmissionCut::default();
            let mut partial = false;
            for index in order {
                let (len, token) = bodies[index];
                partial |= admit_findings(&mut retained, scan(len, token), budget, None, &mut cut);
            }
            outcomes.push((retained, partial));
        }
        assert!(outcomes.iter().all(|o| o.1), "dropping an occurrence is partial coverage in every order");
        assert!(outcomes.iter().all(|o| o.0 == outcomes[0].0), "the retained set must not depend on the order of absorb");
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

    fn located(url: &str, kind: SourceKind, context: SourceContext, third_party: bool) -> SecretLocation {
        SecretLocation { url: url.to_owned(), source_kind: kind, context, third_party }
    }

    #[test]
    fn a_legacy_record_decodes_as_one_location_and_a_single_location_record_keeps_its_shape() {
        let legacy = r#"{"provider":"github","source_kind":"inline_script","url":"https://a.invalid/","value":"v"}"#;
        let f: SecretFinding = serde_json::from_str(legacy).unwrap();
        assert!(f.locations.is_empty() && f.context == SourceContext::ByteRun && !f.third_party);
        assert_eq!(f.all_locations(), [located("https://a.invalid/", SourceKind::InlineScript, SourceContext::ByteRun, false)]);
        let keys: std::collections::BTreeSet<String> = serde_json::to_value(&f).unwrap().as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["provider", "source_kind", "url", "value", "confidence", "severity"].map(String::from).into_iter().collect());
        // the new keys appear only when they differ from their defaults
        let mut g = f.clone();
        g.context = SourceContext::NamedValue;
        g.third_party = true;
        g.locations = vec![located("https://b.invalid/x.js", SourceKind::ExternalBundle, SourceContext::Literal, false)];
        let v = serde_json::to_value(&g).unwrap();
        assert_eq!(v["context"], "named_value");
        assert_eq!(v["third_party"], true);
        assert_eq!(v["locations"], serde_json::json!([{"url": "https://b.invalid/x.js", "source_kind": "external_bundle", "context": "literal"}]));
        assert_eq!(serde_json::from_value::<SecretFinding>(v).unwrap(), g);
    }

    #[test]
    fn locations_sort_first_party_then_kind_then_context_then_url() {
        use SourceContext::*;
        use SourceKind::*;
        let mut set = [
            located("https://z.invalid/", ConfigBody, Literal, false),
            located("https://b.invalid/", ApiJson, Literal, false),
            located("https://a.invalid/", ExternalBundle, ByteRun, false),
            located("https://a.invalid/", ExternalBundle, NamedValue, false),
            located("https://a.invalid/", InlineScript, ByteRun, true),
            located("https://c.invalid/", InlineScript, Literal, false),
            located("https://a.invalid/", InlineScript, Literal, false),
        ];
        set.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
        let order: Vec<(&str, SourceKind, SourceContext, bool)> = set.iter().map(|l| (l.url.as_str(), l.source_kind, l.context, l.third_party)).collect();
        assert_eq!(order, [
            ("https://a.invalid/", InlineScript, Literal, false),
            ("https://c.invalid/", InlineScript, Literal, false),
            ("https://a.invalid/", ExternalBundle, NamedValue, false),
            ("https://a.invalid/", ExternalBundle, ByteRun, false),
            ("https://b.invalid/", ApiJson, Literal, false),
            ("https://z.invalid/", ConfigBody, Literal, false),
            ("https://a.invalid/", InlineScript, ByteRun, true),
        ]);
    }

    #[test]
    fn a_record_costs_its_own_bytes_and_each_secondary_location() {
        let mut f = scan_body("ghp_0123456789abcdefghij0123456789abcdef", "https://a.invalid/", SourceKind::InlineScript).remove(0);
        let one = std::mem::size_of::<SecretFinding>() + "github".len() + "https://a.invalid/".len() + 40;
        assert_eq!(cost(&f), one);
        assert_eq!(cost(&f), cost_of("github", "https://a.invalid/", 40));
        f.locations.push(located("https://bb.invalid/x", SourceKind::ExternalBundle, SourceContext::Literal, false));
        assert_eq!(cost(&f), one + std::mem::size_of::<SecretLocation>() + "https://bb.invalid/x".len());
    }

    #[test]
    fn a_location_and_a_record_never_print_their_url_in_debug() {
        let l = located("https://a.invalid/ghp_secret", SourceKind::InlineScript, SourceContext::ByteRun, false);
        assert!(!format!("{l:?}").contains("ghp_secret"));
    }

    fn served(value: &str, url: &str, kind: SourceKind, context: SourceContext) -> SecretFinding {
        SecretFinding {
            provider: "github".to_owned(),
            source_kind: kind,
            url: url.to_owned(),
            value: SecretValue(value.to_owned()),
            confidence: Confidence::Firm,
            severity: Severity::High,
            context,
            third_party: false,
            locations: Vec::new(),
        }
    }

    fn tok(n: u32) -> String {
        ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", &format!("{n:06}")].concat()
    }

    #[test]
    fn the_same_credential_at_several_urls_is_one_record_with_a_sorted_location_set() {
        use SourceContext::*;
        use SourceKind::*;
        let t = tok(1);
        let incoming = vec![
            served(&t, "https://h.invalid/b/vendor.js", ExternalBundle, ByteRun),
            served(&t, "https://h.invalid/app.js", ExternalBundle, Literal),
            served(&t, "https://h.invalid/", InlineScript, ByteRun),
            served(&t, "https://h.invalid/api/config", ApiJson, NamedValue),
            served(&t, "https://h.invalid/a/vendor.js", ExternalBundle, ByteRun),
            // one character apart: another credential
            served(&tok(2), "https://h.invalid/other.js", ExternalBundle, ByteRun),
        ];
        let mut retained = Vec::new();
        assert!(!admit_findings(&mut retained, incoming, 512 * 1024, Some(&["h.invalid:443".to_owned()]), &mut AdmissionCut::default()));
        assert_eq!(retained.len(), 2);
        let main = retained.iter().find(|f| f.value.expose() == t).unwrap();
        assert_eq!((main.url.as_str(), main.source_kind), ("https://h.invalid/", InlineScript));
        let rest: Vec<(&str, SourceKind, SourceContext)> = main.locations.iter().map(|l| (l.url.as_str(), l.source_kind, l.context)).collect();
        assert_eq!(rest, [
            ("https://h.invalid/app.js", ExternalBundle, Literal),
            ("https://h.invalid/a/vendor.js", ExternalBundle, ByteRun),
            ("https://h.invalid/b/vendor.js", ExternalBundle, ByteRun),
            ("https://h.invalid/api/config", ApiJson, NamedValue),
        ]);
        assert!(retained.iter().any(|f| f.value.expose() == tok(2) && f.locations.is_empty()));
    }

    #[test]
    fn equal_url_and_kind_collapse_and_keep_the_best_context_in_either_order() {
        use SourceContext::*;
        for order in [[ByteRun, NamedValue], [NamedValue, ByteRun]] {
            let mut retained = Vec::new();
            let incoming = order.iter().map(|c| served(&tok(1), "https://h.invalid/app.js", SourceKind::ExternalBundle, *c)).collect();
            assert!(!admit_findings(&mut retained, incoming, 512 * 1024, None, &mut AdmissionCut::default()));
            assert_eq!(retained.len(), 1);
            assert_eq!((retained[0].context, retained[0].locations.len()), (NamedValue, 0));
        }
    }

    #[test]
    fn a_location_on_another_authority_than_the_seed_is_third_party() {
        let mut retained = Vec::new();
        let incoming = vec![
            served(&tok(1), "https://cdn.other.invalid/lib.js", SourceKind::ExternalBundle, SourceContext::Literal),
            served(&tok(1), "https://h.invalid:443/app.js", SourceKind::ExternalBundle, SourceContext::Literal),
            served(&tok(3), "https://cdn.other.invalid/lib.js", SourceKind::ExternalBundle, SourceContext::Literal),
        ];
        admit_findings(&mut retained, incoming, 512 * 1024, Some(&["h.invalid:443".to_owned()]), &mut AdmissionCut::default());
        let both = retained.iter().find(|f| f.value.expose() == tok(1)).unwrap();
        assert_eq!((both.url.as_str(), both.third_party), ("https://h.invalid:443/app.js", false));
        assert_eq!(both.locations.len(), 1);
        assert!(both.locations[0].third_party);
        let only = retained.iter().find(|f| f.value.expose() == tok(3)).unwrap();
        assert!(only.third_party);
    }

    #[test]
    fn admission_is_the_same_in_any_order_and_charges_a_further_location_its_own_bytes() {
        use SourceKind::*;
        let urls = ["https://h.invalid/a.js", "https://h.invalid/bb.js", "https://h.invalid/ccc.js"];
        let all: Vec<SecretFinding> = (0..6u32).flat_map(|n| urls.iter().map(move |u| served(&tok(n), u, ExternalBundle, SourceContext::Literal))).collect();
        let full = {
            let mut r = Vec::new();
            assert!(!admit_findings(&mut r, all.clone(), usize::MAX, None, &mut AdmissionCut::default()));
            r
        };
        let total: usize = full.iter().map(cost).sum();
        assert_eq!(full.len(), 6);
        // one location is charged its own bytes, not a whole record: the total is below 18 records
        assert!(total < 18 * cost_of("github", urls[0], 40));
        for budget in [total, total - 1, total / 2, cost(&full[0])] {
            let mut forward = Vec::new();
            let mut reverse = Vec::new();
            let mut shuffled = Vec::new();
            let (a, b): (Vec<_>, Vec<_>) = all.iter().cloned().enumerate().partition(|(i, _)| i % 2 == 0);
            let a: Vec<SecretFinding> = a.into_iter().map(|(_, f)| f).collect();
            let b: Vec<SecretFinding> = b.into_iter().map(|(_, f)| f).collect();
            let p1 = admit_findings(&mut forward, all.clone(), budget, None, &mut AdmissionCut::default());
            let p2 = admit_findings(&mut reverse, all.iter().rev().cloned().collect(), budget, None, &mut AdmissionCut::default());
            // in two batches, in either order
            let mut cut = AdmissionCut::default();
            let q1 = admit_findings(&mut shuffled, b.clone(), budget, None, &mut cut) | admit_findings(&mut shuffled, a.clone(), budget, None, &mut cut);
            assert!(forward == reverse && forward == shuffled, "budget {budget}");
            assert!(p1 == p2 && p1 == q1, "budget {budget}");
            assert!(forward.iter().map(cost).sum::<usize>() <= budget);
            // the budget decides partial: everything admitted only when it all fits
            assert_eq!(p1, budget < total, "budget {budget}");
            // an admitted record is complete: its value is whole
            assert!(forward.iter().all(|f| f.value.expose().len() == 40));
        }
    }

    #[test]
    fn a_fingerprint_collision_never_merges_different_credentials() {
        // two values that differ in one character stay two records, whatever the hash does
        let mut retained = Vec::new();
        admit_findings(&mut retained, vec![
            served(&tok(10), "https://h.invalid/a.js", SourceKind::ExternalBundle, SourceContext::ByteRun),
            served(&tok(11), "https://h.invalid/a.js", SourceKind::ExternalBundle, SourceContext::ByteRun),
        ], 512 * 1024, None, &mut AdmissionCut::default());
        assert_eq!(retained.len(), 2);
        // equal value under another provider is another identity too
        let mut other = served(&tok(10), "https://h.invalid/a.js", SourceKind::ExternalBundle, SourceContext::ByteRun);
        other.provider = "npm".to_owned();
        admit_findings(&mut retained, vec![other], 512 * 1024, None, &mut AdmissionCut::default());
        assert_eq!(retained.len(), 3);
    }

    fn json_scan(body: &str) -> BodyScan {
        scan_captured(body.as_bytes(), "https://h.invalid/api", SourceKind::ApiJson)
    }

    const HIGH: &str = "Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja";

    #[test]
    fn a_json_finding_takes_the_context_of_the_string_that_holds_it() {
        let t = tok(1);
        let escaped_member = tok(2).replacen('p', "\\u0070", 1);
        let body = format!(r#"{{"apiKey":"{t}","list":["{}"],"other":"{escaped_member}","x":"pad {} pad"}}"#, tok(3), tok(4));
        let scan = json_scan(&body);
        let context = |n: u32| scan.findings.iter().find(|f| f.value.expose() == tok(n)).map(|f| f.context);
        assert_eq!(context(1), Some(SourceContext::NamedValue));
        assert_eq!(context(3), Some(SourceContext::Literal));
        // found in the decoded text of a member whose key is not a credential name
        assert_eq!(context(2), Some(SourceContext::NamedValue));
        assert_eq!(context(4), Some(SourceContext::NamedValue));
        // a body that is not JSON keeps the raw context
        let raw = scan_captured(format!("x {t}").as_bytes(), "https://h.invalid/", SourceKind::ApiJson);
        assert_eq!(raw.findings[0].context, SourceContext::ByteRun);
    }

    #[test]
    fn a_named_json_member_with_a_high_entropy_value_is_a_tentative_medium_entropy_finding() {
        let body = format!(r#"{{"clientSecret":"{HIGH}","title":"{HIGH}","csrfToken":"{HIGH}","list":["{HIGH}"]}}"#);
        let scan = json_scan(&body);
        assert_eq!(scan.findings.len(), 1, "only the named member");
        let f = &scan.findings[0];
        assert_eq!((f.provider.as_str(), f.value.expose()), ("entropy", HIGH));
        assert_eq!((f.confidence, f.severity, f.context), (Confidence::Tentative, Severity::Medium, SourceContext::NamedValue));
        // the same value in a config body gets no entropy pass
        let config = scan_captured(body.as_bytes(), "https://h.invalid/c.txt", SourceKind::ConfigBody);
        assert!(config.findings.is_empty());
        // an entropy hit that holds a provider finding's value is dropped: one finding, the provider's
        let both = json_scan(&format!(r#"{{"apiToken":"{}"}}"#, tok(7)));
        assert_eq!(both.findings.iter().map(|f| f.provider.as_str()).collect::<Vec<_>>(), ["github"]);
        let wrapped = json_scan(&format!(r#"{{"apiToken":"Zq8Lm2Vx9Rt4-{}-Yk7Pn3Wd6Hs1"}}"#, tok(7)));
        assert!(wrapped.findings.iter().any(|f| f.provider == "github"), "the provider pass finds the token inside the value");
        assert!(wrapped.findings.iter().all(|f| f.provider != "entropy"), "an entropy value containing a provider value is dropped");
    }

    #[test]
    fn a_named_json_value_that_holds_another_named_value_drops_neither() {
        let longer = format!("{HIGH}Xy");
        for (first, second) in [(HIGH, longer.as_str()), (longer.as_str(), HIGH)] {
            let scan = json_scan(&format!(r#"{{"apiKey":"{first}","authToken":"{second}"}}"#));
            let values: Vec<&str> = scan.findings.iter().map(|f| f.value.expose()).collect();
            assert!(values == [first, second], "both custom secrets are reported");
            assert!(scan.findings.iter().all(|f| f.provider == "entropy") && !scan.partial);
        }
    }

    #[test]
    fn a_raw_finding_inside_an_escaped_json_string_takes_the_context_of_that_string() {
        let (t, u, v) = (tok(1), tok(2), tok(3));
        // the raw pass finds each token; the string that holds it has an escape, so it has no range
        let body = format!(r#"{{"apiKey":"{t}\n","list":["{u}\t"],"plain":"{v}","again":["{v}\n"]}}"#);
        let raw = scan_bytes_bounded(body.as_bytes(), "https://h.invalid/api", SourceKind::ApiJson, WORKER_BUDGET).0;
        assert!(raw.len() == 4 && raw.iter().all(|f| f.context == SourceContext::ByteRun));
        let scan = json_scan(&body);
        let contexts: Vec<SourceContext> = scan.findings.iter().map(|f| f.context).collect();
        // the third token is also the element of `again`: each occurrence keeps the best it has
        use SourceContext::{Literal, NamedValue};
        assert_eq!(contexts, [NamedValue, Literal, NamedValue, Literal]);
        // no duplicate, nothing extra charged, nothing dropped
        let spent = |findings: &[SecretFinding]| findings.iter().map(cost).sum::<usize>();
        assert_eq!((spent(&scan.findings), scan.partial), (spent(&raw), false));
    }

    #[test]
    fn entropy_hits_share_the_body_budget_and_overflow_is_partial() {
        let members: Vec<String> = (0..400).map(|i| format!(r#""secret{i}":"{}{i:04}Qz{}""#, &HIGH[..20], &HIGH[20..])).collect();
        let scan = json_scan(&format!("{{{}}}", members.join(",")));
        assert!(scan.partial);
        assert!(scan.findings.iter().map(cost).sum::<usize>() <= WORKER_BUDGET);
        assert!(!scan.findings.is_empty() && scan.findings.iter().all(|f| f.value.expose().len() == 38));
    }

    fn lit(provider: &str, value: &str, context: SourceContext) -> LiteralHit {
        LiteralHit { provider: provider.to_owned(), value: SecretValue(value.to_owned()), confidence: Confidence::Firm, severity: Severity::High, context }
    }

    fn raw_scan(body: &str, kind: SourceKind) -> BodyScan {
        scan_captured(body.as_bytes(), "https://h.invalid/app.js", kind)
    }

    #[test]
    fn a_literal_hit_equal_to_a_raw_finding_raises_its_context_and_costs_nothing() {
        let t = tok(1);
        let scan = raw_scan(&format!("x('{t}');"), SourceKind::ExternalBundle);
        let before: usize = scan.findings.iter().map(cost).sum();
        let lits = LiteralScan { hits: vec![lit("github", &t, SourceContext::NamedValue)], scripts: 2, partial: false, incomplete: false };
        let merged = merge_literals(scan, Some(lits), "https://h.invalid/app.js", SourceKind::ExternalBundle);
        assert_eq!(merged.findings.len(), 1);
        assert_eq!(merged.findings[0].context, SourceContext::NamedValue);
        assert_eq!(merged.findings.iter().map(cost).sum::<usize>(), before);
        assert_eq!((merged.literal_scripts, merged.partial), (2, false));
    }

    #[test]
    fn a_literal_only_hit_becomes_a_finding_and_an_entropy_hit_inside_or_around_a_provider_value_is_dropped() {
        let (t, u) = (tok(1), tok(2));
        let scan = raw_scan("nothing here", SourceKind::InlineScript);
        let lits = LiteralScan {
            hits: vec![
                lit("github", &t, SourceContext::Literal),
                lit("entropy", &format!("Zq8Lm2-{t}-Yk7Pn3"), SourceContext::NamedValue),
                lit("entropy", &t[2..30], SourceContext::NamedValue),
                lit("entropy", HIGH, SourceContext::NamedValue),
            ],
            scripts: 1,
            partial: false,
            incomplete: false,
        };
        let merged = merge_literals(scan, Some(lits), "https://h.invalid/", SourceKind::InlineScript);
        let found: Vec<(&str, &str, SourceContext)> = merged.findings.iter().map(|f| (f.provider.as_str(), f.value.expose(), f.context)).collect();
        assert_eq!(found, [("github", t.as_str(), SourceContext::Literal), ("entropy", HIGH, SourceContext::NamedValue)]);
        assert!(merged.findings.iter().all(|f| f.url == "https://h.invalid/" && f.source_kind == SourceKind::InlineScript));
        let _ = u;
    }

    #[test]
    fn an_incomplete_harvest_reaches_the_body_scan_and_leaves_partial_alone() {
        let kind = SourceKind::ExternalBundle;
        let lits = LiteralScan { hits: vec![], scripts: 0, partial: false, incomplete: true };
        let merged = merge_literals(raw_scan("x", kind), Some(lits), "https://h.invalid/a", kind);
        assert!(merged.literal_incomplete && !merged.partial);
    }

    #[test]
    fn literals_are_discarded_for_json_and_config_bodies_and_a_missing_result_is_partial_for_scripts() {
        let lits = || LiteralScan { hits: vec![lit("github", &tok(1), SourceContext::Literal)], scripts: 1, partial: true, incomplete: true };
        for kind in [SourceKind::ApiJson, SourceKind::ConfigBody] {
            let merged = merge_literals(raw_scan("x", kind), Some(lits()), "https://h.invalid/a", kind);
            assert!(merged.findings.is_empty() && merged.literal_scripts == 0 && !merged.partial, "{kind:?}");
            assert!(!merge_literals(raw_scan("x", kind), None, "https://h.invalid/a", kind).partial);
        }
        for kind in [SourceKind::InlineScript, SourceKind::ExternalBundle] {
            assert!(merge_literals(raw_scan("x", kind), None, "https://h.invalid/a", kind).partial, "{kind:?}");
        }
    }

    #[test]
    fn literal_hits_share_the_body_budget() {
        let scan = raw_scan("x", SourceKind::ExternalBundle);
        let hits: Vec<LiteralHit> = (0..400).map(|n| lit("github", &tok(n), SourceContext::Literal)).collect();
        let merged = merge_literals(scan, Some(LiteralScan { hits, scripts: 1, partial: false, incomplete: false }), "https://h.invalid/app.js", SourceKind::ExternalBundle);
        assert!(merged.partial);
        assert!(merged.findings.iter().map(cost).sum::<usize>() <= WORKER_BUDGET && !merged.findings.is_empty());
    }

    fn bundle(n: u32) -> String {
        format!("var a = '{}'; var b = '{}';", tok(n), tok(n + 100))
    }

    #[test]
    fn a_reused_scan_equals_a_fresh_one_rebound_to_the_new_url() {
        let cache = ReuseCache::new();
        let body = bundle(1);
        let first = scan_reusing(&cache, body.as_bytes(), "https://h.invalid/a/vendor.js", SourceKind::ExternalBundle);
        assert_eq!(first.findings.len(), 2);
        assert_eq!(cache.entries(), 1);
        let reused = scan_reusing(&cache, body.as_bytes(), "https://h.invalid/b/vendor.js", SourceKind::ExternalBundle);
        let fresh = scan_captured(body.as_bytes(), "https://h.invalid/b/vendor.js", SourceKind::ExternalBundle);
        assert!(reused.findings == fresh.findings && reused.scanned && !reused.partial);
        assert_eq!(cache.entries(), 1, "a hit stores nothing");
        // other content, other entry; the same length and different bytes never hit
        let other = bundle(2);
        assert_eq!(other.len(), body.len());
        let scan = scan_reusing(&cache, other.as_bytes(), "https://h.invalid/c.js", SourceKind::ExternalBundle);
        assert!(scan.findings.iter().any(|f| f.value.expose() == tok(2)) && scan.findings.iter().all(|f| f.value.expose() != tok(1)));
        assert_eq!(cache.entries(), 2);
        // only bundles are reused
        scan_reusing(&cache, body.as_bytes(), "https://h.invalid/x.html", SourceKind::InlineScript);
        assert_eq!(cache.entries(), 2);
    }

    #[test]
    fn a_partial_scan_is_not_cached_and_the_cache_stays_within_its_budget() {
        let cache = ReuseCache::new();
        // a body whose findings overflow one body's budget is partial
        let many: String = (0..400).map(|n| format!("'{}';", tok(n))).collect();
        let scan = scan_reusing(&cache, many.as_bytes(), "https://h.invalid/many.js", SourceKind::ExternalBundle);
        assert!(scan.partial);
        assert_eq!(cache.entries(), 0);
        for n in 0..3000u32 {
            scan_reusing(&cache, bundle(n * 2 + 1000).as_bytes(), "https://h.invalid/b.js", SourceKind::ExternalBundle);
            assert!(cache.bytes() <= REUSE_BUDGET);
        }
        assert!(cache.entries() > 0 && cache.entries() < 3000, "a full cache inserts nothing");
    }

    #[test]
    fn a_hit_whose_rebound_cost_does_not_fit_is_scanned_again() {
        let cache = ReuseCache::new();
        let body = bundle(1);
        let short = "https://h.invalid/a.js";
        assert_eq!(scan_reusing(&cache, body.as_bytes(), short, SourceKind::ExternalBundle).findings.len(), 2);
        // a URL so long that two findings no longer fit one body's budget
        let long = format!("https://h.invalid/{}", "x".repeat(WORKER_BUDGET / 2));
        let scan = scan_reusing(&cache, body.as_bytes(), &long, SourceKind::ExternalBundle);
        let fresh = scan_captured(body.as_bytes(), &long, SourceKind::ExternalBundle);
        assert!(scan.findings == fresh.findings && scan.partial == fresh.partial);
        assert!(scan.partial && scan.findings.len() < 2);
    }

    #[test]
    fn a_partial_surface_withholds_a_location_with_a_random_run_but_a_complete_one_keeps_it() {
        let f = served(&tok(1), "https://h.invalid/a.js", SourceKind::ExternalBundle, SourceContext::Literal);
        let run = format!("https://h.invalid/{HIGH}.js");
        assert!(Secrets::new(std::slice::from_ref(&f), true).location(&f, &run));
        assert!(!Secrets::new(std::slice::from_ref(&f), true).location(&f, "https://h.invalid/bundles/vendor.js"));
        assert!(!Secrets::new(std::slice::from_ref(&f), false).location(&f, &run));
        // the primary location follows the same rule
        let mut at_run = f.clone();
        at_run.url = run;
        assert!(Secrets::new(std::slice::from_ref(&at_run), true).finding(&at_run));
    }
}
