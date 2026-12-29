//! Provider corpus: signatures and structural validators (SECRET-03/04, SEC-22).
//!
//! A candidate is Firm only when its own validator passes. Classes with no structural evidence
//! (prefix-only) never reach Firm, and entropy never does either. Bodies are hostile, so every
//! search is a forward pass over the body: work stays proportional to the body size.

use crate::detect::findings::{Confidence, Severity};
use regex::bytes::{Regex, RegexSet};
use std::collections::VecDeque;
use std::sync::LazyLock;

/// One matched span of the scanned body, classified.
pub(crate) struct Candidate {
    pub start: usize,
    pub end: usize,
    pub provider: &'static str,
    pub confidence: Confidence,
    pub severity: Severity,
    /// The span is a token that can contain a weaker span (see `resolve_overlaps`). False for a
    /// service-account object, and for text that only looks like a key.
    token: bool,
}

pub(crate) struct Scan {
    pub candidates: Vec<Candidate>,
    /// A size cap stopped a search, so the body was not fully examined.
    pub partial: bool,
}

#[derive(Clone, Copy)]
enum Class {
    Github,
    Npm,
    Gitlab,
    Aws,
    Openai,
    Jwt,
    Google,
    Stripe,
    Slack,
    Twilio,
    Sendgrid,
    Azure,
    Anthropic,
}

/// A table-driven class: `pattern` finds candidates, `trail` is the class alphabet that must NOT
/// follow a fixed-length candidate, and `restart` is how far past a rejected or dropped candidate's
/// start the search resumes (`None` for open-ended classes, which resume after the match so a long
/// run is consumed once). OpenAI and JWT have their own scanners (`scan_openai`, `scan_jwt`).
struct Spec {
    class: Class,
    label: &'static str,
    pattern: &'static str,
    boundary: bool,
    trail: fn(u8) -> bool,
    restart: Option<usize>,
}

fn b62(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn b32(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'2'..=b'7')
}

fn b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn azure_alphabet(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'~' | b'.' | b'-')
}

fn never(_: u8) -> bool {
    false
}

const SPECS: &[Spec] = &[
    Spec { class: Class::Github, label: "github", pattern: r"gh[pousr]_[0-9A-Za-z]{36}", boundary: false, trail: b62, restart: Some(4) },
    Spec { class: Class::Npm, label: "npm", pattern: r"npm_[0-9A-Za-z]{36}", boundary: false, trail: b62, restart: Some(4) },
    Spec { class: Class::Gitlab, label: "gitlab", pattern: r"glpat-[A-Za-z0-9_-]{20,}(?:\.[0-9a-z]{2}\.[0-9a-z]{9}|\.[0-9a-z]{9})?", boundary: false, trail: b62, restart: None },
    Spec { class: Class::Aws, label: "aws", pattern: r"A[KS]IA[A-Z2-7]{16}", boundary: true, trail: b32, restart: Some(4) },
    Spec { class: Class::Openai, label: "openai", pattern: r"sk-[A-Za-z0-9_-]*T3BlbkFJ[A-Za-z0-9_-]*", boundary: false, trail: never, restart: None },
    Spec { class: Class::Jwt, label: "jwt", pattern: r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", boundary: true, trail: never, restart: None },
    // Prefix-only classes: no structural evidence exists, so none of them can be Firm.
    Spec { class: Class::Google, label: "google", pattern: r"AIza[0-9A-Za-z_-]{35}", boundary: false, trail: b64url, restart: Some(4) },
    Spec { class: Class::Stripe, label: "stripe", pattern: r"[srp]k_(?:live|test|prod)_[A-Za-z0-9]{10,99}", boundary: false, trail: b62, restart: Some(3) },
    Spec { class: Class::Slack, label: "slack", pattern: r"xox[abprs](?:-[A-Za-z0-9]+){2,}|xapp-[0-9](?:-[A-Za-z0-9]+){3}", boundary: false, trail: never, restart: None },
    Spec { class: Class::Twilio, label: "twilio", pattern: r"SK[0-9a-fA-F]{32}", boundary: true, trail: hex, restart: Some(2) },
    Spec { class: Class::Sendgrid, label: "sendgrid", pattern: r"SG\.[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_-]{1,64}", boundary: false, trail: b64url, restart: Some(3) },
    Spec { class: Class::Azure, label: "azure", pattern: r"[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}", boundary: true, trail: azure_alphabet, restart: Some(1) },
    Spec { class: Class::Anthropic, label: "anthropic", pattern: r"sk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{80,}", boundary: false, trail: never, restart: None },
];

/// The provider labels of the coverage table, in the order of the provider table of the design: the
/// `SPECS` labels, plus `gcp` and `private-key`, which have their own scanners.
pub(crate) const PROVIDER_LABELS: [&str; 15] = [
    "github", "npm", "gitlab", "aws", "gcp", "openai", "private-key", "jwt", "google", "stripe", "slack", "twilio", "sendgrid", "azure",
    "anthropic",
];

/// The two extra signatures that are not table rows, in `SET` after the table.
const GCP_MARKER: &str = r#""type"[ \t\r\n]*:[ \t\r\n]*"service_account""#;
const PEM_BEGIN: &str = r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----";
const PEM_END: &str = r"-----END ((?:[A-Z0-9]+ )*)PRIVATE KEY-----";
/// Largest object or PEM block examined; a bigger one stops the search and sets the partial flag.
const SPAN_CAP: usize = 64 * 1024;
/// Most candidates one provider's scanner collects in one `scan` call. The candidate vector, its sort
/// buffer and the later admission work stay bounded whatever the body holds; the budget admits only
/// a few hundred findings anyway (`WORKER_BUDGET` is 32 KiB). A scanner that reaches it stops
/// collecting and the scan reports partial.
pub(crate) const MAX_CANDIDATES_PER_PROVIDER: usize = 4096;

static REGEXES: LazyLock<Vec<Regex>> =
    LazyLock::new(|| SPECS.iter().map(|s| Regex::new(s.pattern).expect("provider pattern")).collect());
/// One pass over the body selects which classes can match at all.
static SET: LazyLock<RegexSet> =
    LazyLock::new(|| RegexSet::new(SPECS.iter().map(|s| s.pattern).chain([GCP_MARKER, PEM_BEGIN])).expect("provider set"));

const B62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// `value` in `alphabet`, zero-padded on the left to `width` digits.
fn to_base(mut value: u64, alphabet: &[u8], width: usize) -> Vec<u8> {
    let radix = alphabet.len() as u64;
    let mut digits = Vec::new();
    while value > 0 {
        digits.push(alphabet[(value % radix) as usize]);
        value /= radix;
    }
    while digits.len() < width {
        digits.push(alphabet[0]);
    }
    digits.reverse();
    digits
}

/// GitHub and npm: the last 6 characters are the base62 CRC32 of the 30 before them.
fn checksum_ok(token: &[u8]) -> bool {
    let body = &token[4..];
    body.len() == 36 && to_base(u64::from(crc32(&body[..30])), B62, 6) == body[30..]
}

/// `glpat-<payload>.<version>.<length><crc>` or the older `glpat-<payload>.<length><crc>`: payload
/// 27..=300 characters, `<length>` its size in 2 base36 digits, `<crc>` the CRC32 of everything
/// before it in 7 base36 digits. A token without a suffix has no checksum to check.
fn gitlab_ok(token: &[u8]) -> bool {
    let Some(dot) = token.iter().position(|&b| b == b'.') else { return false };
    let payload = &token[6..dot];
    let mut parts = token[dot + 1..].split(|&b| b == b'.');
    let (first, second) = (parts.next(), parts.next());
    let tail = match (first, second) {
        (Some(version), Some(tail)) if version.len() == 2 => tail,
        (Some(tail), None) => tail,
        _ => return false,
    };
    const B36: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    tail.len() == 9
        && (27..=300).contains(&payload.len())
        && to_base(payload.len() as u64, B36, 2) == tail[..2]
        && to_base(u64::from(crc32(&token[..token.len() - 7])), B36, 7) == tail[2..]
}

/// The 10 leading base32 characters carry 50 bits: the top 48 hold the account id behind a set
/// top bit (`(bits & 0x7fffffffff80) >> 7`), which must be a plausible 12-digit account.
fn aws_account_ok(token: &[u8]) -> bool {
    let mut bits = 0u64;
    for &c in &token[4..14] {
        let digit = if c.is_ascii_uppercase() { c - b'A' } else { c - b'2' + 26 };
        bits = (bits << 5) | u64::from(digit);
    }
    let bits = bits >> 2;
    bits >> 47 == 1 && (bits & 0x7fff_ffff_ff80) >> 7 <= 999_999_999_999
}

/// The strict OpenAI forms, anchored at the end of a run: the legacy key, or a project, service
/// account or admin key with 58 or 74 characters on each side of the infix.
static OPENAI_STRICT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
        r"|sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{58}|[A-Za-z0-9_-]{74})T3BlbkFJ(?:[A-Za-z0-9_-]{58}|[A-Za-z0-9_-]{74}))$",
    ))
    .expect("openai pattern")
});
/// The longest strict OpenAI key (`sk-svcacct-` + 74 + infix + 74).
const OPENAI_STRICT_MAX: usize = 167;
const OPENAI_INFIX: &[u8] = b"T3BlbkFJ";

/// Standard base64 needs exact padding; URL-safe base64 (JWT segments) may omit it. `None` on any
/// character outside the alphabet.
fn b64_decode(input: &[u8], url_safe: bool) -> Option<Vec<u8>> {
    if !url_safe && !input.len().is_multiple_of(4) {
        return None;
    }
    let input = input.strip_suffix(b"==").or_else(|| input.strip_suffix(b"=")).unwrap_or(input);
    if input.len() % 4 == 1 {
        return None;
    }
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(input.len() / 4 * 3 + 3), 0u32, 0u32);
    for &c in input {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// A JWT header must decode to a JSON object with a non-empty string `alg`. Only `alg` is
/// deserialized: other members are skipped without being stored, so a hostile header costs time
/// proportional to its size and no memory beyond the decoded bytes. The text is checked as UTF-8
/// first because serde_json does not validate the members it skips.
fn jwt_ok(header: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Header {
        alg: String,
    }
    b64_decode(header, true)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| serde_json::from_str::<Header>(&text).ok())
        .is_some_and(|header| !header.alg.is_empty())
}

/// One DER SEQUENCE whose header length covers the remaining bytes exactly and whose first element
/// is an INTEGER or a SEQUENCE (PKCS#1, SEC1 and PKCS#8 start with an INTEGER, encrypted PKCS#8
/// with a SEQUENCE).
fn der_sequence_covers(data: &[u8]) -> bool {
    let (Some(&0x30), Some(&first)) = (data.first(), data.get(1)) else { return false };
    let (content, len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        let Some(len_bytes) = data.get(2..2 + count).filter(|_| (1..=4).contains(&count)) else { return false };
        (2 + count, len_bytes.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b)))
    };
    data.len() == content + len && matches!(data.get(content), Some(0x02 | 0x30))
}

static PEM_BEGIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PEM_BEGIN).expect("pem begin"));
static PEM_END_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PEM_END).expect("pem end"));
/// 40 base64 characters in a row: the start of key material.
static KEY_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{40}").expect("key run"));
/// How far after the `BEGIN` line a key-like run may start for the block to count as a key.
const KEY_RUN_WINDOW: usize = 256;

/// `text` without whitespace and without the escapes `\n` and `\r`: what a PEM body looks like once
/// its line breaks are removed.
fn without_line_breaks(text: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let mut bytes = text.iter().copied().peekable();
    std::iter::from_fn(move || {
        loop {
            match bytes.next()? {
                b'\\' if matches!(bytes.peek(), Some(b'n' | b'r')) => {
                    bytes.next();
                }
                b if b.is_ascii_whitespace() => {}
                b => return Some(b),
            }
        }
    })
}

/// The first PEM block in `text`: both labels agree and the body is one DER SEQUENCE, or an
/// OpenSSH key (magic under the `OPENSSH` label). Line breaks may be real or the escapes `\n`/`\r`.
fn pem_ok(text: &[u8]) -> bool {
    let Some(begin) = PEM_BEGIN_RE.captures(text) else { return false };
    let (header, label) = (begin.get(0).unwrap(), begin.get(1).unwrap().as_bytes());
    let rest = &text[header.end()..];
    let Some(end) = PEM_END_RE.captures(rest) else { return false };
    if end.get(1).unwrap().as_bytes() != label {
        return false;
    }
    let clean: Vec<u8> = without_line_breaks(&rest[..end.get(0).unwrap().start()]).collect();
    b64_decode(&clean, false)
        .is_some_and(|d| der_sequence_covers(&d) || (label == b"OPENSSH " && d.starts_with(b"openssh-key-v1\0")))
}

/// Pair each `END` line with the nearest `BEGIN` line before it (and after the previous pair), so
/// the work is one forward pass whatever the number of unterminated `BEGIN` lines. A pair is a
/// candidate only when the text between the lines is clean base64 (a key whose line breaks are
/// removed), or a 40-character base64 run starts shortly after the `BEGIN` line (a key assembled by
/// string concatenation, an array join or entities). A header and a footer in unrelated constants
/// are neither, so they are dropped before the size cap and never set the partial flag. A block over
/// the cap that passes the same test would have been reported, so it sets the flag.
fn scan_pem(body: &[u8], out: &mut Vec<Candidate>, partial: &mut bool) {
    let mut begins = PEM_BEGIN_RE.find_iter(body).map(|m| (m.start(), m.end())).peekable();
    let (mut floor, mut nearest) = (0, None);
    for end in PEM_END_RE.find_iter(body) {
        while let Some(&(start, header_end)) = begins.peek() {
            if header_end > end.start() {
                break;
            }
            if start >= floor {
                nearest = Some((start, header_end));
            }
            begins.next();
        }
        let Some((start, text)) = nearest.take() else { continue };
        floor = end.end();
        let between = &body[text..end.start()];
        let key_run = KEY_RUN.is_match(&between[..between.len().min(KEY_RUN_WINDOW + 40)]);
        // reading stops at the first byte that is not base64, so an oversized block costs no copy
        let mut clean = without_line_breaks(between).peekable();
        let clean_base64 =
            clean.peek().is_some() && clean.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
        if !clean_base64 && !key_run {
            continue;
        }
        if end.end() - start > SPAN_CAP {
            *partial = true;
        } else if has_room(out, 1, partial) {
            let firm = pem_ok(&body[start..end.end()]);
            out.push(candidate(start, end.end(), "private-key", firm, Severity::High, clean_base64));
        } else {
            return;
        }
    }
}

/// Whether `out` (one scanner's candidates) can take `more` more; when it cannot, the partial flag is
/// set and the scanner stops collecting.
fn has_room(out: &[Candidate], more: usize, partial: &mut bool) -> bool {
    let room = out.len() + more <= MAX_CANDIDATES_PER_PROVIDER;
    *partial |= !room;
    room
}

fn candidate(start: usize, end: usize, provider: &'static str, firm: bool, severity: Severity, token: bool) -> Candidate {
    let confidence = if firm { Confidence::Firm } else { Confidence::Tentative };
    Candidate { start, end, provider, confidence, severity, token }
}

/// The first byte of a non-empty `"private_key"` string member: the match ends on it. One byte, not
/// one character, so that a string starting with a non-ASCII character still has a start that is a
/// character boundary (`m.end() - 1`).
static KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""private_key"[ \t\r\n]*:[ \t\r\n]*"(?-u:[^"])"#).expect("gcp key"));
/// Not a provider: the span of a service-account object's own `private_key` string, which
/// `resolve_overlaps` uses to find the one `private-key` block that belongs to the object.
const OWN_KEY: &str = "";

/// The end of the string literal whose text starts at `start`: its first unescaped quote.
fn string_end(text: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < text.len() && text[i] != b'"' {
        i += 1 + usize::from(text[i] == b'\\');
    }
    i.min(text.len())
}

/// The string literal whose text starts at `start`, decoded: its bytes, for each the raw offset just
/// past the text that produced it, and the raw end of the string. A line written with JSON escapes
/// (`\u0020`) is invisible in the raw text.
fn decode_string(body: &[u8], start: usize) -> (Vec<u8>, Vec<usize>, usize) {
    let end = string_end(body, start);
    let (mut text, mut raw_end) = (Vec::new(), Vec::new());
    let mut i = start;
    while i < end {
        let (bytes, next): (Vec<u8>, usize) = match (body[i], body.get(i + 1)) {
            (b'\\', Some(&c)) if c != b'u' => {
                let plain = match c {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 8,
                    b'f' => 12,
                    c => c,
                };
                (vec![plain], i + 2)
            }
            (b'\\', Some(_)) => match unicode_escape(&body[i..end]) {
                Some((c, len)) => (c.to_string().into_bytes(), i + len),
                None => (vec![b'?'], i + 2),
            },
            (b, _) => (vec![b], i + 1),
        };
        raw_end.extend(std::iter::repeat_n(next.min(end), bytes.len()));
        text.extend(bytes);
        i = next;
    }
    (text, raw_end, end)
}

/// Where the object's own key ends in `body`: the raw end of the first `END` line of the DECODED
/// `private_key` string, or the end of the string when it has none. The raw text alone would find
/// the `END` line of a later key.
fn own_key_end(text: &[u8], raw_end: &[usize], end: usize) -> usize {
    PEM_END_RE.find(text).map_or(end, |m| raw_end[m.end() - 1])
}

/// The character of a `\uXXXX` escape at the start of `text` (with its low surrogate when it is a
/// high one) and the length of the escape text.
fn unicode_escape(text: &[u8]) -> Option<(char, usize)> {
    let unit = |at: usize| -> Option<u32> {
        let digits = text.get(at..at + 6).filter(|d| d.starts_with(b"\\u"))?;
        u32::from_str_radix(std::str::from_utf8(&digits[2..]).ok()?, 16).ok()
    };
    let high = unit(0)?;
    match unit(6).filter(|low| (0xD800..0xDC00).contains(&high) && (0xDC00..0xE000).contains(low)) {
        Some(low) => char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)).map(|c| (c, 12)),
        None => Some((char::from_u32(high).unwrap_or('\u{fffd}'), 6)),
    }
}

/// The key text of a finding's value: every `private_key` string of a `gcp` object (it can enclose
/// another object), or the whole value of a `private-key` block; nothing for another provider. The
/// rest of a service-account object (Google's public certificate and OAuth URLs) is not key text.
pub(crate) fn key_texts<'v>(provider: &str, value: &'v str) -> Vec<&'v str> {
    match provider {
        "gcp" => KEY
            .find_iter(value.as_bytes())
            .filter_map(|m| value.get(m.end() - 1..string_end(value.as_bytes(), m.end() - 1)))
            .collect(),
        "private-key" => vec![value],
        _ => Vec::new(),
    }
}

/// An object under construction in `scan_gcp`.
#[derive(Default)]
struct OpenObject {
    start: usize,
    /// The `"type": "service_account"` marker is a member of this object.
    marked: bool,
    /// Where the string of its non-empty `"private_key"` member starts; 0 when it has none.
    key: usize,
    /// A nested object was already examined, so this one is not parsed again.
    encloses_examined: bool,
}

/// Service-account objects, found in one forward pass with a brace stack: a marker and a non-empty
/// `"private_key"` member flag the innermost open object, and the closing brace reports it. Braces
/// inside strings are ignored by keeping one stack per quote parity: a stray quote earlier in the
/// script flips the parity of everything after it, and a marker's own quote tells which stack holds
/// the real objects. An object that encloses an examined one is reported Tentative without being
/// parsed, so no byte is parsed twice. Each stack is bounded; an object dropped at the bound may have
/// held both members in any order, so every drop sets the partial flag.
fn scan_gcp(body: &[u8], out: &mut Vec<Candidate>, partial: &mut bool) {
    static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(GCP_MARKER).expect("gcp marker"));
    let mut markers = MARKER.find_iter(body).map(|m| m.start()).peekable();
    let mut keys = KEY.find_iter(body).map(|m| (m.start(), m.end() - 1)).peekable();
    let mut stacks: [VecDeque<OpenObject>; 2] = Default::default();
    let (mut side, mut i) = (0, 0);
    while i < body.len() {
        match body[i] {
            b'\\' => i += 1,
            b'"' => {
                // matches that start inside a skipped escape are not real quotes
                while markers.next_if(|&at| at < i).is_some() {}
                while keys.next_if(|&(at, _)| at < i).is_some() {}
                let (marker, key) = (markers.next_if_eq(&i).is_some(), keys.next_if(|&(at, _)| at == i));
                if let Some(open) = stacks[side].back_mut() {
                    open.marked |= marker;
                    open.key = key.map_or(open.key, |(_, text)| text);
                }
                side ^= 1;
            }
            b'{' => {
                stacks[side].push_back(OpenObject { start: i, ..Default::default() });
                if stacks[side].len() > SPAN_CAP {
                    stacks[side].pop_front();
                    *partial = true;
                }
            }
            b'}' => {
                if let Some(open) = stacks[side].pop_back() {
                    let mut examined = open.encloses_examined;
                    if open.marked && open.key > 0 {
                        if i + 1 - open.start > SPAN_CAP {
                            *partial = true;
                        } else if !has_room(out, 2, partial) {
                            return;
                        } else {
                            // the raw own string must be the key the parser returns: a duplicate member
                            // (`"private\u005fkey"`) makes the parser take another key, which this one then is not
                            let (key, raw_end, end) = decode_string(body, open.key);
                            let firm = !open.encloses_examined
                                && service_account_key(&body[open.start..=i]).is_some_and(|parsed| parsed.as_bytes() == key.as_slice());
                            out.push(candidate(open.start, i + 1, "gcp", firm, Severity::High, false));
                            // the own key ends at the first END line of its string: a block after it is another key
                            let own_end = own_key_end(&key, &raw_end, end);
                            out.push(candidate(open.key, own_end, OWN_KEY, firm, Severity::High, false));
                            examined = true;
                        }
                    }
                    if let Some(parent) = stacks[side].back_mut() {
                        parent.encloses_examined |= examined;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// The Firm conditions of a service-account object: it parses, `client_email` and `private_key_id`
/// are non-empty strings, and the `private_key` passes the `private-key` rule. Returns that key.
fn service_account_key(object: &[u8]) -> Option<String> {
    let json = serde_json::from_slice::<serde_json::Value>(object).ok()?;
    let text = |key: &str| json.get(key).and_then(|v| v.as_str()).filter(|v| !v.is_empty());
    (text("type") == Some("service_account") && text("client_email").is_some() && text("private_key_id").is_some())
        .then(|| text("private_key").filter(|key| pem_ok(key.as_bytes())))
        .flatten()
        .map(str::to_owned)
}

/// `(firm, severity)`, or `None` to drop the candidate.
fn classify(class: Class, token: &[u8]) -> Option<(bool, Severity)> {
    Some(match class {
        Class::Github | Class::Npm => (checksum_ok(token), Severity::High),
        Class::Gitlab => (gitlab_ok(token), Severity::High),
        // The documented placeholder form, and a body of one repeated character, are not issued IDs.
        Class::Aws if token.ends_with(b"EXAMPLE") || token[4..].iter().all(|&b| b == token[4]) => return None,
        Class::Aws => (aws_account_ok(token), Severity::High),
        // classified by their own scanners
        Class::Openai | Class::Jwt => return None,
        // `SG.` + two segments, 66 characters in total after the prefix.
        Class::Sendgrid if token.len() != 69 => return None,
        // Documented test and publishable keys are less sensitive than live secret keys.
        Class::Stripe if token.starts_with(b"pk_") || token.windows(6).any(|w| w == b"_test_") => (false, Severity::Low),
        Class::Google | Class::Stripe | Class::Slack | Class::Twilio | Class::Sendgrid | Class::Azure | Class::Anthropic => {
            (false, Severity::High)
        }
    })
}

/// The text before `start` must not continue an identifier: a non-alphanumeric byte, the start of
/// the body, or an escape that does not encode a letter or digit (`\n`, `\u0022`, `\x22`, `%22`).
fn boundary_ok(body: &[u8], start: usize) -> bool {
    let before = &body[..start];
    // `digits` hexadecimal digits after `mark` that encode a character other than a letter or digit
    let hex_escape = |mark: &[u8], digits: usize| {
        let Some(at) = before.len().checked_sub(digits) else { return false };
        let digits = &before[at..];
        before[..at].ends_with(mark)
            && digits.iter().all(u8::is_ascii_hexdigit)
            && std::str::from_utf8(digits)
                .ok()
                .and_then(|text| u32::from_str_radix(text, 16).ok())
                .is_some_and(|code| !char::from_u32(code).is_some_and(|c| c.is_ascii_alphanumeric()))
    };
    before.last().is_none_or(|b| !b.is_ascii_alphanumeric())
        || matches!(before, [.., b'\\', b'n' | b'r' | b't' | b'b' | b'f' | b'v' | b'0'])
        || hex_escape(b"\\u", 4)
        || hex_escape(b"\\x", 2)
        || hex_escape(b"%", 2)
}

fn scan_spec(spec: &Spec, re: &Regex, body: &[u8], out: &mut Vec<Candidate>, partial: &mut bool) {
    let mut pos = 0;
    while pos <= body.len() {
        let Some(m) = re.find_at(body, pos) else { break };
        let (start, mut end) = (m.start(), m.end());
        let glued = |end: usize| body.get(end).is_some_and(|&next| (spec.trail)(next));
        // A GitLab token followed by more letters has no routable suffix: it is the part before the
        // first dot (`.authenticated`, `.startswith(`).
        if matches!(spec.class, Class::Gitlab)
            && glued(end)
            && let Some(dot) = m.as_bytes().iter().position(|&b| b == b'.')
        {
            end = start + dot;
        }
        let found = if (!spec.boundary || boundary_ok(body, start)) && !glued(end) {
            classify(spec.class, &body[start..end])
        } else {
            None
        };
        if let Some((firm, severity)) = found {
            if !has_room(out, 1, partial) {
                return;
            }
            out.push(candidate(start, end, spec.label, firm, severity, true));
        }
        pos = match (found, spec.restart) {
            (None, Some(skip)) => start + skip,
            _ => end.max(start + 1),
        };
    }
}

/// OpenAI keys: each run of `sk-` token characters holding the infix is read once. A strict form
/// ending the run (tested on its last `OPENAI_STRICT_MAX` bytes) is Firm; anything before it that
/// still holds the infix is a Tentative span, and a run with no strict form is one Tentative span.
fn scan_openai(re: &Regex, body: &[u8], out: &mut Vec<Candidate>, partial: &mut bool) {
    for run in re.find_iter(body) {
        let tail = run.end() - run.len().min(OPENAI_STRICT_MAX);
        let strict = OPENAI_STRICT.find(&body[tail..run.end()]).map(|m| tail + m.start());
        let start = strict.unwrap_or(run.start());
        if !has_room(out, 2, partial) {
            return;
        }
        let before_has_infix = body[run.start()..start].windows(OPENAI_INFIX.len()).any(|w| w == OPENAI_INFIX);
        if before_has_infix {
            out.push(candidate(run.start(), start, "openai", false, Severity::High, true));
        }
        out.push(candidate(start, run.end(), "openai", strict.is_some(), Severity::High, true));
    }
}

/// JWTs. A shape match may start inside a longer first segment (`xeyJ-eyJ…`), so the first and the
/// last `eyJ` that passes the boundary check are both tried, the last first (it is the shortest
/// header). A Firm token is reported and the search resumes after it. Otherwise a Tentative token
/// is reported from the first candidate start, unless that lies inside the previous Tentative one,
/// and the search resumes just after the first dot: each segment is read at most three times.
fn scan_jwt(re: &Regex, body: &[u8], out: &mut Vec<Candidate>, partial: &mut bool) {
    let (mut pos, mut shape_end) = (0, 0);
    while let Some(m) = re.find_at(body, pos) {
        let dot = m.start() + m.as_bytes().iter().position(|&b| b == b'.').expect("shape has a dot");
        let mut starts = (m.start()..dot - 2).filter(|&i| body[i..].starts_with(b"eyJ") && boundary_ok(body, i));
        let first = starts.next();
        let last = starts.next_back().or(first);
        if !has_room(out, 1, partial) {
            return;
        }
        if let Some(start) = last.into_iter().chain(first).find(|&start| jwt_ok(&body[start..dot])) {
            out.push(candidate(start, m.end(), "jwt", true, Severity::Medium, true));
            pos = m.end();
        } else {
            if let Some(start) = first.filter(|&start| start >= shape_end) {
                out.push(candidate(start, m.end(), "jwt", false, Severity::Medium, true));
                shape_end = m.end();
            }
            pos = dot + 1;
        }
    }
}

/// Drop a candidate another one makes redundant. A Firm candidate is never hidden, except the
/// private key of a Firm service-account object; a Tentative one is hidden when it lies fully
/// inside another token; a service-account object hides only its own private key, that is, the
/// first `private-key` block that ends inside the object's `private_key` string, and a Tentative
/// object does not hide a Firm key. The string is a marker candidate (`OWN_KEY`) that is removed
/// here. Sorted by start, then longest, then the marker, then Firm first, so a container and a
/// marker are seen before what they contain. Running ends make it one pass. Body order.
fn resolve_overlaps(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_by_key(|c| (c.start, std::cmp::Reverse(c.end), c.provider != OWN_KEY, c.confidence != Confidence::Firm));
    // the end of the own key string not used up yet (0 when none), and whether its object is Firm
    let (mut token_end, mut key_end, mut key_firm) = (0, 0, false);
    candidates.retain(|c| {
        let firm = c.confidence == Confidence::Firm;
        let hidden = match c.provider {
            "gcp" => false,
            OWN_KEY => true,
            "private-key" if c.end <= key_end => {
                key_end = 0;
                !firm || key_firm
            }
            "private-key" => false,
            _ => !firm && c.end <= token_end,
        };
        if c.token {
            token_end = token_end.max(c.end);
        }
        if c.provider == OWN_KEY {
            (key_end, key_firm) = (c.end, firm);
        }
        !hidden
    });
    candidates
}

pub(crate) fn scan(body: &[u8]) -> Scan {
    let matched = SET.matches(body);
    let (mut candidates, mut partial) = (Vec::new(), false);
    // each provider's scanner collects into its own vector, so the cap is per provider
    let mut collect = |run: &dyn Fn(&mut Vec<Candidate>, &mut bool)| {
        let mut own = Vec::new();
        run(&mut own, &mut partial);
        candidates.append(&mut own);
    };
    for (index, spec) in SPECS.iter().enumerate() {
        if matched.matched(index) {
            collect(&|out, partial| match spec.class {
                Class::Openai => scan_openai(&REGEXES[index], body, out, partial),
                Class::Jwt => scan_jwt(&REGEXES[index], body, out, partial),
                _ => scan_spec(spec, &REGEXES[index], body, out, partial),
            });
        }
    }
    if matched.matched(SPECS.len()) {
        collect(&|out, partial| scan_gcp(body, out, partial));
    }
    if matched.matched(SPECS.len() + 1) {
        collect(&|out, partial| scan_pem(body, out, partial));
    }
    Scan { candidates: resolve_overlaps(candidates), partial }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cap_that_stops_a_search_sets_the_partial_flag() {
        let big = "a".repeat(SPAN_CAP + 10);
        let object = format!(r#"{{"type": "service_account", "private_key": "{big}"}}"#);
        let scan = scan(object.as_bytes());
        assert!(scan.partial && scan.candidates.is_empty());
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{big}\n-----END PRIVATE KEY-----");
        let scan = scan_pem_only(pem.as_bytes());
        assert!(scan.partial && scan.candidates.is_empty());
        // a block under the cap does not set it
        let small = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        let scan = scan_pem_only(small.as_bytes());
        assert!(!scan.partial && scan.candidates.len() == 1);
    }

    #[test]
    fn a_scanner_stops_at_the_candidate_cap_and_sets_the_partial_flag() {
        // a minimal JWT shape every 8 bytes: far more Tentative candidates than the cap
        let dense = "eyJ.a.b,".repeat(MAX_CANDIDATES_PER_PROVIDER * 3);
        let capped = scan(dense.as_bytes());
        assert_eq!(capped.candidates.len(), MAX_CANDIDATES_PER_PROVIDER, "one scanner's candidates stop at the cap");
        assert!(capped.partial);
        // a body under the cap is not cut short
        let few = "eyJ.a.b,".repeat(10);
        let whole = scan(few.as_bytes());
        assert_eq!(whole.candidates.len(), 10);
        assert!(!whole.partial);
    }

    #[test]
    fn every_kind_of_scanner_obeys_the_candidate_cap() {
        let units = [
            r#"{"type":"service_account","private_key":"x"}"#.to_owned(),
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned(),
            format!("ghp_{} ", "a".repeat(36)),
        ];
        for unit in units {
            let found = scan(unit.repeat(MAX_CANDIDATES_PER_PROVIDER * 2).as_bytes());
            assert!(found.partial && !found.candidates.is_empty() && found.candidates.len() <= MAX_CANDIDATES_PER_PROVIDER, "{unit}");
        }
    }

    #[test]
    fn the_coverage_labels_are_every_provider_exactly_once() {
        let mut expected: Vec<&str> = SPECS.iter().map(|s| s.label).chain(["gcp", "private-key"]).collect();
        let mut labels = PROVIDER_LABELS.to_vec();
        expected.sort_unstable();
        labels.sort_unstable();
        assert_eq!(labels, expected);
    }

    fn scan_pem_only(body: &[u8]) -> Scan {
        let mut candidates = Vec::new();
        let mut partial = false;
        scan_pem(body, &mut candidates, &mut partial);
        Scan { candidates, partial }
    }

    #[test]
    fn crc32_matches_the_check_value() {
        // python3 -I -c 'import zlib;print(hex(zlib.crc32(b"123456789")))' -> 0xcbf43926
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn base64_rejects_stray_bytes_and_requires_exact_padding() {
        assert_eq!(b64_decode(b"MAMCAQA=", false).unwrap(), [0x30, 3, 2, 1, 0]);
        // standard base64 needs exact padding; URL-safe (JWT) base64 does not
        assert!(b64_decode(b"MAMCAQA", false).is_none());
        assert_eq!(b64_decode(b"MAMCAQA", true).unwrap(), [0x30, 3, 2, 1, 0]);
        assert!(b64_decode(b"MAM*AQA=", false).is_none());
        assert!(b64_decode(b"M", false).is_none());
        assert!(b64_decode(b"a-_b", false).is_none() && b64_decode(b"a-_b", true).is_some());
    }
}
