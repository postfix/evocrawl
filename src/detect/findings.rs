//! Finding model and output serialization (OUT-03, OUT-04).
use serde::{Deserialize, Serialize};

use super::harness::{BodyEnd, HarnessError, HarnessResult};

/// Why a field was not tested: a gate refused the request, the answer was cut, or the request failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untested {
    OutOfScope,
    MethodDenied,
    DestructiveUrl,
    BudgetExhausted,
    /// The body is over the size limit.
    TooLarge,
    /// The transfer broke off.
    Broken,
    /// The client's time limit ended the transfer.
    TimedOut,
    /// The request failed before an answer came.
    Failed,
}

impl Untested {
    const ALL: [Untested; 8] = [
        Untested::OutOfScope,
        Untested::MethodDenied,
        Untested::DestructiveUrl,
        Untested::BudgetExhausted,
        Untested::TooLarge,
        Untested::Broken,
        Untested::TimedOut,
        Untested::Failed,
    ];

    fn label(self) -> &'static str {
        match self {
            Untested::OutOfScope => "out of scope",
            Untested::MethodDenied => "refused by the method gate",
            Untested::DestructiveUrl => "refused by the destructive-URL gate",
            Untested::BudgetExhausted => "over the budget",
            Untested::TooLarge => "body over the size limit",
            Untested::Broken => "body cut by a broken transfer",
            Untested::TimedOut => "body cut by the time limit",
            Untested::Failed => "request failed",
        }
    }

    fn of_refusal(e: &HarnessError) -> Option<Self> {
        match e {
            HarnessError::OutOfScope(_) => Some(Untested::OutOfScope),
            HarnessError::MethodDenied { .. } => Some(Untested::MethodDenied),
            HarnessError::DestructiveUrl(_) => Some(Untested::DestructiveUrl),
            HarnessError::BudgetExhausted => Some(Untested::BudgetExhausted),
            HarnessError::Request(_) => None,
        }
    }
}

/// What came back from one send, from the detector's point of view (see [`Skipped::judge`]).
#[derive(Debug)]
pub enum SendVerdict<'a> {
    /// Sent, and the body is whole: compare it.
    Judged(&'a HarnessResult),
    /// A gate refused the request: nothing was sent.
    Refused(Untested),
    /// An answer came, but its body is cut: it is empty, so it must not be read as "nothing there".
    Cut(Untested),
    /// The request failed.
    Failed(&'a anyhow::Error),
}

/// The fields a detector could not test, by reason. A detector that finds nothing reports the count,
/// so "nothing found" never hides a field that was not tested.
#[derive(Clone, Debug, Default)]
pub struct Skipped {
    counts: [usize; Untested::ALL.len()],
}

impl Skipped {
    fn add(&mut self, why: Untested) {
        self.counts[why as usize] += 1;
    }

    /// Judge the result of one send and record what was not judged: a refusal, a cut body or a
    /// failed request. A whole answer records nothing.
    pub fn judge<'a>(&mut self, sent: &'a Result<HarnessResult, HarnessError>) -> SendVerdict<'a> {
        match sent {
            Ok(r) => {
                let why = match r.end {
                    BodyEnd::Complete => return SendVerdict::Judged(r),
                    BodyEnd::TooLarge => Untested::TooLarge,
                    BodyEnd::Broken => Untested::Broken,
                    BodyEnd::TimedOut => Untested::TimedOut,
                };
                self.add(why);
                SendVerdict::Cut(why)
            }
            Err(e) => match Untested::of_refusal(e) {
                Some(why) => {
                    self.add(why);
                    SendVerdict::Refused(why)
                }
                None => {
                    self.add(Untested::Failed);
                    let HarnessError::Request(e) = e else { unreachable!("not a refusal") };
                    SendVerdict::Failed(e)
                }
            },
        }
    }

    /// Record a gate refusal for a caller that reads no body (status or header only). A request
    /// error is not recorded: it stays the caller's error.
    pub fn refusal(&mut self, e: &HarnessError) {
        if let Some(why) = Untested::of_refusal(e) {
            self.add(why);
        }
    }

    /// How many fields were not tested.
    pub fn total(&self) -> usize {
        self.counts.iter().sum()
    }

    /// The status of a family that found nothing: `quiet` when every field was tested; otherwise
    /// `PolicyBlocked` when `tested` is false and only the method and destructive-URL gates refused,
    /// and `Degraded` for the rest. `tested` says whether any field was tested.
    #[cfg(any(feature = "proto", feature = "inject"))]
    pub fn status(&self, tested: bool, quiet: crate::capability::CapabilityStatus) -> crate::capability::CapabilityStatus {
        use crate::capability::CapabilityStatus;
        let gate = self.counts[Untested::MethodDenied as usize] + self.counts[Untested::DestructiveUrl as usize];
        match self.total() {
            0 => quiet,
            n if !tested && gate == n => CapabilityStatus::PolicyBlocked,
            _ => CapabilityStatus::Degraded,
        }
    }

    /// `note`, followed by the count and the reasons when a field was not tested; `note` as it is
    /// when none was.
    pub fn annotate(&self, note: &str) -> String {
        let n = self.total();
        if n == 0 {
            return note.to_string();
        }
        let reasons: Vec<String> = Untested::ALL
            .iter()
            .filter(|w| self.counts[**w as usize] > 0)
            .map(|w| format!("{} {}", self.counts[*w as usize], w.label()))
            .collect();
        format!("{note} ({n} field{} not tested: {})", if n == 1 { "" } else { "s" }, reasons.join(", "))
    }
}

/// One random value per process, 4 base-36 characters wide (1,679,616 values). Every scan is one
/// process, so a value that carries it differs from the values of an earlier scan: data an earlier
/// scan stored on the target is never taken for the plant of this scan, and a unique-name rule of the
/// target never rejects a plant for being old. Two scans share a value once in 1.7 million pairs.
pub fn scan_nonce() -> u64 {
    static NONCE: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| rand::random::<u64>() % NONCE_RANGE);
    *NONCE
}

/// The 4 characters of this scan that every marker carries right after its prefix (for a message that
/// names the scan, such as the start line of `--allow-destructive`).
pub fn scan_tag() -> String {
    base36(scan_nonce(), 4)
}

/// The detectors whose writes carry the characters of the scan (`scan_tag`): `scan` names those
/// characters on stderr when one of them is selected. The table of tests/scan_marks.rs must agree.
pub const MARKING_DETECTORS: [&str; 10] = [
    "xss", "ssti", "cmdi", "host-injection", "mass-assignment", "workflow-bypass", "race-limit-overrun",
    "race-duplicate-resource", "enum-role", "grpcweb-mutate",
];

const NONCE_RANGE: u64 = 36 * 36 * 36 * 36;

/// `n` in base 36 (digits, then lower-case letters), left-padded with `0` to `width` characters.
fn base36(mut n: u64, width: usize) -> String {
    let mut digits = Vec::new();
    while n > 0 || digits.len() < width {
        digits.push(char::from_digit((n % 36) as u32, 36).unwrap());
        n /= 36;
    }
    digits.iter().rev().collect()
}

/// A marker for one probe: `prefix`, the 4 characters of `nonce`, then `counter` in base 36 with a
/// fixed width of three characters (so the whole marker is 7 characters longer than `prefix`). Letters,
/// digits and whatever `prefix` holds (callers use `e`, `evo` or end in `-`), so a strict field of the
/// target accepts it, and a short field does too.
///
/// No marker is the beginning of another. The 46,656 counters of the short form all have one width.
/// After them the marker has one `-` after the nonce and a counter of four characters, after those
/// 1,679,616 two `-` and five characters, and so on: the dashes tell the forms apart (the nonce has
/// none), and within one form the width is fixed, so no marker begins another.
pub fn scan_marker(prefix: &str, counter: usize, nonce: u64) -> String {
    let nonce = base36(nonce % NONCE_RANGE, 4);
    let mut rest = counter as u64;
    let mut dashes = 0;
    while rest >= 36u64.pow(3 + dashes as u32) {
        rest -= 36u64.pow(3 + dashes as u32);
        dashes += 1;
    }
    format!("{prefix}{nonce}{}{}", "-".repeat(dashes), base36(rest, 3 + dashes))
}

/// The first of `n` counters for the markers of one probe group, taken from ONE counter of the whole
/// process: two detectors never hand out the same marker.
pub fn next_marker_counters(n: usize) -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    NEXT.fetch_add(n, std::sync::atomic::Ordering::Relaxed)
}

/// Vulnerability severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

/// How confident the detector is in this finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Firm,
    Tentative,
}

/// A fully-redacted, human-reproducible snapshot of the injection request (OUT-04).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproducibleRequest {
    pub method: String,
    pub url: String,
    /// Headers with credential values replaced by `"REDACTED"`.
    pub headers: Vec<(String, String)>,
    /// `curl`-equivalent command with credentials REDACTED.
    pub curl: String,
    /// Request body if any (POST/PUT/PATCH), as sent: the values of form fields are shown. Only the
    /// headers of the identities and, with `secretscan`, reported credentials are redacted.
    pub body: Option<String>,
}

/// Header names that must be REDACTED in any outbound reproduction (case-insensitive match).
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "proxy-authorization",
    "www-authenticate",
];

fn is_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_HEADERS.iter().any(|s| lower == *s)
}

fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive(k) {
                (k.clone(), "REDACTED".to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

/// `text` as one POSIX-shell word. Single quotes keep everything as it is (`$(`, backticks, `;`, `&`,
/// newline); a single quote inside is written `'\''`. A control character other than newline and tab
/// (ESC, CR, DEL, the C1 range) would reach a terminal raw, so it is written as
/// `"$(printf '\ooo')"` (its UTF-8 bytes in octal) between two quoted parts: the shell reads the
/// same bytes. Limit: a NUL byte cannot be in a shell word and is dropped; other invisible or
/// direction-changing characters (U+202E) are shown as they are.
fn sh_quote(text: &str) -> String {
    let mut out = String::from("'");
    for c in text.chars() {
        match c {
            '\'' => out.push_str("'\\''"),
            '\0' => {}
            c if c.is_control() && c != '\n' && c != '\t' => {
                let mut buf = [0u8; 4];
                let octal: String = c.encode_utf8(&mut buf).bytes().map(|b| format!("\\{b:03o}")).collect();
                out.push_str(&format!("'\"$(printf '{octal}')\"'"));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// The `curl` line of a request. Every part is quoted for POSIX shells (the address, a header or a
/// body may hold text of the target), `--globoff` stops curl from reading `[1-3]` and `{a,b}` as
/// ranges, and `--data-raw` sends a body that starts with `@` as text instead of reading a file.
fn build_curl_cmd(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    // an ordinary method needs no quotes
    let method = if !method.is_empty() && method.bytes().all(|b| b.is_ascii_alphanumeric()) { method.to_owned() } else { sh_quote(method) };
    let mut parts = vec![format!("curl -X {method} --globoff {}", sh_quote(url))];
    for (k, v) in headers {
        parts.push(format!("-H {}", sh_quote(&format!("{k}: {v}"))));
    }
    if let Some(b) = body {
        parts.push(format!("--data-raw {}", sh_quote(b)));
    }
    parts.join(" ")
}

impl ReproducibleRequest {
    /// Build a `ReproducibleRequest`, redacting any sensitive header values before storing.
    /// The `headers` argument may carry real credential values; they are scrubbed here.
    pub fn build(
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Self {
        let redacted = redact_headers(&headers);
        let curl = build_curl_cmd(method, url, &redacted, body.as_deref());
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: redacted,
            curl,
            body,
        }
    }

    /// This request with the note, on its `curl` line, of the identity whose credential reproduces
    /// it: a shell comment, so the line still runs as it is. Control characters of the label are
    /// replaced (a newline would end the comment).
    pub fn with_identity_note(mut self, label: &str) -> Self {
        let label: String = label.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
        self.curl = format!("{} # reproduce with identity '{label}'", self.curl);
        self
    }

    /// Build from already-redacted headers (no re-scrub pass needed).
    pub fn from_redacted(
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Self {
        let curl = build_curl_cmd(method, url, &headers, body.as_deref());
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            curl,
            body,
        }
    }
}

/// A single vulnerability finding emitted by a detector (OUT-03).
#[cfg_attr(not(feature = "secretscan"), derive(Debug))]
#[derive(Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Detector-defined vulnerability kind (e.g. `"test-echo"`, `"xss"`, `"idor"`).
    pub kind: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// Optional CWE identifier.
    pub cwe: Option<u32>,
    /// The endpoint template this finding maps to (for grouping/reporting).
    pub endpoint: String,
    /// The injectable parameter name.
    pub param: String,
    /// The payload that triggered the finding.
    pub payload: String,
    /// Short evidence snippet (up to 200 chars of response body around the reflection/indicator).
    pub evidence: String,
    /// Fully redacted, reproducible request snapshot.
    pub request: ReproducibleRequest,
}

#[cfg(feature = "secretscan")]
impl std::fmt::Debug for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.kind.starts_with("secret:") || matches!(self.kind.as_str(), "secret-exposure" | "exposed-secret") {
            return f.write_str("Finding(<redacted>)");
        }
        f.debug_struct("Finding")
            .field("kind", &self.kind)
            .field("severity", &self.severity)
            .field("confidence", &self.confidence)
            .field("cwe", &self.cwe)
            .field("endpoint", &self.endpoint)
            .field("param", &self.param)
            .field("payload", &self.payload)
            .field("evidence", &self.evidence)
            .field("request", &self.request)
            .finish()
    }
}

#[cfg(test)]
mod scan_marker_tests {
    use super::*;

    /// The counters that fit the short form (three base-36 characters).
    const SHORT_COUNTERS: usize = 36 * 36 * 36;

    #[test]
    fn a_marker_keeps_its_prefix_and_differs_by_nonce_and_counter() {
        let a = scan_marker("evo", 1, 0x11);
        assert_eq!(a, "evo000h001", "nonce 0x11 = 17 = `000h`, counter 1 = `001`");
        assert_ne!(a, scan_marker("evo", 1, 0x12), "another nonce");
        assert_ne!(a, scan_marker("evo", 2, 0x11), "another counter");
        // the nonce has a fixed width: a counter that looks like part of it cannot give the same text
        assert_ne!(scan_marker("p", 36, 1), scan_marker("p", 0, 36));
    }

    /// The marker is short: 7 characters after the prefix for the first 46,656 counters (3 in base 36),
    /// so a field with a length limit of 10 takes `evo` plus the marker, and one of 8 takes `e` plus it.
    #[test]
    fn a_marker_is_short_and_has_one_width_for_46656_counters() {
        for c in (0..2000).chain(45_000..SHORT_COUNTERS) {
            assert_eq!(scan_marker("evo", c, 0xFFFF).len(), 10, "counter {c}");
            assert_eq!(scan_marker("e", c, 0xFFFF).len(), 8, "counter {c}");
        }
        assert_eq!(SHORT_COUNTERS, 46_656);
    }

    #[test]
    fn the_tag_is_the_four_characters_of_the_scan_in_every_marker() {
        let nonce = scan_nonce();
        let tag = scan_tag();
        assert_eq!(tag.len(), 4);
        for prefix in ["evo", "e", "zzz-evocrawl-A-"] {
            for counter in [0, 1, 1295, 1296, 46_655, 46_656, 2_000_000] {
                let marker = scan_marker(prefix, counter, nonce);
                assert_eq!(&marker[prefix.len()..prefix.len() + 4], tag, "{marker}");
            }
        }
    }

    /// A marker may be read back with `contains`: no marker is the beginning of another one, and no
    /// two are equal, for any two counters of one scan, also across the end of the 46,656 short
    /// counters and across the end of the next 1,679,616 (each longer form has a `-` after the tag,
    /// one more `-` per step, so no shorter marker is the beginning of it).
    #[test]
    fn no_marker_is_the_beginning_of_another() {
        let ends = [SHORT_COUNTERS, SHORT_COUNTERS + 36usize.pow(4)];
        let mut counters: Vec<usize> = (0..200).collect();
        for end in ends {
            counters.extend(end - 100..end + 100);
        }
        let all: Vec<String> = counters.iter().map(|&c| scan_marker("evo", c, 0x123456)).collect();
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert!(i == j || !b.starts_with(a.as_str()), "{a} (counter {}) begins {b} (counter {})", counters[i], counters[j]);
            }
        }
        assert_eq!(all.iter().collect::<std::collections::HashSet<_>>().len(), all.len(), "all different");
        assert!(scan_marker("evo", SHORT_COUNTERS, 1).contains("-"), "the longer form has its dash");
    }

    #[test]
    fn the_nonce_is_one_value_per_process() {
        assert_eq!(scan_nonce(), scan_nonce());
        assert!(scan_nonce() < NONCE_RANGE);
        assert_eq!(NONCE_RANGE, 36u64.pow(4));
    }

    #[test]
    fn counters_come_from_one_sequence() {
        let a = next_marker_counters(4);
        let b = next_marker_counters(4);
        assert!(b >= a + 4, "{a} {b}");
    }
}
