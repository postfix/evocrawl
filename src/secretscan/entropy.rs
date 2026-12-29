//! The entropy heuristic (SECRET-05) for unknown, custom secrets. A string is examined only when the
//! name it is assigned to says it is a credential (`name_class`); `verdict` then drops every benign
//! shape, placeholder and low-entropy value, in a fixed order, and names the first reason that applies.

use regex::Regex;
use std::sync::LazyLock;

/// What the name a string is assigned to says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameClass {
    /// A credential term and no excluded term: the value is examined.
    Named,
    /// A credential term together with an identifier-like term (`csrfToken`, `tokenId`): never examined.
    Excluded,
    /// No credential term.
    Other,
}

/// Why a value is not a candidate. The variants are in the order the rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    NotNamed,
    ExcludedName,
    Length,
    Placeholder,
    Shape(Shape),
    Charset,
    Floor,
}

/// Benign shapes that look random and are not credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    Uuid,
    ObjectId,
    Ulid,
    Hex32or40,
    GitSha256,
    Sri,
    AssetHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Candidate,
    Excluded(Reason),
}

static CREDENTIAL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(api[_-]?key|secret|token|passwd|password|auth|credential)").expect("static regex"));
static EXCLUDED_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(csrf|xsrf|nonce|integrity|hash|etag|uuid|request)").expect("static regex"));

/// Classify the name (object key, variable, property) that a string is assigned to.
pub(crate) fn name_class(name: &str) -> NameClass {
    if !CREDENTIAL_NAME.is_match(name) {
        NameClass::Other
    } else if EXCLUDED_NAME.is_match(name) || name.len() >= 2 && name.as_bytes()[name.len() - 2..].eq_ignore_ascii_case(b"id") {
        NameClass::Excluded
    } else {
        NameClass::Named
    }
}

/// The lengths, in bytes, that a value of the entropy rule can have.
const MIN_VALUE: usize = 16;
const MAX_VALUE: usize = 256;

const PLACEHOLDERS: [&str; 4] = ["example", "changeme", "dummy", "your-api-key-here"];

/// Hex digits of one case only (digits alone count as both).
fn single_case_hex(v: &[u8]) -> bool {
    v.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || v.iter().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

fn lower_hex(v: &[u8]) -> bool {
    v.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The benign shape of `value`, if it has one.
fn shape(value: &str) -> Option<Shape> {
    let v = value.as_bytes();
    let dashes = [8, 13, 18, 23];
    if v.len() == 36 && v.iter().enumerate().all(|(i, b)| if dashes.contains(&i) { *b == b'-' } else { b.is_ascii_hexdigit() }) {
        return Some(Shape::Uuid);
    }
    if v.len() == 24 && v.iter().all(u8::is_ascii_hexdigit) {
        return Some(Shape::ObjectId);
    }
    if v.len() == 26
        && matches!(v[0], b'0'..=b'7')
        && v.iter().all(|b| b.is_ascii_alphanumeric() && !matches!(b.to_ascii_uppercase(), b'I' | b'L' | b'O' | b'U'))
    {
        return Some(Shape::Ulid);
    }
    if matches!(v.len(), 32 | 40) && single_case_hex(v) {
        return Some(Shape::Hex32or40);
    }
    if v.len() == 64 && lower_hex(v) {
        return Some(Shape::GitSha256);
    }
    if ["sha256-", "sha384-", "sha512-"].iter().any(|p| {
        value.strip_prefix(p).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
    }) {
        return Some(Shape::Sri);
    }
    if (16..=20).contains(&v.len()) && lower_hex(v) {
        return Some(Shape::AssetHash);
    }
    None
}

/// Shannon entropy of `bytes` in bits per byte.
pub(crate) fn shannon(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let n = bytes.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// The first rule that excludes `value`, assigned to a name of class `class`; `Candidate` when none does.
pub(crate) fn verdict(class: NameClass, value: &str) -> Verdict {
    use Verdict::Excluded;
    match class {
        NameClass::Other => return Excluded(Reason::NotNamed),
        NameClass::Excluded => return Excluded(Reason::ExcludedName),
        NameClass::Named => {}
    }
    if !(MIN_VALUE..=MAX_VALUE).contains(&value.len()) {
        return Excluded(Reason::Length);
    }
    let lower = value.to_ascii_lowercase();
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) || value.starts_with('<') && value.ends_with('>') {
        return Excluded(Reason::Placeholder);
    }
    if let Some(shape) = shape(value) {
        return Excluded(Reason::Shape(shape));
    }
    let bytes = value.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'=' | b'-')) {
        return Excluded(Reason::Charset);
    }
    let floor = if bytes.iter().all(u8::is_ascii_hexdigit) { 3.0 } else { 4.5 };
    if shannon(bytes) < floor {
        return Excluded(Reason::Floor);
    }
    Verdict::Candidate
}

/// The entropy a run of base64 or hex characters needs to look random: the floor of its charset.
fn passes_floor(run: &[u8]) -> bool {
    run.len() >= MIN_VALUE && shannon(run) >= if run.iter().all(u8::is_ascii_hexdigit) { 3.0 } else { 4.5 }
}

/// Whether a part of `run` that begins and ends at its ends or next to a `-`, `_`, `=` or `/` passes
/// its floor: a random value joined to low-entropy text is one. Only parts as long as a value can be
/// are read, so the time is at most `MAX_VALUE` steps for each byte of `run`.
fn holds_random_part(run: &[u8]) -> bool {
    let separator = |b: u8| matches!(b, b'-' | b'_' | b'=' | b'/');
    let boundary = |i: usize| i == 0 || i == run.len() || separator(run[i - 1]) || separator(run[i]);
    let weight = |count: u32| if count == 0 { 0.0 } else { f64::from(count) * f64::from(count).log2() };
    (0..run.len()).filter(|&start| boundary(start)).any(|start| {
        // H = log2 n - (sum of c log2 c) / n, kept up to date as the part grows
        let (mut counts, mut sum, mut hex) = ([0u32; 256], 0.0, true);
        run[start..].iter().take(MAX_VALUE).enumerate().any(|(at, &byte)| {
            let count = &mut counts[usize::from(byte)];
            sum += weight(*count + 1) - weight(*count);
            *count += 1;
            hex &= byte.is_ascii_hexdigit();
            let len = at + 1;
            len >= MIN_VALUE
                && boundary(start + len)
                // the running sum rounds: it only selects the parts that are then measured exactly
                && (len as f64).log2() - sum / len as f64 >= if hex { 3.0 - 1e-9 } else { 4.5 - 1e-9 }
                && passes_floor(&run[start..start + len])
        })
    })
}

/// Whether `text` holds a run of 16 or more base64 or hex characters that, as a whole or in a part
/// between separators, passes its charset floor: what an entropy finding that was dropped could look
/// like. A partial surface withholds such a location, since the entropy heuristic has no marker to
/// look for.
pub(crate) fn holds_random_run(text: &str) -> bool {
    // runs without `/` (a path segment, a hex id) and with it (standard base64)
    [false, true].into_iter().any(|slash| {
        let is_run = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'_' | b'=' | b'-') || slash && *b == b'/';
        text.as_bytes().split(|b| !is_run(b)).any(|run| passes_floor(run) || holds_random_part(run))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 32 distinct base64 characters: 5.0 bits per byte, no benign shape.
    const HIGH: &str = "Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja";

    fn excluded(name: &str, value: &str) -> Verdict {
        verdict(name_class(name), value)
    }

    #[test]
    fn a_named_high_entropy_value_is_a_candidate() {
        assert_eq!(name_class("apiToken"), NameClass::Named);
        assert_eq!(excluded("apiToken", HIGH), Verdict::Candidate);
        // 48 hex characters, each digit three times: 4.0 bits, above the hex floor
        assert_eq!(excluded("secret", &"9f3a7c1e5b2d8046".repeat(3)), Verdict::Candidate);
    }

    #[test]
    fn a_name_without_a_credential_term_is_not_named() {
        for name in ["title", "color", "csrf", "uuid", ""] {
            assert_eq!(name_class(name), NameClass::Other, "{name}");
        }
        assert_eq!(excluded("title", HIGH), Verdict::Excluded(Reason::NotNamed));
    }

    #[test]
    fn each_excluded_name_term_stops_the_value_and_its_positive_control_passes() {
        for name in ["csrfToken", "xsrf_token", "nonceSecret", "integrityToken", "hashSecret", "etagToken", "uuidToken", "requestToken", "tokenId", "tokenID"] {
            assert_eq!(name_class(name), NameClass::Excluded, "{name}");
            assert_eq!(excluded(name, HIGH), Verdict::Excluded(Reason::ExcludedName), "{name}");
        }
        assert_eq!(excluded("apiToken", HIGH), Verdict::Candidate);
        // the credential terms in any case and with separators
        for name in ["API_KEY", "api-key", "apikey", "clientSecret", "PASSWD", "password", "authHeader", "credentials"] {
            assert_eq!(name_class(name), NameClass::Named, "{name}");
        }
    }

    #[test]
    fn length_outside_16_to_256_bytes_is_excluded() {
        assert_eq!(excluded("token", &HIGH[..15]), Verdict::Excluded(Reason::Length));
        // 16 bytes pass the length rule (they can never reach the base64 floor of a 16-symbol string)
        assert_eq!(excluded("token", &HIGH[..16]), Verdict::Excluded(Reason::Floor));
        let long = HIGH.repeat(8);
        assert_eq!(long.len(), 256);
        assert_eq!(excluded("token", &long), Verdict::Candidate);
        assert_eq!(excluded("token", &format!("{long}a")), Verdict::Excluded(Reason::Length));
    }

    #[test]
    fn each_placeholder_term_is_excluded() {
        for value in ["Zq8Lm2Vx9Rt4EXAMPLEKey", "Zq8Lm2Vx9Rt4Changeme1", "Zq8Lm2Vx9Rt4DuMmY7777", "Zq8Lm2-YOUR-API-KEY-HERE-x9", "<Zq8Lm2Vx9Rt4Yk7Pn3Wd6>"] {
            assert_eq!(excluded("token", value), Verdict::Excluded(Reason::Placeholder), "{value}");
        }
    }

    #[test]
    fn each_benign_shape_is_excluded() {
        let shape = |value: &str| excluded("token", value);
        for (value, expected) in [
            ("123e4567-e89b-12d3-a456-426614174000", Shape::Uuid),
            ("123E4567-E89B-42D3-A456-426614174000", Shape::Uuid),
            ("507f1f77bcf86cd799439011", Shape::ObjectId),
            ("01ARZ3NDEKTSV4RRFFQ69G5FAV", Shape::Ulid),
            ("9f3a7c1e5b2d80469f3a7c1e5b2d8046", Shape::Hex32or40),
            ("9F3A7C1E5B2D80469F3A7C1E5B2D8046", Shape::Hex32or40),
            ("9f3a7c1e5b2d80469f3a7c1e5b2d80469f3a7c1e", Shape::Hex32or40),
            ("9f3a7c1e5b2d80469f3a7c1e5b2d80469f3a7c1e5b2d80469f3a7c1e5b2d8046", Shape::GitSha256),
            ("sha256-Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja=", Shape::Sri),
            ("sha384-Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja=", Shape::Sri),
            ("sha512-Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja=", Shape::Sri),
            ("9f3a7c1e5b2d8046", Shape::AssetHash),
            ("9f3a7c1e5b2d80469f3a", Shape::AssetHash),
        ] {
            assert_eq!(shape(value), Verdict::Excluded(Reason::Shape(expected)), "{value}");
        }
        // near misses are not shapes: a ULID that starts with 8, mixed-case 32 hex, uppercase 64 hex
        assert_ne!(shape("81ARZ3NDEKTSV4RRFFQ69G5FAV"), Verdict::Excluded(Reason::Shape(Shape::Ulid)));
        assert_ne!(shape("9f3a7c1e5b2d80469F3A7C1E5B2D8046"), Verdict::Excluded(Reason::Shape(Shape::Hex32or40)));
        assert_ne!(shape(&"9F3A7C1E5B2D8046".repeat(4)), Verdict::Excluded(Reason::Shape(Shape::GitSha256)));
    }

    #[test]
    fn a_value_outside_the_base64_alphabet_is_excluded() {
        assert_eq!(excluded("token", "Zq8Lm2Vx9Rt4Yk7Pn3 Wd6Hs1Bc5Fg0Ja"), Verdict::Excluded(Reason::Charset));
        assert_eq!(excluded("token", "Zq8Lm2Vx9Rt4Yk7Pn3.Wd6Hs1Bc5Fg0Ja"), Verdict::Excluded(Reason::Charset));
    }

    #[test]
    fn a_value_below_its_entropy_floor_is_excluded() {
        assert_eq!(excluded("token", "xyzxyzxyzxyzxyzxyzxyzxyz"), Verdict::Excluded(Reason::Floor));
        assert_eq!(excluded("token", &"a".repeat(48)), Verdict::Excluded(Reason::Floor));
        // hex with 2 bits (4 symbols) is under 3.0 even though a base64 string of that entropy is too
        assert_eq!(excluded("token", &"0123".repeat(12)), Verdict::Excluded(Reason::Floor));
        // 16 symbols over 48 characters is 4.0 bits: above the hex floor, below the base64 floor
        assert_eq!(excluded("token", &"9f3a7c1e5b2d8046".repeat(3)), Verdict::Candidate);
        assert_eq!(excluded("token", &"Zq8Lm2Vx9Rt4Yk7P".repeat(3)), Verdict::Excluded(Reason::Floor));
    }

    #[test]
    fn the_first_reason_that_applies_wins() {
        // not named beats everything; an excluded name beats a short value
        assert_eq!(excluded("title", "a"), Verdict::Excluded(Reason::NotNamed));
        assert_eq!(excluded("csrfToken", "a"), Verdict::Excluded(Reason::ExcludedName));
        // a placeholder that is also too short is a length failure; a uuid with `example` is a placeholder
        assert_eq!(excluded("token", "example"), Verdict::Excluded(Reason::Length));
        assert_eq!(excluded("token", "123e4567-e89b-12d3-a456-example0000"), Verdict::Excluded(Reason::Placeholder));
    }

    #[test]
    fn shannon_matches_hand_computed_vectors() {
        let close = |a: f64, b: f64| (a - b).abs() < 1e-9;
        assert!(close(shannon(b""), 0.0));
        assert!(close(shannon(b"aaaa"), 0.0));
        assert!(close(shannon(b"aabb"), 1.0));
        assert!(close(shannon(b"abcd"), 2.0));
        // two a and one b: -(2/3 log2 2/3 + 1/3 log2 1/3) = log2 3 - 2/3
        assert!(close(shannon(b"aab"), 3f64.log2() - 2.0 / 3.0));
    }

    #[test]
    fn a_random_run_in_a_location_is_found_and_a_slug_is_not() {
        assert!(holds_random_run(&format!("https://h.invalid/x/{HIGH}.js")));
        assert!(holds_random_run(&format!("https://h.invalid/{}", "9f3a7c1e5b2d8046".repeat(2))));
        assert!(!holds_random_run("https://h.invalid/bundles/0001/vendor-chunk-with-a-rather-long-file-name.js"));
        assert!(!holds_random_run("https://h.invalid/aaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(!holds_random_run("https://h.invalid/Zq8Lm2Vx9Rt4"));
    }

    #[test]
    fn a_random_value_joined_to_low_entropy_text_is_still_found() {
        let low = "a".repeat(64);
        // plain, with its own separators (base64url), standard base64, hex, and padded
        let own_separators = ["Zq8Lm2Vx9Rt4", "Yk7Pn3Wd6", "Hs1Bc5Fg0Ja"].join("-");
        let slashed = ["Zq8Lm2Vx9Rt4", "Yk7Pn3Wd6+Hs1Bc5Fg0Ja"].join("/");
        let hex = "9f3a7c1e5b2d8046".repeat(2);
        let padded = format!("{HIGH}==");
        for value in [HIGH, &own_separators, &slashed, &hex, &padded, &format!("_{HIGH}-")] {
            for sep in ['-', '_', '='] {
                for text in [format!("{low}{sep}{value}"), format!("{value}{sep}{low}"), format!("{low}{sep}{value}{sep}{low}")] {
                    assert!(holds_random_run(&format!("https://h.invalid/x/{text}")), "joined by {sep}");
                }
            }
        }
        // a value of the greatest length an entropy finding can have, between many separators
        let long = ["Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja"; 8].join("");
        assert_eq!(long.len(), 256);
        assert!(holds_random_run(&format!("{}{long}{}", "a-".repeat(4000), "-a".repeat(4000))));
    }

    #[test]
    fn ordinary_long_slugs_and_paths_are_not_taken_for_random_values() {
        for path in [
            "/bundles/0001/vendor-chunk-with-a-rather-long-file-name.js",
            "/blog/2026-12-28/how-to-configure-your-account-settings-and-billing-preferences",
            "/assets/js/user_profile_page=account-overview_tab=security-and-sessions.min.js",
            "/docs/getting-started/installation-and-configuration_of_the_command-line-interface",
            "/static/media/background-image-homepage-hero-section-large_2x.png",
        ] {
            assert!(!holds_random_run(&format!("https://h.invalid{path}")), "{path}");
        }
        assert!(!holds_random_run(&"a-".repeat(4000)));
    }
}
