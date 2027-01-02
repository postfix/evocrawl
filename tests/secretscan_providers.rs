//! Phase `providers` (secret-exposure-detection): the provider corpus, its structural validators,
//! and confidence/severity reaching every report format.
//!
//! Every token is assembled at run time from parts, so no complete provider-shaped token is stored
//! in the repository. Expected checksums are constants computed OUTSIDE Rust (command recorded next
//! to each) or published vectors; none is computed with the code under test. Assertion messages
//! never print credential-bearing output.
#![cfg(feature = "secretscan")]

mod common;

use evocrawl::detect::findings::{Confidence, Severity};
use evocrawl::secretscan::{scan_body, SecretFinding, SourceKind};

fn scan(body: &str) -> Vec<SecretFinding> {
    scan_body(body, "https://fixture.invalid/app.js", SourceKind::InlineScript)
}

/// Scan `token` embedded in script-like text; exactly one finding is expected.
fn one(token: &str) -> SecretFinding {
    let mut found = scan(&format!("var k = \"{token}\";"));
    assert_eq!(found.len(), 1, "expected exactly one finding, got {}", found.len());
    found.remove(0)
}

fn firm(token: &str, provider: &str, severity: Severity) {
    let f = one(token);
    assert_eq!(f.provider, provider);
    assert_eq!(f.value.expose(), token, "value was altered");
    assert_eq!(f.confidence, Confidence::Firm, "{provider} should be Firm");
    assert_eq!(f.severity, severity);
}

fn tentative(token: &str, provider: &str, severity: Severity) {
    let f = one(token);
    assert_eq!(f.provider, provider);
    assert_eq!(f.value.expose(), token);
    assert_eq!(f.confidence, Confidence::Tentative, "{provider} must not be Firm");
    assert_eq!(f.severity, severity);
}

// ---- GitHub / npm: CRC32 over the first 30 characters, base62, last 6 ----------------------
// Published vector (github.blog token-format post): body zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ -> 0mLq17.
const GH_BODY: &str = "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ";
const GH_CRC: &str = "0mLq17";
// python3 -I -c 'import zlib;print(zlib.crc32(b"aB3dE5gH7jK9mN1pQ3sT5vW7yZ0123"))' then base62
// (0-9A-Za-z, zero padded to 6) -> 1TZuT3
const NPM_BODY: &str = "aB3dE5gH7jK9mN1pQ3sT5vW7yZ0123";
const NPM_CRC: &str = "1TZuT3";

fn gh(kind: char) -> String {
    format!("gh{kind}_{GH_BODY}{GH_CRC}")
}
fn npm() -> String {
    format!("{}_{NPM_BODY}{NPM_CRC}", "npm")
}

#[test]
fn github_checksum_is_firm_for_every_prefix() {
    for kind in ['p', 'o', 'u', 's', 'r'] {
        firm(&gh(kind), "github", Severity::High);
    }
}

#[test]
fn github_and_npm_one_character_corruption_is_tentative() {
    tentative(&gh('p').replace(GH_CRC, "0mLq18"), "github", Severity::High);
    tentative(&gh('p').replace(GH_BODY, "zQWBuTSOoRi4A9spHcVY5ncnsDkxkK"), "github", Severity::High);
    firm(&npm(), "npm", Severity::High);
    tentative(&npm().replace(NPM_CRC, "1TZuT4"), "npm", Severity::High);
}

#[test]
fn tracer_era_surface_loads_as_tentative_high() {
    let finding: SecretFinding = serde_json::from_value(serde_json::json!({
        "provider": "github", "source_kind": "inline_script",
        "url": "https://fixture.invalid/", "value": "x"
    }))
    .unwrap();
    assert_eq!(finding.confidence, Confidence::Tentative);
    assert_eq!(finding.severity, Severity::High);
    let round = serde_json::to_value(&finding).unwrap();
    assert_eq!(round["confidence"], "tentative");
    assert_eq!(round["severity"], "high");
}

// ---- GitLab: glpat-<payload>[.<version>].<length><crc>, base36, CRC32 over everything before -----
// python3 -I -c: pre="glpat-"+P+".02."+base36(len(P),2) ; crc=base36(zlib.crc32(pre),7), P below
// versioned -> 0ix2xxd ; old form pre="glpat-"+P+"."+base36(len(P),2) -> 0o6moi3 ; len 28 -> "0s"
const GL_PAYLOAD: &str = "abcdefghijklmnopqrstuvwxyzAB";

fn gl_versioned() -> String {
    format!("{}{GL_PAYLOAD}.02.0s0ix2xxd", "glpat-")
}
fn gl_old() -> String {
    format!("{}{GL_PAYLOAD}.0s0o6moi3", "glpat-")
}

#[test]
fn gitlab_both_suffix_forms_are_firm_and_corruption_is_tentative() {
    firm(&gl_versioned(), "gitlab", Severity::High);
    firm(&gl_old(), "gitlab", Severity::High);
    tentative(&gl_versioned().replace("0ix2xxd", "0ix2xxe"), "gitlab", Severity::High);
    tentative(&gl_old().replace("0o6moi3", "0o6moi4"), "gitlab", Severity::High);
    // The legacy suffix-less token has no checksum: prefix-only, never Firm.
    tentative(&format!("{}{}", "glpat-", "abcdefghij0123456789"), "gitlab", Severity::High);
}

// ---- AWS: base32 body, top bit set, embedded account id <= 999999999999 ------------------------
// Documented mask example: ASIAQNZGKIQY56JQ7WML embeds account 029608264753.
fn aws(body: &str) -> String {
    format!("{}{}", "ASIA", body)
}

#[test]
fn aws_account_structure_decides_firm() {
    firm(&aws("QNZGKIQY56JQ7WML"), "aws", Severity::High);
    firm(&format!("{}{}", "AKIA", "QNZGKIQY56JQ7WML"), "aws", Severity::High);
    // top bit clear ('A' = 00000)
    tentative(&aws("ANZGKIQY56JQ7WML"), "aws", Severity::High);
    // top bit set but account id 1099511627775 > 999999999999
    tentative(&aws("7777777777AAAAAA"), "aws", Severity::High);
}

#[test]
fn aws_documented_placeholder_is_dropped() {
    assert!(scan(&format!("k = {}{}", "AKIAIOSFODNN7", "EXAMPLE")).is_empty());
}

// ---- private key / GCP service account -----------------------------------------------------------
/// Test-side standard base64 (checked against `python3 -I -c 'import base64;print(base64.b64encode(bytes([0x30,3,2,1,0])))'` = MAMCAQA=).
fn b64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
        for _ in chunk.len() + 1..4 {
            out.push('=');
        }
    }
    out
}

/// Synthetic DER: SEQUENCE { INTEGER 0, OCTET STRING of 200 zero bytes } (long-form inner length).
fn der() -> Vec<u8> {
    let mut inner = vec![0x02, 0x01, 0x00, 0x04, 0x81, 200];
    inner.extend([0u8; 200]);
    let mut out = vec![0x30, 0x81, inner.len() as u8];
    out.extend(inner);
    out
}

fn pem(label: &str, end_label: &str, data: &[u8], newline: &str) -> String {
    let text = b64(data);
    let lines: Vec<&str> = text.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!(
        "-----BEGIN {label}PRIVATE KEY-----{newline}{}{newline}-----END {end_label}PRIVATE KEY-----",
        lines.join(newline)
    )
}

#[test]
fn private_key_der_firm_with_real_and_escaped_line_breaks() {
    for newline in ["\n", "\r\n", "\\n", "\\r\\n"] {
        for label in ["", "RSA ", "EC ", "ENCRYPTED "] {
            firm(&pem(label, label, &der(), newline), "private-key", Severity::High);
        }
    }
}

#[test]
fn private_key_corruption_and_label_mismatch_are_tentative() {
    let mut bad_tag = der();
    bad_tag[0] = 0x31;
    let mut trailing = der();
    trailing.push(0);
    let mut short = der();
    short.pop();
    for data in [bad_tag, trailing, short] {
        tentative(&pem("RSA ", "RSA ", &data, "\\n"), "private-key", Severity::High);
    }
    tentative(&pem("RSA ", "EC ", &der(), "\\n"), "private-key", Severity::High);
    tentative(&pem("", "", b"not der at all", "\\n"), "private-key", Severity::High);
}

#[test]
fn openssh_key_needs_its_magic_under_its_label() {
    let mut data = b"openssh-key-v1\0".to_vec();
    data.extend([0u8; 12]);
    firm(&pem("OPENSSH ", "OPENSSH ", &data, "\\n"), "private-key", Severity::High);
    tentative(&pem("RSA ", "RSA ", &data, "\\n"), "private-key", Severity::High);
    tentative(&pem("OPENSSH ", "OPENSSH ", b"openssh-key-v2\0xxxx", "\\n"), "private-key", Severity::High);
}

fn service_account(key_id: &str, key: &str) -> String {
    serde_json::json!({
        "type": "service_account", "project_id": "synthetic", "private_key_id": key_id,
        "private_key": key, "client_email": "svc@synthetic.invalid"
    })
    .to_string()
}

#[test]
fn service_account_object_is_one_finding_and_hides_its_key() {
    let key = pem("", "", &der(), "\n");
    let object = service_account("abc123", &key);
    let found = scan(&format!("<script>var cfg = {object};</script>"));
    assert_eq!(found.len(), 1, "the key inside the object must not be reported separately");
    assert_eq!(found[0].provider, "gcp");
    assert_eq!(found[0].value.expose(), object);
    assert_eq!((found[0].confidence, found[0].severity), (Confidence::Firm, Severity::High));
}

#[test]
fn service_account_firm_conditions_each_matter() {
    let good = pem("", "", &der(), "\n");
    let mut bad = der();
    bad[0] = 0x31;
    // (object, whether its own private key is Firm). A Tentative object does not hide a Firm key,
    // so such a key is reported next to it; a key that is itself Tentative stays hidden.
    let cases = [
        (service_account("", &good), true),
        (service_account("abc123", &pem("", "", &bad, "\n")), false),
        (
            serde_json::json!({"type":"service_account","private_key_id":"a","private_key":good})
                .to_string(), // no client_email
            true,
        ),
    ];
    for (object, key_is_firm) in cases {
        let found = scan(&format!("var cfg = {object};"));
        let kinds: Vec<_> = found.iter().map(|f| (f.provider.as_str(), f.confidence)).collect();
        let expected: Vec<_> = [("gcp", Confidence::Tentative)]
            .into_iter()
            .chain(key_is_firm.then_some(("private-key", Confidence::Firm)))
            .collect();
        assert_eq!(kinds, expected);
    }
}

#[test]
fn service_account_without_private_key_is_dropped() {
    for object in [
        serde_json::json!({"type":"service_account","client_email":"a@b.c"}),
        serde_json::json!({"type":"service_account","private_key":"","client_email":"a@b.c"}),
    ] {
        assert!(scan(&format!("var cfg = {object};")).is_empty());
    }
}

// ---- OpenAI --------------------------------------------------------------------------------------
const INFIX: &str = "T3BlbkFJ";

fn openai(prefix: &str, left: usize, right: usize) -> String {
    format!("{prefix}{}{INFIX}{}", "a1B2".repeat(30)[..left].to_owned(), "c3D4".repeat(30)[..right].to_owned())
}

#[test]
fn openai_forms_are_firm_only_at_the_documented_lengths() {
    firm(&openai("sk-", 20, 20), "openai", Severity::High);
    for prefix in ["sk-proj-", "sk-svcacct-", "sk-admin-"] {
        for (l, r) in [(58, 58), (74, 74), (58, 74), (74, 58)] {
            firm(&openai(prefix, l, r), "openai", Severity::High);
        }
    }
    tentative(&openai("sk-", 21, 20), "openai", Severity::High);
    tentative(&openai("sk-", 20, 21), "openai", Severity::High);
    tentative(&openai("sk-proj-", 57, 58), "openai", Severity::High);
    tentative(&openai("sk-proj-", 58, 60), "openai", Severity::High);
    tentative(&openai("sk-other-", 58, 58), "openai", Severity::High);
}

// ---- JWT -------------------------------------------------------------------------------------------
// python3 -I -c 'import base64;print(base64.urlsafe_b64encode(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}"))'
const JWT_HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
// and for b'{"typ":"JWT"}' (no alg): eyJ0eXAiOiJKV1QifQ ; a one-character corruption of JWT_HEADER
// that no longer decodes to JSON (found with a python3 -I search): eyJabGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
const JWT_BODY: &str = "eyJzdWIiOiIxMjM0NTY3ODkwIn0";

#[test]
fn jwt_needs_a_json_header_with_alg_and_is_medium() {
    let sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    firm(&format!("{JWT_HEADER}.{JWT_BODY}.{sig}"), "jwt", Severity::Medium);
    tentative(&format!("{}.{JWT_BODY}.{sig}", JWT_HEADER.replacen("hbGc", "abGc", 1)), "jwt", Severity::Medium);
    tentative(&format!("eyJ0eXAiOiJKV1QifQ.{JWT_BODY}.{sig}"), "jwt", Severity::Medium);
    // alg present but empty
    tentative(&format!("eyJhbGciOiIifQ.{JWT_BODY}.{sig}"), "jwt", Severity::Medium);
}

// ---- prefix-only classes: never Firm ---------------------------------------------------------------
fn fill(seed: &str, len: usize) -> String {
    seed.chars().cycle().take(len).collect()
}

/// `(provider, severity, token)` for every prefix-only class, assembled from parts.
fn prefix_only() -> Vec<(&'static str, Severity, String)> {
    let hex = fill("0123456789abcdefABCDEF", 32);
    vec![
        ("google", Severity::High, format!("{}{}", "AIza", fill("Sy-_aB0cD1eF2gH3", 35))),
        ("stripe", Severity::High, format!("{}{}", "sk_live_", fill("aB3dE5gH7j", 24))),
        ("stripe", Severity::High, format!("{}{}", "rk_live_", fill("aB3dE5gH7j", 24))),
        ("stripe", Severity::High, format!("{}{}", "sk_prod_", fill("aB3dE5gH7j", 24))),
        ("stripe", Severity::Low, format!("{}{}", "sk_test_", fill("aB3dE5gH7j", 24))),
        ("stripe", Severity::Low, format!("{}{}", "rk_test_", fill("aB3dE5gH7j", 24))),
        ("stripe", Severity::Low, format!("{}{}", "pk_live_", fill("aB3dE5gH7j", 24))),
        ("stripe", Severity::Low, format!("{}{}", "pk_test_", fill("aB3dE5gH7j", 24))),
        ("slack", Severity::High, format!("{}{}", "xoxb-", "1234567890-0987654321-AbCdEfGhIjKlMnOp")),
        ("slack", Severity::High, format!("{}{}", "xoxp-", "1-2-3-abcdef")),
        ("slack", Severity::High, format!("{}{}", "xapp-", "1-A0B1C2D3E4-1234567890123-abcdef0123456789")),
        ("twilio", Severity::High, format!("{}{hex}", "SK")),
        ("sendgrid", Severity::High, format!("{}{}.{}", "SG.", fill("aB3-dE5_gH", 22), fill("zY9-xW8_vU", 43))),
        ("azure", Severity::High, format!("{}{}", "abc8Q~", fill("aB3_dE5~gH.", 34))),
        ("anthropic", Severity::High, format!("{}{}", "sk-ant-api03-", fill("aB3-dE5_gH", 80))),
        ("anthropic", Severity::High, format!("{}{}", "sk-ant-admin01-", fill("aB3-dE5_gH", 95))),
    ]
}

#[test]
fn prefix_only_classes_are_tentative_with_documented_severity() {
    for (provider, severity, token) in prefix_only() {
        tentative(&token, provider, severity);
    }
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n
    }
    fn pick(&mut self, len: usize, set: &[char]) -> String {
        (0..len).map(|_| set[self.next(set.len())]).collect()
    }
}

#[test]
fn no_prefix_only_class_is_ever_firm() {
    // Deterministic pseudo-random bodies over each class alphabet (LCG, fixed seed).
    let mut rng = Lcg(0x2545_f491_4f6c_dd1d);
    let alnum: Vec<char> = ('a'..='z').chain('A'..='Z').chain('0'..='9').collect();
    let hex: Vec<char> = "0123456789abcdefABCDEF".chars().collect();
    let mut tokens = Vec::new();
    for _ in 0..300 {
        tokens.push(format!("AIza{}", rng.pick(35, &alnum)));
        tokens.push(format!("sk_live_{}", rng.pick(24, &alnum)));
        tokens.push(format!("SK{}", rng.pick(32, &hex)));
        tokens.push(format!("xoxb-{}-{}-{}", rng.pick(10, &alnum), rng.pick(10, &alnum), rng.pick(24, &alnum)));
        tokens.push(format!("SG.{}.{}", rng.pick(22, &alnum), rng.pick(43, &alnum)));
        let extra = 80 + rng.next(40);
        tokens.push(format!("sk-ant-api03-{}", rng.pick(extra, &alnum)));
    }
    let mut seen = 0;
    for token in tokens {
        for f in scan(&format!(" {token} ")) {
            seen += 1;
            assert_ne!(f.confidence, Confidence::Firm, "a prefix-only class reached Firm: {}", f.provider);
        }
    }
    assert!(seen >= 1800, "the generated tokens were not recognised ({seen})");
}

// ---- matching rules ---------------------------------------------------------------------------------
#[test]
fn fixed_length_candidates_reject_a_following_alphabet_character() {
    assert!(scan(&format!("{}x", gh('p'))).is_empty(), "a longer base62 run is not a 36-character token");
    assert!(scan(&format!("{}{}", aws("QNZGKIQY56JQ7WML"), "A")).is_empty());
    assert!(!scan(&format!("{}!", gh('p'))).is_empty());
    let (_, _, twilio) = prefix_only().into_iter().find(|(p, _, _)| *p == "twilio").unwrap();
    assert!(scan(&format!("{twilio}f")).is_empty());
    assert_eq!(scan(&format!("{twilio}g")).len(), 1, "g is not in the hexadecimal alphabet");
}

#[test]
fn start_boundary_applies_to_aws_twilio_jwt_and_azure_but_accepts_escapes() {
    let jwt = format!("{JWT_HEADER}.{JWT_BODY}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
    let (_, _, twilio) = prefix_only().into_iter().find(|(p, _, _)| *p == "twilio").unwrap();
    let (_, _, azure) = prefix_only().into_iter().find(|(p, _, _)| *p == "azure").unwrap();
    for token in [aws("QNZGKIQY56JQ7WML"), twilio, jwt, azure] {
        assert!(scan(&format!("x{token}")).is_empty(), "glued to a preceding letter");
        assert_eq!(scan(&format!("\"{token}\"")).len(), 1);
        assert_eq!(scan(&format!("a=\\n{token}")).len(), 1, "an escaped newline is a boundary");
        assert_eq!(scan(&token).len(), 1, "start of body is a boundary");
    }
}

#[test]
fn a_rejected_candidate_does_not_hide_a_later_overlapping_token() {
    // The outer Azure candidate has a 38-character tail (too long, rejected); the token that starts
    // inside it, after a '.', is still found.
    let inner = format!("{}{}", "def2Q~", fill("aB3dE5gH7j", 31));
    let outer = format!("{}.{inner}", "abc1Q~");
    let found = scan(&format!(" {outer} "));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].value.expose(), inner);
}

#[test]
fn findings_come_back_in_body_order_and_overlaps_collapse() {
    let text = format!("{} {} {}", gh('p'), npm(), aws("QNZGKIQY56JQ7WML"));
    let order: Vec<_> = scan(&text).iter().map(|f| f.provider.clone()).collect();
    assert_eq!(order, ["github", "npm", "aws"]);
    // a GitLab-shaped run that contains a GitHub-shaped token reports the containing span only
    let run = format!("{}{}{}", "glpat-", gh('p'), "0123456789abcdef");
    let found = scan(&run);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].provider, "gitlab");
}

#[test]
fn multibyte_neighbours_and_truncation_never_panic() {
    let token = gh('p');
    for body in [
        format!("é{token}é"),
        format!("日本語{token}日本語"),
        format!("😀{}😀", aws("QNZGKIQY56JQ7WML")),
        format!("{}日", &token[..20]),
        "-----BEGIN PRIVATE KEY-----\n日本語\n-----END PRIVATE KEY-----".to_string(),
        "{\"type\": \"service_account\", \"private_key\": \"日\"}".to_string(),
    ] {
        for f in scan(&body) {
            assert!(body.contains(f.value.expose()));
        }
    }
    assert_eq!(scan(&format!("é{token}é")).len(), 1);
    for cut in 0..token.len() {
        assert!(scan(&token[..cut]).is_empty());
    }
}

// ---- hostile bodies: work stays proportional to the body ---------------------------------------------
fn bounded(body: &str) -> Vec<SecretFinding> {
    let started = std::time::Instant::now();
    let found = scan(body);
    // Debug build, a few MiB: a linear scan takes well under this; a quadratic one never finishes.
    assert!(started.elapsed() < std::time::Duration::from_secs(30), "scan was not linear in the body");
    found
}

#[test]
fn hostile_repetition_is_linear() {
    let n = 2 * 1024 * 1024;
    let begin = "-----BEGIN RSA PRIVATE KEY-----\n";
    let unterminated = begin.repeat(n / begin.len());
    assert!(bounded(&unterminated).is_empty());
    let one_end = format!("{unterminated}AAAA\n-----END RSA PRIVATE KEY-----");
    assert_eq!(bounded(&one_end).len(), 1, "one END pairs with its nearest BEGIN only");

    let marker = "{\"type\": \"service_account\"";
    assert!(bounded(&marker.repeat(n / marker.len())).is_empty());
    assert!(bounded(&format!("{}}}", marker.repeat(n / marker.len()))).is_empty());

    let dense_openai = format!("sk-{}T3BlbkFJ", "sk-".repeat(15));
    let nested_accounts = "{\"type\":\"service_account\",\"private_key\":\"x\",\"a\":";
    // restart-heavy shapes: linear work only (the number of findings is capped by the budget)
    for unit in ["eyJ.", "xeyJ.a.", "eyJ0.", "SG.", "SG.aaaaaaaaaa", dense_openai.as_str()] {
        bounded(&unit.repeat(n / unit.len()));
    }
    for unit in ["glpat-", "eyJ", "xeyJ", "xoxb-a-", "sk-ant-api03-", "AKIA", "SK", "ghp_", "sk-proj-", "a1Q~"] {
        let body = unit.repeat(n / unit.len());
        let found = bounded(&body);
        assert!(found.len() <= 1, "{unit}: runs must collapse into at most one finding");
    }
    // nested objects that each hold both members, closed at the end
    let depth = n / nested_accounts.len();
    bounded(&format!("{}{}", nested_accounts.repeat(depth), "}".repeat(depth)));
    bounded(&format!("eyJ{}", "a.".repeat(n / 2)));
    bounded(&"\\".repeat(n));
    // The JWT scan resumes after the first dot of a rejected candidate. Resuming 3 bytes after its
    // start instead rescans each shape and takes seconds at 32 KiB (11 s measured), while the
    // shapes above finish in milliseconds.
    let started = std::time::Instant::now();
    bounded(&format!("{}.a.b", "xeyJ".repeat(8192)));
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "the JWT scan is not linear: {:?}", started.elapsed());
}

// ======================= repair 1: closing tests for the confirmed review findings =================
const BEGIN_LINE: &str = "-----BEGIN PRIVATE KEY-----";
const END_LINE: &str = "-----END PRIVATE KEY-----";

fn b64url(data: &[u8]) -> String {
    b64(data).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

fn full_jwt() -> String {
    format!("{JWT_HEADER}.{JWT_BODY}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
}

/// `(provider, confidence)` of every finding, in body order.
fn kinds(body: &str) -> Vec<(String, Confidence)> {
    scan(body).into_iter().map(|f| (f.provider, f.confidence)).collect()
}

/// A flat service-account object as text; `key` is placed verbatim inside the JSON string.
fn sa(before: &str, after: &str, key: &str, tail: &str) -> String {
    format!(
        "{{{before}\"type\": \"service_account\",{after}\"private_key_id\":\"abc\",\"private_key\":\"{key}\",\"client_email\":\"s@x.invalid\"{tail}}}"
    )
}

// ---- G1: a Tentative container never hides a Firm span ---------------------------------------------
#[test]
fn a_tentative_container_never_hides_a_firm_token() {
    let g = gh('p');
    for body in [format!("{}{}-{g}", "xoxb-1-", "a".repeat(40)), format!("{}{}{g}", "pk_test_", "a".repeat(40))] {
        let found = scan(&body);
        assert!(found.iter().any(|f| f.provider == "github" && f.confidence == Confidence::Firm && f.value.expose() == g));
        assert_eq!(found.len(), 2, "the container itself is still reported");
    }
    // a GitLab-shaped container that holds a Firm GitHub token directly after its prefix
    let found = kinds(&format!("{}{g}", "glpat-"));
    assert_eq!(found, [("gitlab".into(), Confidence::Tentative), ("github".into(), Confidence::Firm)]);
}

#[test]
fn a_firm_service_account_hides_only_its_own_private_key() {
    let key = pem("", "", &der(), "\\n");
    let g = gh('p');
    let stripe = format!("{}{}", "sk_live_", "aB3dE5gH7jaB3dE5gH7j");
    let plain = scan(&format!("var c={};", sa("", "", &key, "")));
    assert_eq!(plain.len(), 1, "a Firm object is one finding");
    assert_eq!((plain[0].provider.as_str(), plain[0].confidence), ("gcp", Confidence::Firm));
    let with_github = kinds(&format!("var c={};", sa("", &format!("\"t\":\"{g}\","), &key, "")));
    assert_eq!(with_github, [("gcp".into(), Confidence::Firm), ("github".into(), Confidence::Firm)]);
    let with_stripe = kinds(&format!("var c={};", sa("", &format!("\"t\":\"{stripe}\","), &key, "")));
    assert_eq!(with_stripe, [("gcp".into(), Confidence::Firm), ("stripe".into(), Confidence::Tentative)]);
    // Another field's key is not the object's own key: it is reported, whatever its position.
    let (other, third) = (noisy_key(7), noisy_key(9));
    let gcp_and = |keys: &[Confidence]| -> Vec<(String, Confidence)> {
        std::iter::once(("gcp".to_string(), Confidence::Firm))
            .chain(keys.iter().map(|&c| ("private-key".to_string(), c)))
            .collect()
    };
    let flat = sa("", &format!("\"tls_key\":\"{other}\","), &key, "");
    assert_eq!(kinds(&format!("var c={flat};")), gcp_and(&[Confidence::Firm]), "second key in a flat field");
    assert_eq!(key_values(&format!("var c={flat};")), [other.as_str()], "the other key, not the own one");
    let nested = sa("", &format!("\"tls\":{{\"key\":\"{other}\"}},"), &key, "");
    assert_eq!(kinds(&format!("var c={nested};")), gcp_and(&[Confidence::Firm]), "second key in a nested object");
    assert_eq!(key_values(&format!("var c={nested};")), [other.as_str()]);
    let around = sa(&format!("\"a\":\"{other}\","), "", &key, &format!(",\"b\":\"{third}\""));
    assert_eq!(kinds(&format!("var c={around};")), gcp_and(&[Confidence::Firm, Confidence::Firm]), "one key before, one after");
    assert_eq!(key_values(&format!("var c={around};")), [other.as_str(), third.as_str()]);
    // two blocks inside the own string: only the first is the object's own key
    let two = sa("", "", &format!("{key}\\n{other}"), "");
    assert_eq!(kinds(&format!("var c={two};")), gcp_and(&[Confidence::Firm]), "two blocks in the own string");
    assert_eq!(key_values(&format!("var c={two};")), [other.as_str()], "the second block, not the first");
}

/// The values of the `private-key` findings in `body`, in body order.
fn key_values(body: &str) -> Vec<String> {
    scan(body).into_iter().filter(|f| f.provider == "private-key").map(|f| f.value.expose().to_owned()).collect()
}

/// A synthetic noisy key (1200 DER bytes) with escaped line breaks; distinct per seed.
fn noisy_key(seed: u64) -> String {
    pem("", "", &noisy_der(seed, 1200), "\\n")
}

/// Deterministic bytes: a synthetic, unusable key with non-repeating text.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (x >> 40) as u8
        })
        .collect()
}

/// SEQUENCE { INTEGER 0, noise }: a structurally valid DER key body of `len + 3` content bytes.
fn noisy_der(seed: u64, len: usize) -> Vec<u8> {
    let mut data = vec![0x30, 0x82, ((len + 3) >> 8) as u8, (len + 3) as u8, 2, 1, 0];
    data.extend(noise(seed, len));
    data
}

#[test]
fn a_tentative_service_account_does_not_hide_a_firm_key() {
    let key = pem("", "", &der(), "\\n");
    let found = kinds(&format!("var c={};", sa("", "", &key, ",")));
    assert_eq!(found, [("gcp".into(), Confidence::Tentative), ("private-key".into(), Confidence::Firm)]);
    // another field's Tentative key is not the object's own key either
    let mut bad = noisy_der(7, 1200);
    bad[0] = 0x31;
    let other = pem("", "", &bad, "\\n");
    let found = kinds(&format!("var c={};", sa("", &format!("\"tls_key\":\"{other}\","), &key, ",")));
    assert_eq!(
        found,
        [
            ("gcp".into(), Confidence::Tentative),
            ("private-key".into(), Confidence::Tentative),
            ("private-key".into(), Confidence::Firm)
        ]
    );
    // control: the object's own Tentative key stays hidden by its Tentative object
    let mut own_bad = der();
    own_bad[0] = 0x31;
    let own = pem("", "", &own_bad, "\\n");
    assert_eq!(kinds(&format!("var c={};", sa("", "", &own, ","))), [("gcp".into(), Confidence::Tentative)]);
}

// ---- G2: private-key candidates and the Firm rule ---------------------------------------------------
#[test]
fn private_key_lines_without_key_like_text_between_them_are_no_finding() {
    for body in [
        format!("const h=\"{BEGIN_LINE}\";const f=\"{END_LINE}\";"),
        format!("h=\"{BEGIN_LINE}\",f=\"{END_LINE}\""),
        format!("return\"{BEGIN_LINE}\\n\"+e+\"\\n{END_LINE}\""),
        format!("\"{BEGIN_LINE}\\n{END_LINE}\""),
    ] {
        assert!(scan(&body).is_empty(), "a header and a footer with no key between them");
    }
}

#[test]
fn string_assembled_and_entity_encoded_keys_are_reported_as_tentative() {
    let der = der();
    for body in [
        format!("k = \"{}\";", pem("", "", &der, "\\n\" +\n  \"")),
        format!("k=[\"{}\"].join('\\n')", pem("", "", &der, "\",\"")),
        format!("<input value=\"{}\">", pem("", "", &der, "\\n").replacen("AgEA", "Ag&#69;A", 1)),
    ] {
        let found = scan(&body);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].provider.as_str(), found[0].confidence), ("private-key", Confidence::Tentative));
    }
}

#[test]
fn private_key_body_needs_exact_base64_padding_and_a_typed_first_element() {
    let key_text = |body: &str| format!("\"{BEGIN_LINE}\\n{body}\\n{END_LINE}\"");
    let seven = b64(&[0x30, 5, 2, 3, 0, 1, 2]);
    assert!(seven.ends_with("=="));
    // control: exact padding is Firm
    for body in ["MAMCAQA=", seven.as_str()] {
        let found = scan(&key_text(body));
        assert_eq!((found.len(), found[0].confidence), (1, Confidence::Firm), "{body}");
    }
    let extra = format!("{}=", b64(&[0x30, 4, 2, 2, 0, 1]));
    let one_where_two = format!("{}=", seven.trim_end_matches('='));
    for body in [extra.as_str(), one_where_two.as_str(), "MAMCAQA", "MAA=", "MAEA"] {
        let found = scan(&key_text(body));
        assert_eq!(found.len(), 1, "{body}");
        assert_eq!((found[0].provider.as_str(), found[0].confidence), ("private-key", Confidence::Tentative), "{body}");
    }
}

#[test]
fn constants_far_apart_do_not_hide_a_later_token() {
    let g = gh('p');
    let gap = "var a=1;".repeat(6400); // about 50 KB
    let found = scan(&format!("h=\"{BEGIN_LINE}\";{gap}f=\"{END_LINE}\";t=\"{g}\""));
    assert!(found.iter().any(|f| f.provider == "github" && f.confidence == Confidence::Firm));
}

// ---- G4: OpenAI runs are consumed once ---------------------------------------------------------------
#[test]
fn openai_keys_off_the_documented_lengths_are_tentative_with_their_whole_value() {
    for (prefix, l, r) in [
        ("sk-", 19, 20), ("sk-", 20, 19), ("sk-", 20, 75), ("sk-", 75, 20),
        ("sk-proj-", 75, 74), ("sk-proj-", 74, 75), ("sk-proj-", 80, 80),
    ] {
        tentative(&openai(prefix, l, r), "openai", Severity::High);
    }
    tentative(&format!("{}-prod", openai("sk-proj-", 74, 74)), "openai", Severity::High);
}

#[test]
fn an_openai_key_glued_to_a_word_keeps_its_exact_value() {
    let key = openai("sk-", 20, 20);
    let found = scan(&format!("task-{key}"));
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].confidence, found[0].value.expose()), (Confidence::Firm, key.as_str()));
    assert_eq!(key.len(), 51);
}

#[test]
fn two_openai_keys_joined_by_a_hyphen_report_both() {
    let key = openai("sk-", 20, 20);
    let found = scan(&format!("{key}-{key}"));
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].confidence, Confidence::Tentative);
    assert_eq!((found[1].confidence, found[1].value.expose()), (Confidence::Firm, key.as_str()));
}

// ---- G5: a rejected JWT candidate does not hide the real token --------------------------------------
#[test]
fn a_jwt_after_a_rejected_lookalike_prefix_is_still_firm() {
    let jwt = full_jwt();
    assert_eq!(jwt.len(), 108);
    for prefix in ["keyJ.", "surveyJs.x.", " eyJ0.", "xeyJ.a.", " eyJ.a.", "xeyJ-", " eyJ-"] {
        let found = scan(&format!("{prefix}{jwt}"));
        assert!(
            found.iter().any(|f| f.provider == "jwt" && f.confidence == Confidence::Firm && f.value.expose() == jwt),
            "{prefix}: the real token was lost"
        );
    }
}

// ---- G6: the JWT header is read for `alg` only --------------------------------------------------------
#[test]
fn jwt_header_with_a_large_certificate_chain_stays_firm_and_odd_headers_do_not() {
    let wrap = |header: &[u8]| format!(" {}.abc.def ", b64url(header));
    let big = format!("{{\"alg\":\"RS256\",\"x5c\":[\"{}\"]}}", "A".repeat(12_000));
    let found = scan(&wrap(big.as_bytes()));
    assert_eq!((found.len(), found[0].confidence), (1, Confidence::Firm));
    // invalid UTF-8 in a field the struct skips, and a duplicate `alg`
    for header in [&b"{\"alg\":\"HS256\",\"k\":\"\xff\xfe\"}"[..], &b"{\"alg\":\"\",\"alg\":\"HS256\"}"[..]] {
        let found = scan(&wrap(header));
        assert_eq!((found.len(), found[0].confidence), (1, Confidence::Tentative));
    }
}

// ---- G7: a failed GitLab suffix keeps the token ----------------------------------------------------
#[test]
fn a_gitlab_token_followed_by_a_word_is_reported_without_the_suffix() {
    let short = format!("{}{}", "glpat-", "abcdefghij0123456789");
    for body in [format!("{short}.authenticated"), format!("{short}.startswith(")] {
        let found = scan(&body);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].confidence, found[0].value.expose()), (Confidence::Tentative, short.as_str()));
    }
    let versioned = gl_versioned();
    let payload_only = format!("{}{GL_PAYLOAD}", "glpat-");
    let found = scan(&format!("{versioned}q"));
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].confidence, found[0].value.expose()), (Confidence::Tentative, payload_only.as_str()));
    for body in [gl_versioned(), gl_old(), format!("{}_q", gl_versioned())] {
        let found = scan(&body);
        assert_eq!(found[0].confidence, Confidence::Firm, "a valid routable token stays Firm");
    }
}

// ---- G8: the start boundary knows the common escapes -------------------------------------------------
#[test]
fn escaped_delimiters_are_a_start_boundary_and_escaped_letters_are_not() {
    let (aws, jwt) = (aws("QNZGKIQY56JQ7WML"), full_jwt());
    for escape in ["\\u0022", "\\u003d", "\\x22", "\\f", "%3D", "%22"] {
        for token in [&aws, &jwt] {
            let found = scan(&format!("a{escape}{token}"));
            assert_eq!(found.len(), 1, "{escape}");
            assert_eq!(found[0].confidence, Confidence::Firm, "{escape}");
        }
    }
    for escape in ["\\u0041", "\\x41", "%41"] {
        for token in [&aws, &jwt] {
            assert!(scan(&format!("a{escape}{token}")).is_empty(), "{escape} encodes a letter");
        }
    }
}

// ---- G9: the service-account scanner follows nesting and strings ------------------------------------
#[test]
fn service_account_objects_are_found_through_nesting_and_odd_text() {
    let key = pem("", "", &der(), "\\n");
    let object = sa("", "", &key, "");
    let cases = [
        ("earlier quoted marker", format!("function f(){{var s='\"type\":\"service_account\"';var c={object};}}")),
        ("nested object before type", format!("var c={};", sa("\"labels\":{},", "", &key, ""))),
        ("nested object after type", format!("var c={};", sa("", "\"labels\":{\"a\":1},", &key, ""))),
        ("unclosed marker", format!("{{\"type\":\"service_account\" {object}")),
        ("odd quote earlier", format!("var q='\"';var c={};", sa("", "\"labels\":{\"a\":1},", &key, ""))),
        ("brace inside a string value", format!("var c={};", sa("\"n\":\"a}}b{{\",", "", &key, ""))),
    ];
    for (label, body) in cases {
        assert_eq!(kinds(&body), [("gcp".into(), Confidence::Firm)], "{label}");
    }
}

#[test]
fn a_service_account_that_does_not_parse_is_tentative_even_with_an_opaque_key() {
    assert_eq!(kinds(&format!("var c={};", sa("", "", "opaque-secret", ","))), [("gcp".into(), Confidence::Tentative)]);
    assert_eq!(kinds(&format!("var c={};", sa("", "", "opaque-secret", ""))), [("gcp".into(), Confidence::Tentative)]);
}

#[test]
fn a_service_account_that_encloses_another_is_tentative() {
    let key = pem("", "", &der(), "\\n");
    let inner = sa("", "", &key, "");
    let found = kinds(&sa("", &format!("\"nested\":{inner},"), &key, ""));
    // the enclosing object is Tentative and so does not hide its own Firm key; the inner Firm
    // object hides the inner key
    assert_eq!(
        found,
        [
            ("gcp".into(), Confidence::Tentative),
            ("gcp".into(), Confidence::Firm),
            ("private-key".into(), Confidence::Firm)
        ]
    );
}

// ---- G14: the SendGrid split --------------------------------------------------------------------------
#[test]
fn sendgrid_accepts_any_split_totalling_the_documented_length() {
    let token = |a: usize, b: usize| {
        format!("\"{}{}.{}\"", "SG.", "aB3dE5gH7j".repeat(5)[..a].to_owned(), "zY9xW8vU7t".repeat(5)[..b].to_owned())
    };
    for (a, b) in [(22, 43), (21, 44), (20, 45), (24, 41)] {
        let found = scan(&token(a, b));
        assert_eq!(found.len(), 1, "{a}/{b}");
        assert_eq!((found[0].provider.as_str(), found[0].confidence), ("sendgrid", Confidence::Tentative));
    }
    assert!(scan(&token(22, 44)).is_empty(), "66 characters in total is the rule, 67 is not");
    let real = token(22, 43);
    assert_eq!(scan(&format!("\"SG.a.{}", &real[1..])).len(), 1, "a dropped candidate does not hide the next one");
}

// ---- coordinator position b: a repeated-character AWS ID ---------------------------------------------
#[test]
fn an_aws_id_with_a_repeated_character_body_is_dropped() {
    for c in ["X", "A", "Z", "7"] {
        for prefix in ["AKIA", "ASIA"] {
            assert!(scan(&format!("\"{prefix}{}\"", c.repeat(16))).is_empty(), "{prefix}{c}");
        }
    }
    firm(&aws("QNZGKIQY56JQ7WML"), "aws", Severity::High);
}

// ---- G13: GitLab guards fail without their checks ----------------------------------------------------
// python3 -I -c: pre="glpat-"+P[:n]+"."+base36(ln,2); tail=base36(ln,2)+base36(zlib.crc32(pre),7)
//   n=28, ln=27 -> 0r08xgaot ; n=26, ln=26 -> 0q0g75xbs   (P = GL_PAYLOAD)
#[test]
fn gitlab_checksum_valid_but_wrong_payload_length_is_tentative() {
    tentative(&format!("{}{GL_PAYLOAD}.0r08xgaot", "glpat-"), "gitlab", Severity::High);
    tentative(&format!("{}{}.0q0g75xbs", "glpat-", &GL_PAYLOAD[..26]), "gitlab", Severity::High);
}

// ---- partial coverage: a dropped match of ANY class is recognised in ordinary locations ------------
#[test]
fn partial_surface_redacts_a_possible_dropped_match_of_every_class() {
    use evocrawl::detect::render_passive_surface;
    use evocrawl::report::AttackSurface;

    let mut tokens: Vec<(String, String)> = prefix_only().into_iter().map(|(p, _, t)| (p.to_owned(), t)).collect();
    tokens.extend([
        ("github".into(), gh('p')), ("npm".into(), npm()), ("gitlab".into(), gl_versioned()),
        ("aws".into(), aws("QNZGKIQY56JQ7WML")), ("openai".into(), openai("sk-", 20, 20)),
        ("jwt".into(), format!("{JWT_HEADER}.{JWT_BODY}.c2lnbmF0dXJl")),
        ("private-key".into(), "-----BEGIN%20RSA%20PRIVATE%20KEY-----".into()),
        ("gcp".into(), "service_account".into()),
    ]);
    for (provider, token) in tokens {
        let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
            "seed": "[withheld]", "stopped_reason": "completed",
            "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
            "secret_coverage": "partial"
        }))
        .unwrap();
        let admitted = scan(&gh('p'));
        surface.secret_findings = admitted.clone();
        let mut at_dropped = admitted[0].clone();
        at_dropped.url = format!("https://example.invalid/?k={token}");
        let mut at_safe = admitted[0].clone();
        at_safe.url = "https://example.invalid/safe".into();
        surface.secret_findings.extend([at_dropped, at_safe]);
        let scan = render_passive_surface(serde_json::from_str(&serde_json::to_string(&surface).unwrap()).unwrap());
        let urls: Vec<&str> = scan.surface.secret_findings.iter().map(|f| f.url.as_str()).collect();
        assert!(!urls[1].contains("example.invalid/?k"), "{provider}: a possible dropped match survived in a location");
        assert_eq!(urls[2], "https://example.invalid/safe", "{provider}: a safe location was over-redacted");
    }
}

// ---- G10 / G11: key text in locations, and redaction time ------------------------------------------
fn surface_with(forms: serde_json::Value, findings: Vec<SecretFinding>) -> evocrawl::report::AttackSurface {
    let mut surface: evocrawl::report::AttackSurface = serde_json::from_value(serde_json::json!({
        "seed": "https://example.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": forms, "endpoints": [], "discovered_endpoints": []
    }))
    .unwrap();
    surface.secret_findings = findings;
    surface
}

#[test]
fn a_plus_encoded_key_phrase_in_a_finding_location_is_redacted() {
    use evocrawl::detect::render_passive_surface;
    use evocrawl::secretscan::Coverage;

    let key = scan(&pem("", "", &der(), "\n"));
    assert_eq!(key[0].provider, "private-key");
    let at = |finding: &SecretFinding, url: &str| SecretFinding { url: url.to_owned(), ..finding.clone() };
    let github = scan(&gh('p'));
    let urls = |partial: bool, findings: Vec<SecretFinding>| -> Vec<String> {
        let mut surface = surface_with(serde_json::json!([]), findings);
        if partial {
            surface.secret_coverage = Coverage::Partial;
        }
        let report = render_passive_surface(serde_json::from_str(&serde_json::to_string(&surface).unwrap()).unwrap());
        report.surface.secret_findings.iter().map(|f| f.url.clone()).collect()
    };
    let plus = "https://example.invalid/?k=-----BEGIN+RSA+PRIVATE+KEY-----";
    let query = "https://example.invalid/?q=a+b";
    // a partial surface: the possible dropped key is redacted, an ordinary plus is not
    let got = urls(true, vec![github[0].clone(), at(&github[0], plus), at(&github[0], query)]);
    assert_eq!(got[1], "https://redacted.invalid/");
    assert_eq!(got[2], query);
    // a complete surface that holds a key elsewhere
    let got = urls(false, vec![key[0].clone(), at(&github[0], plus), at(&github[0], query)]);
    assert_eq!(got[1], "https://redacted.invalid/");
    assert_eq!(got[2], query);
}

#[test]
fn case_insensitive_redaction_time_is_proportional_to_attribute_and_value() {
    let value = format!("{}.a.b", "eyJ".repeat(10_300));
    let findings = scan(&value);
    assert_eq!(findings.len(), 1);
    // a form attribute of 1 MB that shares a long prefix with the value at every position
    let enctype = "eyj".repeat(1_000_000 / 3);
    let mut surface = surface_with(
        serde_json::json!([{"url":"https://e.invalid/","method":"GET","action":"https://e.invalid/","enctype":enctype,"inputs":[]}]),
        findings,
    );
    let started = std::time::Instant::now();
    surface.redact_secret_locations();
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "redaction took {:?}", started.elapsed());
}

// ---- every label, crawled end to end, in every report format -----------------------------------------
mod crawl {
    use super::*;
    use evocrawl::crawl::{crawl, CrawlOptions};
    use evocrawl::detect::harness::{Identity, ScanConfig};
    use evocrawl::detect::{run_scan, sarif, DetectorRegistry};
    use evocrawl::ratelimit::HostRateLimiter;
    use evocrawl::report::AttackSurface;
    use evocrawl::scope::Scope;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    use crate::common::FixtureServer;

    fn opts() -> CrawlOptions {
        CrawlOptions {
            concurrency: 2,
            max_depth: 1,
            max_pages: 10,
            crawl_timeout: None,
            request_timeout: std::time::Duration::from_secs(5),
            max_redirects: 3,
            scope_hosts: Vec::new(),
            includes: Vec::new(),
            excludes: Vec::new(),
            rate_per_sec: 0,
            respect_robots: false,
            destructive_filter: true,
            destructive_blocklist: evocrawl::destructive::default_blocklist(),
            user_agent: "evocrawl-secretscan-providers/0.1".to_string(),
            auth: evocrawl::auth::Auth::None,
            cookies_txt: None,
            cookies_json: None,
            headers_file: None,
            relogin_max_attempts: 1,
            relogin_backoff: std::time::Duration::from_millis(1),
            relogin_markers: Vec::new(),
            ladder: evocrawl::ladder::LadderConfig::default(),
            evo: None,
            deployment_id: None,
        }
    }

    /// Crawl a page whose inline script embeds `script`, scan the surface, and check `value` in
    /// every format plus its absence from the request snapshot and Debug renders.
    async fn check(label: &str, script: String, value: &str, confidence: &str, severity: &str) {
        let server = FixtureServer::new().await;
        let page = format!("<!doctype html><html><body><script>{script}</script></body></html>");
        server.register("/", Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
        let report = crawl(&server.base_url(), opts()).await.expect("crawl");
        let surface = AttackSurface::from_report(&report);
        let seed = url::Url::parse(&server.base_url()).unwrap();
        let config = Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: false,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(1000)),
            budget_max: 1000,
        });
        let scan = run_scan(surface, DetectorRegistry::default(), config, Arc::new(Identity::anonymous().unwrap()))
            .await
            .expect("scan");

        // surface JSON and NDJSON
        let surface_json = serde_json::to_value(&scan.surface).unwrap();
        let record = &surface_json["secret_findings"];
        assert_eq!(record.as_array().map(Vec::len), Some(1), "{label}: expected one surface finding");
        assert_eq!(record[0]["provider"], label);
        assert!(record[0]["value"] == value, "{label}: surface JSON value");
        assert_eq!((record[0]["confidence"].as_str(), record[0]["severity"].as_str()), (Some(confidence), Some(severity)), "{label}");
        let mut out = Vec::new();
        scan.surface.write_ndjson(&mut out).unwrap();
        let rows: Vec<serde_json::Value> =
            String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let row = rows.iter().find(|r| r["kind"] == "secret_finding").unwrap_or_else(|| panic!("{label}: no NDJSON record"));
        assert!(row["value"] == value, "{label}: surface NDJSON value");
        assert_eq!((row["confidence"].as_str(), row["severity"].as_str()), (Some(confidence), Some(severity)), "{label}");

        // scan JSON and NDJSON
        let scan_json = serde_json::to_value(&scan).unwrap();
        let finding = scan_json["findings"].as_array().unwrap().iter().find(|f| f["kind"] == "secret: exposed")
            .unwrap_or_else(|| panic!("{label}: no scan finding"));
        assert!(finding["evidence"] == value, "{label}: scan JSON evidence");
        assert_eq!((finding["confidence"].as_str(), finding["severity"].as_str()), (Some(confidence), Some(severity)), "{label}");
        let mut out = Vec::new();
        scan.write_ndjson(&mut out).unwrap();
        let rows: Vec<serde_json::Value> =
            String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let row = rows.iter().find(|r| r["finding_kind"] == "secret: exposed").unwrap_or_else(|| panic!("{label}: no scan NDJSON"));
        assert!(row["evidence"] == value, "{label}: scan NDJSON evidence");
        assert_eq!((row["confidence"].as_str(), row["severity"].as_str()), (Some(confidence), Some(severity)), "{label}");

        // SARIF
        let sarif = sarif::to_sarif(&scan);
        let result = sarif["runs"][0]["results"].as_array().unwrap().iter().find(|r| r["ruleId"] == "secret: exposed")
            .unwrap_or_else(|| panic!("{label}: no SARIF result"));
        assert!(result["message"]["text"].as_str().unwrap().contains(value), "{label}: SARIF message");
        assert_eq!(result["properties"]["confidence"], confidence, "{label}");
        let (level, score) = match severity {
            "high" => ("error", "7.0"),
            "medium" => ("warning", "5.0"),
            _ => ("note", "3.0"),
        };
        assert_eq!((result["level"].as_str(), result["properties"]["security-severity"].as_str()), (Some(level), Some(score)), "{label}");

        // the credential never reaches the request snapshot or any Debug render, in raw, JSON-escaped
        // or Debug-escaped form (a multi-line key only shows up escaped)
        let json_escaped = serde_json::to_string(value).unwrap();
        let debug_escaped = format!("{value:?}");
        let forms = [value, &json_escaped[1..json_escaped.len() - 1], &debug_escaped[1..debug_escaped.len() - 1]];
        let finding = scan.findings.iter().find(|f| f.kind == "secret: exposed").unwrap();
        let renders = [
            ("request snapshot", serde_json::to_string(&finding.request).unwrap()),
            ("ScanReport Debug", format!("{scan:?}")),
            ("CrawlReport Debug", format!("{report:?}")),
            ("SecretFinding Debug", format!("{:?}", scan.surface.secret_findings)),
        ];
        for (what, text) in &renders {
            for form in forms {
                assert!(!text.contains(form), "{label}: {what} holds the value");
            }
        }
    }

    fn literal(token: &str) -> String {
        format!("const k = \"{token}\";")
    }

    #[tokio::test]
    async fn every_label_reaches_every_format_with_its_confidence_and_severity() {
        let mut rows: Vec<(&str, String, String, &str, &str)> = Vec::new();
        let mut add = |label: &'static str, token: String, confidence: &'static str, severity: &'static str| {
            rows.push((label, literal(&token), token, confidence, severity));
        };
        add("github", gh('p'), "firm", "high");
        add("npm", npm(), "firm", "high");
        add("gitlab", gl_versioned(), "firm", "high");
        add("aws", aws("QNZGKIQY56JQ7WML"), "firm", "high");
        add("openai", openai("sk-proj-", 58, 74), "firm", "high");
        add("jwt", format!("{JWT_HEADER}.{JWT_BODY}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"), "firm", "medium");
        add("github", gh('p').replace(GH_CRC, "0mLq18"), "tentative", "high");
        for (label, severity, token) in prefix_only() {
            let severity = if severity == Severity::Low { "low" } else { "high" };
            add(label, token, "tentative", severity);
        }
        let pem_text = pem("RSA ", "RSA ", &der(), "\\n");
        rows.push(("private-key", literal(&pem_text), pem_text, "firm", "high"));
        let key = pem("", "", &der(), "\n");
        let object = service_account("abc123", &key);
        rows.push(("gcp", format!("const cfg = {object};"), object, "firm", "high"));
        for (label, script, value, confidence, severity) in rows {
            check(label, script, &value, confidence, severity).await;
        }
    }

    // ---- repair 1: crawl-level closing tests ---------------------------------------------------------
    async fn crawl_html(html: &str, seed_suffix: &str) -> (evocrawl::crawl::CrawlReport, AttackSurface) {
        let server = FixtureServer::new().await;
        let page = format!("<!doctype html><html><body>{html}</body></html>");
        server.register("/", Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
        let report = crawl(&format!("{}/{seed_suffix}", server.base_url()), opts()).await.expect("crawl");
        let surface = AttackSurface::from_report(&report);
        (report, surface)
    }

    /// Every string in `value` that contains one of `needles` (compared case-insensitively, because
    /// form attributes are stored lower-cased), other than a finding's own value.
    fn leaks(value: &serde_json::Value, at: String, needles: &[&str], out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text)
                if needles.iter().any(|n| text.to_ascii_lowercase().contains(&n.to_ascii_lowercase())) =>
            {
                out.push(at)
            }
            serde_json::Value::Array(items) => {
                items.iter().enumerate().for_each(|(i, item)| leaks(item, format!("{at}[{i}]"), needles, out))
            }
            serde_json::Value::Object(map) => {
                for (key, item) in map {
                    if !(at.contains("secret_findings") && key == "value") {
                        leaks(item, format!("{at}.{key}"), needles, out);
                    }
                }
            }
            _ => {}
        }
    }

    fn ordinary_leaks(report: &evocrawl::crawl::CrawlReport, surface: &AttackSurface, needles: &[&str]) -> Vec<String> {
        let mut found = Vec::new();
        leaks(&serde_json::to_value(surface).unwrap(), "surface".into(), needles, &mut found);
        leaks(&serde_json::to_value(report).unwrap(), "crawl".into(), needles, &mut found);
        found
    }

    #[tokio::test]
    async fn a_firm_token_is_absent_from_ordinary_metadata_when_it_sits_in_the_seed() {
        let g = gh('p');
        let object = sa("", &format!("\"t\":\"{g}\","), &pem("", "", &der(), "\\n"), "");
        let (report, surface) = crawl_html(&format!("<script>var c={object};</script>"), &format!("?t={g}")).await;
        let mut providers: Vec<_> = surface.secret_findings.iter().map(|f| f.provider.as_str()).collect();
        providers.sort_unstable();
        assert_eq!(providers, ["gcp", "github"]);
        let found = ordinary_leaks(&report, &surface, &[g.as_str()]);
        // only a finding's own record may keep a location that holds its own value
        assert!(found.iter().all(|p| p.contains("secret_findings")), "{found:?}");
        assert_eq!(surface.seed, evocrawl::secretscan::WITHHELD_SEED);
        assert!(surface.pages.iter().all(|p| !p.url.contains(&g)));
    }

    #[tokio::test]
    async fn constants_70_kb_apart_neither_set_the_partial_flag_nor_hide_the_token() {
        let g = gh('p');
        let gap = "var a=1;".repeat(9000);
        let (_, surface) =
            crawl_html(&format!("<script>h=\"{BEGIN_LINE}\";{gap}f=\"{END_LINE}\";t=\"{g}\"</script>"), "").await;
        assert_eq!(surface.secret_coverage, evocrawl::secretscan::Coverage::Complete);
        assert!(surface.secret_findings.iter().any(|f| f.provider == "github" && f.confidence == Confidence::Firm));
    }

    #[tokio::test]
    async fn a_match_over_the_worker_budget_does_not_end_admission() {
        let (g, id) = (gh('p'), aws("QNZGKIQY56JQ7WML"));
        let slack = format!("xoxb-a-{}", "a".repeat(33_000));
        let (_, surface) = crawl_html(&format!("<script>var a=\"{slack}\"; var b=\"{g}\"; var c=\"{id}\";</script>"), "").await;
        assert_eq!(surface.secret_coverage, evocrawl::secretscan::Coverage::Partial);
        let mut firm: Vec<_> = surface
            .secret_findings
            .iter()
            .filter(|f| f.confidence == Confidence::Firm)
            .map(|f| f.provider.as_str())
            .collect();
        firm.sort_unstable();
        assert_eq!(firm, ["aws", "github"]);
    }

    /// The first base64 line of the synthetic key: a fragment that is unchanged by any URL encoding.
    const KEY_FRAGMENT: &str = "MIHOAgEABIHI";

    async fn key_fragment_stays_out(label: &str, html: String) {
        let (report, surface) = crawl_html(&html, "").await;
        assert_eq!(surface.secret_coverage, evocrawl::secretscan::Coverage::Complete, "{label}");
        assert!(!surface.secret_findings.is_empty(), "{label}: the key itself is reported");
        let found = ordinary_leaks(&report, &surface, &[KEY_FRAGMENT]);
        assert!(found.is_empty(), "{label}: key text reached {found:?}");
    }

    #[tokio::test]
    async fn a_key_in_a_url_or_attribute_is_redacted_in_every_form() {
        let der = der();
        let encoded = |newline: &str| pem("", "", &der, newline).replace('+', "%2B").replace('\\', "%5C");
        key_fragment_stays_out("line breaks in an href", format!("<a href=\"/x?k={}\">x</a>", pem("", "", &der, "\n"))).await;
        key_fragment_stays_out(
            "plus encoding",
            format!(
                "<script>k=\"{}\"</script><a href=\"/x?k={}\">x</a>",
                pem("", "", &der, "\\n"),
                encoded("\\n").replace(' ', "+")
            ),
        )
        .await;
        key_fragment_stays_out(
            "nested key",
            format!(
                "<script>c={}</script><a href=\"/x?k={}\">x</a>",
                sa("", "", &pem("", "", &der, "\\n"), ""),
                encoded("\\n").replace(' ', "%20")
            ),
        )
        .await;
        key_fragment_stays_out(
            "html entities",
            format!(
                "<form action=\"/f\"><input name=\"k\" value=\"{}\"></form>",
                pem("", "", &der, "\\n").replacen("AgEA", "Ag&#69;A", 1)
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn key_text_in_a_lower_cased_form_attribute_is_redacted() {
        // The attribute holds a key that differs from the reported one (so no stored value matches
        // it), written with an entity: the parser decodes it and extraction lower-cases it.
        let mut other = der();
        *other.last_mut().unwrap() = 1;
        let reported = pem("", "", &der(), "\\n");
        let altered = pem("", "", &other, " ").replacen("AgEA", "Ag&#69;A", 1);
        for attribute in ["enctype", "method", "type"] {
            let form = match attribute {
                "type" => format!("<form action=\"/f\"><input name=\"k\" type=\"{altered}\"></form>"),
                _ => format!("<form action=\"/f\" {attribute}=\"{altered}\"></form>"),
            };
            let (report, surface) = crawl_html(&format!("<script>k=\"{reported}\"</script>{form}"), "").await;
            assert!(!surface.secret_findings.is_empty(), "{attribute}: the key itself is reported");
            let found = ordinary_leaks(&report, &surface, &[KEY_FRAGMENT]);
            assert!(found.is_empty(), "{attribute}: key text reached {found:?}");
        }
        // control: ordinary values survive while findings exist
        let form = "<form action=\"/f\" method=\"post\" enctype=\"multipart/form-data\"><input name=\"a\" type=\"text\"></form>";
        let (_, surface) = crawl_html(&format!("<script>k=\"{reported}\"</script>{form}"), "").await;
        let forms = serde_json::to_value(&surface).unwrap()["forms"].to_string();
        for kept in ["POST", "multipart/form-data", "text"] {
            assert!(forms.contains(kept), "{kept} was redacted: {forms}");
        }
    }

    #[tokio::test]
    async fn rule_severity_follows_the_highest_finding_through_both_conversions() {
        let mut findings = scan(&format!("{}{} ", "pk_test_", "aB3dE5gH7j"));
        findings.extend(scan(&gh('p')));
        assert_eq!(findings.iter().map(|f| f.severity).collect::<Vec<_>>(), [Severity::Low, Severity::High]);
        let surface = || -> AttackSurface {
            let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
                "seed": "https://example.invalid/", "stopped_reason": "completed",
                "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
            }))
            .unwrap();
            surface.secret_findings = findings.clone();
            surface
        };
        let seed = url::Url::parse("https://example.invalid/").unwrap();
        let config = Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: false,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(10)),
            budget_max: 10,
        });
        let ran = run_scan(surface(), DetectorRegistry::default(), config, Arc::new(Identity::anonymous().unwrap()))
            .await
            .expect("scan");
        for (via, report) in [("render_passive_surface", evocrawl::detect::render_passive_surface(surface())), ("run_scan", ran)] {
            let log = sarif::to_sarif(&report);
            let run = &log["runs"][0];
            assert_eq!(run["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "7.0", "{via}");
            let results: Vec<_> = run["results"].as_array().unwrap().iter().map(|r| r["properties"]["security-severity"].clone()).collect();
            assert_eq!(results, ["7.0", "3.0"], "{via}");
        }
    }
}

// ======================= repair 2: closing tests for the verification-1 findings ===================
const REDACTED: &str = "https://redacted.invalid/";

fn finding(provider: &str, value: &str, url: &str) -> SecretFinding {
    serde_json::from_value(serde_json::json!({
        "provider": provider, "source_kind": "inline_script", "url": url, "value": value,
        "confidence": "firm", "severity": "high"
    }))
    .unwrap()
}

/// The text of a key without its header and footer lines or line breaks.
fn body_of(pem: &str) -> String {
    pem.trim_start_matches(BEGIN_LINE).trim_end_matches(END_LINE).replace("\\n", "").replace('\n', "")
}

/// Redact a surface built from `fields` (merged into a minimal surface) and return it as JSON.
fn redacted(fields: serde_json::Value, findings: Vec<SecretFinding>, partial: bool) -> serde_json::Value {
    let mut base = serde_json::json!({
        "seed": "https://example.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    });
    for (name, value) in fields.as_object().unwrap() {
        base[name] = value.clone();
    }
    let mut surface: evocrawl::report::AttackSurface = serde_json::from_value(base).unwrap();
    surface.secret_findings = findings;
    if partial {
        surface.secret_coverage = evocrawl::secretscan::Coverage::Partial;
    }
    surface.redact_secret_locations();
    serde_json::to_value(&surface).unwrap()
}

fn page(url: &str) -> serde_json::Value {
    serde_json::json!({"url": url, "status": 200, "auth_state": "unauthenticated"})
}

/// Paths of the strings in `value` that contain `needle`, ignoring ASCII case, outside the
/// `secret_findings` records.
fn holders(value: &serde_json::Value, needle: &str) -> Vec<String> {
    fn walk(value: &serde_json::Value, at: String, needle: &str, out: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) if text.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()) => out.push(at),
            serde_json::Value::Array(items) => items.iter().enumerate().for_each(|(i, v)| walk(v, format!("{at}[{i}]"), needle, out)),
            serde_json::Value::Object(map) => map
                .iter()
                .filter(|(key, _)| !(at.is_empty() && *key == "secret_findings"))
                .for_each(|(key, v)| walk(v, format!("{at}.{key}"), needle, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, String::new(), needle, &mut out);
    out
}

// ---- security-v1-2 (A, B, C): key text without its header, in every kind of location --------------
#[test]
fn key_text_without_its_header_is_withheld_from_every_location_and_ordinary_text_is_not() {
    let k = noisy_key(3);
    let body = body_of(&k);
    let account = sa(
        "",
        "\"client_x509_cert_url\":\"https://www.googleapis.com/robot/v1/metadata/x509/svc%40e.invalid\",\"auth_uri\":\"https://accounts.google.com/o/oauth2/auth\",",
        &k,
        "",
    );
    // the longest alphanumeric run: its windows are windows of the key text, whatever its separators
    let seg = body.split(|c: char| !c.is_ascii_alphanumeric()).max_by_key(|s| s.len()).unwrap().to_owned();
    assert!(seg.len() >= 40);
    let piece = &seg[..20];
    let controls = [
        "https://e.invalid/a/b?q=a+b",
        "https://e.invalid/assets/3f786850e387550fdab836ed7e6dc881de23001b4a8a2d9f4b3f0e5a1c7d2b9e.js",
        "https://www.googleapis.com/robot/v1/metadata/x509/svc%40e.invalid",
        "https://accounts.google.com/o/oauth2/auth",
    ];
    for (label, found) in [("private-key", finding("private-key", &k, "https://e.invalid/app.js")), ("gcp", finding("gcp", &account, "https://e.invalid/app.js"))] {
        let bad = [
            ("page url", format!("https://e.invalid/x?k={body}")),
            ("one line of the key", format!("https://e.invalid/x?k={}", &body[64..128])),
            ("a 16-character piece", format!("https://e.invalid/x/{}/7", &seg[..16])),
            ("plus and space forms", format!("https://e.invalid/x?k={}", k.replace('\\', "%5C").replace(' ', "+"))),
        ];
        let mut pages: Vec<_> = bad.iter().map(|(_, url)| page(url)).collect();
        pages.extend(controls.iter().map(|url| page(url)));
        let fields = serde_json::json!({
            "seed": format!("https://e.invalid/?k={body}"),
            "pages": pages,
            "endpoints": [{"template": format!("https://e.invalid/k/{}", &seg[..40]), "params": [&seg[..16], &seg[..15]]}],
            "discovered_endpoints": [{"url": format!("https://e.invalid/?k={body}"), "method": "GET", "source": "s"}],
            "forms": [{"url": controls[0], "method": "GET", "action": controls[0], "enctype": body,
                       "inputs": [{"name": body, "type": body, "value": body, "placeholder": body}]}],
        });
        let out = redacted(fields, vec![found], false);
        assert_eq!(holders(&out, piece), Vec::<String>::new(), "{label}: key text survived");
        assert_eq!(out["seed"], "[withheld]", "{label}");
        let urls: Vec<_> = out["pages"].as_array().unwrap().iter().map(|p| p["url"].as_str().unwrap().to_owned()).collect();
        for (i, (what, _)) in bad.iter().enumerate() {
            assert_eq!(urls[i], REDACTED, "{label}: {what}");
        }
        assert_eq!(&urls[bad.len()..], controls, "{label}: an ordinary location was withheld");
        // the documented limit: a piece of 15 characters is not recognized
        assert_eq!(out["endpoints"][0]["params"][1], &seg[..15], "{label}");
        assert_eq!(out["endpoints"][0]["params"][0], REDACTED, "{label}");
    }
}

#[test]
fn redaction_builds_its_index_once_per_pass() {
    // 19 keys of about 27 KB each, as at the retention limit, and 200 ordinary locations
    let keys: Vec<SecretFinding> = (0..19)
        .map(|i| finding("private-key", &pem("", "", &noisy_der(100 + i, 20_000), "\n"), "https://e.invalid/app.js"))
        .collect();
    let pages: Vec<_> = (0..200).map(|i| page(&format!("https://e.invalid/p/{i}/some/ordinary/path?x=1"))).collect();
    let started = std::time::Instant::now();
    let out = redacted(serde_json::json!({"pages": pages}), keys, false);
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "redaction took {:?}", started.elapsed());
    assert_eq!(out["pages"][199]["url"], "https://e.invalid/p/199/some/ordinary/path?x=1");
}

// ---- code-review-v1-5: a finding's own location, and another key's text in it ------------------------
#[test]
fn a_finding_keeps_its_own_location_but_not_another_keys_text() {
    // two keys that share their first 60 base64 characters
    let shared = |seed: u64| {
        let mut data = noisy_der(seed, 1200);
        data[7..47].copy_from_slice(&noise(77, 40));
        pem("", "", &data, "\\n")
    };
    let (a, b) = (shared(5), shared(6));
    assert_eq!(body_of(&a)[..60], body_of(&b)[..60]);
    let pct = |k: &str| k.replace('\\', "%5C").replace('+', "%2B").replace(' ', "%20");
    let plus = |k: &str| k.replace('\\', "%5C").replace('+', "%2B").replace(' ', "+");
    let g = gh('p');
    let b_body = body_of(&b).replace('+', "%2B");
    let cases = [
        ("A at its own URL, %20 form", "key", format!("k={}", pct(&a)), true),
        ("A at its own URL, + form", "key", format!("k={}", plus(&a)), true),
        ("A at a URL with its bare body", "key", format!("k={}", body_of(&a).replace('+', "%2B")), true),
        ("A at a URL that also holds one line of B", "key", format!("k={}", &b_body[70..120]), false),
        ("A at a URL that also holds B", "key", format!("k={}&j={}", pct(&a), pct(&b)), false),
        ("A at a URL that also holds an altered B", "key", format!("k={}&j={}", pct(&a), pct(&b).replacen("MII", "M*II", 1)), false),
        ("a GitHub token at a URL with the body of B", "github", format!("k={b_body}"), false),
        ("a GitHub token at an ordinary URL", "github", "q=a+b&path=/assets/js/vendor/application/main".to_owned(), true),
    ];
    for (label, provider, query, kept) in cases {
        let url = format!("https://e.invalid/x?{query}");
        let own = if provider == "key" { finding("private-key", &a, &url) } else { finding("github", &g, &url) };
        let out = redacted(serde_json::json!({}), vec![own, finding("private-key", &b, "https://e.invalid/other.js")], false);
        let got = out["secret_findings"][0]["url"].as_str().unwrap();
        assert_eq!(got == url, kept, "{label}: location is {}", if got == url { "kept" } else { "withheld" });
    }
}

// ---- security-v1-3: values compare without case, in every origin ------------------------------------
#[test]
fn a_value_in_another_case_or_partly_percent_encoded_is_withheld() {
    let id = aws("QNZGKIQY56JQ7WML");
    let g = gh('p');
    let lower_host = format!("https://{}.cdn.invalid/", id.to_ascii_lowercase());
    let fields = serde_json::json!({
        "pages": [page(&lower_host)],
        "forms": [{"url": "https://e.invalid/", "method": "GET", "action": lower_host,
                   "enctype": format!("%67{}", g[1..].to_ascii_lowercase()), "inputs": []}],
    });
    let out = redacted(fields, vec![finding("aws", &id, "https://e.invalid/app.js"), finding("github", &g, "https://e.invalid/app.js")], false);
    assert_eq!(holders(&out, &id), Vec::<String>::new());
    assert_eq!(holders(&out, &g[4..]), Vec::<String>::new());
    assert_eq!(out["forms"][0]["enctype"], REDACTED);
}

#[test]
fn the_request_snapshot_of_a_finding_served_from_a_host_named_by_its_value_is_safe() {
    let id = aws("QNZGKIQY56JQ7WML");
    let lower = id.to_ascii_lowercase();
    let url = format!("https://{lower}.cdn.invalid/x");
    let mut surface: evocrawl::report::AttackSurface = serde_json::from_value(serde_json::json!({
        "seed": "https://example.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    }))
    .unwrap();
    surface.secret_findings = vec![finding("aws", &id, &url)];
    let report = evocrawl::detect::render_passive_surface(surface);
    let shared = &report.findings[0];
    for (what, text) in [("url", &shared.request.url), ("curl", &shared.request.curl), ("endpoint", &shared.endpoint)] {
        assert!(!text.to_ascii_lowercase().contains(&lower), "request snapshot {what} holds the value");
    }
    // the finding's own record keeps its exact location
    assert_eq!(report.surface.secret_findings[0].url, url);
}

// ---- security-v1-5: a `%` in page text is an ordinary character ---------------------------------------
#[test]
fn a_malformed_percent_in_input_text_is_ordinary_and_urls_still_fail_closed() {
    let g = gh('p');
    let input = |name: &str, value: &str, placeholder: &str| serde_json::json!({"name": name, "type": "text", "value": value, "placeholder": placeholder});
    let ordinary = input("rate%", "100% cotton", "50% off");
    let withheld = [
        input(&format!("rate% {g}"), "x", "x"),
        input("x", &format!("100% %67{}", &g[1..]), "x"),
        input("x", "x", &format!("50%\u{20}{}", g.replacen('p', "%70", 1))),
        input("x", "50%25", "x"),
        input("x", "x", "caf%E9"),
    ];
    let mut inputs = vec![ordinary.clone()];
    inputs.extend(withheld.iter().cloned());
    let fields = serde_json::json!({
        "forms": [{"url": "https://e.invalid/", "method": "GET", "action": "https://e.invalid/f", "inputs": inputs}],
        "pages": [page("https://e.invalid/%zz"), page("https://e.invalid/safe%20path")],
    });
    let out = redacted(fields, vec![finding("github", &g, "https://e.invalid/app.js")], false);
    let got = out["forms"][0]["inputs"].as_array().unwrap();
    assert_eq!(got[0], ordinary, "ordinary text was withheld");
    for (i, _) in withheld.iter().enumerate() {
        let row = &got[i + 1];
        let hidden = [&row["name"], &row["value"], &row["placeholder"]].iter().any(|v| *v == REDACTED);
        assert!(hidden, "case {i} was kept: {row}");
        assert_eq!(holders(row, &g[4..]), Vec::<String>::new(), "case {i}");
    }
    assert_eq!(out["pages"][0]["url"], REDACTED, "a malformed escape in a URL cannot be read");
    assert_eq!(out["pages"][1]["url"], "https://e.invalid/safe%20path");
}

// ---- security-v1-1: every string field that page or server content can fill -----------------------------
#[test]
fn a_value_in_any_string_field_of_the_surface_is_withheld() {
    let g = gh('p');
    let t = format!("x{g}y");
    #[allow(unused_mut)]
    let mut fields = serde_json::json!({
        "seed": t,
        "pages": [{"url": t, "status": 200, "auth_state": t}],
        "forms": [{"url": t, "method": t, "action": t, "enctype": t,
                   "inputs": [{"name": t, "type": t, "value": t, "placeholder": t}]}],
        "endpoints": [{"template": t, "params": [t]}],
        "discovered_endpoints": [{"url": t, "method": t, "source": t}],
        "evo": {
            "discovered_forms": [{"url": t, "method": t, "action": t, "enctype": t,
                                  "inputs": [{"name": t, "type": t, "value": t, "placeholder": t}]}],
            "discovered_endpoints": [{"url": t, "method": t, "source": t}],
            "reveal_edges": [{"trigger": t, "revealed": [t]}],
            "execution_xss": [{"url": t, "detail": [t]}],
            "taint_flows": [{"url": t, "source": t, "sink": t, "confidence": "firm"}],
            "dom_capabilities": [{"family": t, "status": t, "reason": t}],
        },
        "target_revision": {"revision_id": t, "asset_fingerprints": [t], "schema_fingerprint": t,
                            "build_headers": {"x-a": t, t.clone(): "v"}, "deployment_id": t,
                            "first_seen": 0, "last_confirmed": 0},
    });
    #[cfg(feature = "proto")]
    {
        let schema = serde_json::json!({
            "field_type": t, "required": true, "min": t, "max": t, "exclusive_min": t, "exclusive_max": t,
            "multiple_of": t, "pattern": t, "enum_values": [t],
            "items": {"field_type": t, "required": false, "min": null, "max": null, "exclusive_min": null,
                      "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [],
                      "items": null, "properties": {}},
            "properties": {t.clone(): {"field_type": "string", "required": false, "min": null, "max": null,
                           "exclusive_min": null, "exclusive_max": null, "multiple_of": null, "pattern": null,
                           "enum_values": [], "items": null, "properties": {}}},
        });
        fields["rest_operations"] = serde_json::json!([{
            "method": t, "path": t, "server": t,
            "params": [{"name": t, "location": t, "required": true}],
            "has_request_body": true, "request_body_media_types": [t], "security": [t], "provenance": [t],
            "reachable": true, "mutating": false, "request_body_schema": schema,
        }]);
        fields["graphql_operations"] = serde_json::json!([{
            "name": t, "op_type": t, "endpoint": t, "args": [{"name": t, "type_name": t, "required": true}],
            "return_type": t, "recovery": t, "schema_existence": true, "operation_reachable": true, "mutating": false,
        }]);
        fields["ws_endpoints"] = serde_json::json!([{
            "url": t, "discovery": t, "subprotocol": t,
            "messages": [{"direction": t, "frame_type": t, "envelope": t, "correlation_id": t}],
        }]);
        fields["soap_operations"] = serde_json::json!([{
            "name": t, "soap_action": t, "endpoint": t, "binding_style": t, "soap_version": t,
            "provenance": [t], "reachable": true,
        }]);
        fields["grpcweb_endpoints"] = serde_json::json!([{
            "service": t, "method": t, "endpoint": t, "content_subtype": t, "schema_coverage": t,
            "reachable": true, "reflect_transport": t,
        }]);
        fields["asyncapi_channels"] = serde_json::json!([{
            "name": t, "address": t, "protocol": t, "action": t, "binding_coverage": t, "reachable": true,
        }]);
        fields["declared_invariants"] = serde_json::json!([{
            "method": t, "path": t, "field": t, "kind": "NumericBounds", "source": "Declared",
            "constraint": {"min": t, t.clone(): [t, {"deep": t}]},
        }]);
    }
    #[cfg(feature = "multistep")]
    {
        fields["declared_flows"] = serde_json::json!([{
            "id": t, "source": "Declared",
            "steps": [{"id": t, "order": 0, "method": t, "url": t, "field": t, "body": t, "privileged": false,
                       "prerequisites": [t], "auth_transition": false,
                       "witness": {"readback_url": t, "sink_class": t}}],
            "variants": [{"id": t, "steps": [t]}],
        }]);
    }
    let out = redacted(fields, vec![finding("github", &g, "https://e.invalid/app.js")], false);
    // Only fixed labels and 64-bit digests keep it: the page's auth label, the revision id, the
    // schema fingerprint and the operator's deployment id.
    let mut kept = holders(&out, &g);
    kept.sort();
    assert_eq!(
        kept,
        [".pages[0].auth_state", ".target_revision.deployment_id", ".target_revision.revision_id", ".target_revision.schema_fingerprint"]
    );
}

// ---- crawl-level closing tests of repair 2 (inside `mod crawl`) -----------------------------------------
mod crawl_two {
    use super::*;
    use evocrawl::crawl::{crawl, CrawlOptions};
    use evocrawl::report::AttackSurface;
    use evocrawl::secretscan::Coverage;
    use std::sync::Arc;

    use crate::common::FixtureServer;

    fn opts() -> CrawlOptions {
        CrawlOptions {
            concurrency: 2,
            max_depth: 1,
            max_pages: 10,
            crawl_timeout: None,
            request_timeout: std::time::Duration::from_secs(10),
            max_redirects: 3,
            scope_hosts: Vec::new(),
            includes: Vec::new(),
            excludes: Vec::new(),
            rate_per_sec: 0,
            respect_robots: false,
            destructive_filter: true,
            destructive_blocklist: evocrawl::destructive::default_blocklist(),
            user_agent: "evocrawl-secretscan-providers/0.1".to_string(),
            auth: evocrawl::auth::Auth::None,
            cookies_txt: None,
            cookies_json: None,
            headers_file: None,
            relogin_max_attempts: 1,
            relogin_backoff: std::time::Duration::from_millis(1),
            relogin_markers: Vec::new(),
            ladder: evocrawl::ladder::LadderConfig::default(),
            evo: None,
            deployment_id: None,
        }
    }

    async fn crawl_page(html: String, seed_suffix: &str) -> (evocrawl::crawl::CrawlReport, AttackSurface) {
        let server = FixtureServer::new().await;
        let page = format!("<!doctype html><html><body>{html}</body></html>");
        server.register("/", Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
        let report = crawl(&format!("{}/{seed_suffix}", server.base_url()), opts()).await.expect("crawl");
        let surface = AttackSurface::from_report(&report);
        (report, surface)
    }

    /// Paths of strings in the surface JSON and the crawl-report JSON that hold `needle`, outside a
    /// finding's own record (which keeps its own exact location).
    fn leaked(report: &evocrawl::crawl::CrawlReport, surface: &AttackSurface, needle: &str) -> Vec<String> {
        let mut out = holders(&serde_json::to_value(surface).unwrap(), needle).into_iter().map(|p| format!("surface{p}")).collect::<Vec<_>>();
        out.extend(holders(&serde_json::to_value(report).unwrap(), needle).into_iter().map(|p| format!("crawl{p}")));
        out
    }

    // ---- security-v1-1: methods taken from page text ------------------------------------------------
    #[tokio::test]
    async fn an_endpoint_method_taken_from_page_text_never_holds_a_value() {
        let (id, g) = (aws("QNZGKIQY56JQ7WML"), gh('p'));
        let slack = format!("xoxb-a-{}", "a".repeat(33_000));
        let rows = [
            ("data-method", format!("<script>k=\"{id}\"</script><div data-endpoint=\"/a\" data-method=\"{id}\"></div>"), id.clone(), Coverage::Complete),
            ("xhr open", format!("<script>k=\"{g}\";x.open(\"{g}\",\"/a\")</script>"), g[4..].to_owned(), Coverage::Complete),
            ("partial surface", format!("<script>var a=\"{slack}\"</script><div data-endpoint=\"/a\" data-method=\"{id}\"></div>"), id.clone(), Coverage::Partial),
        ];
        for (label, html, needle, coverage) in rows {
            let (report, surface) = crawl_page(html, "").await;
            assert_eq!(surface.secret_coverage, coverage, "{label}");
            let found = leaked(&report, &surface, &needle);
            assert!(found.iter().all(|p| !p.contains("secret_findings")), "{label}: {found:?}");
            assert!(found.is_empty(), "{label}: the value reached {found:?}");
        }
        // control: ordinary methods survive while findings exist
        let (report, surface) = crawl_page(format!("<script>k=\"{id}\";x.open(\"post\",\"/a\");fetch(\"/b\")</script>"), "").await;
        let methods: Vec<_> = surface.discovered_endpoints.iter().map(|e| e.method.as_str()).collect();
        assert!(methods.contains(&"POST") && methods.contains(&"GET"), "{methods:?}");
        assert!(report.discovered_endpoints.iter().any(|e| e.method == "POST"));
        let json = serde_json::to_value(&report).unwrap()["discovered_endpoints"].to_string();
        assert!(json.contains("POST"), "{json}");
    }

    // ---- security-v1-2: key text in a crawl ---------------------------------------------------------
    #[tokio::test]
    async fn key_text_without_a_header_stays_out_of_every_crawl_field() {
        let k = noisy_key(4);
        let b = body_of(&k);
        let enc = b.replace('+', "%2B");
        let needle = &b[10..40];
        let array = noisy_key(3);
        let body = body_of(&array);
        let (one, two) = (&body[..64], format!("/{}", &body[64..127]));
        let seg = body.split(|c: char| !c.is_ascii_alphanumeric()).max_by_key(|s| s.len()).unwrap();
        let path = format!("{BEGIN_LINE}{one}/{}/7/{}{END_LINE}", &seg[..16], &body[200..264]);
        let rows: Vec<(&str, String, String, String)> = vec![
            ("array join", format!("<script>k=[\"{BEGIN_LINE}\",\"{one}\",\"{two}\",\"{END_LINE}\"].join(\"\\n\")</script>"), String::new(), two[1..].to_owned()),
            ("form path segment", format!("<script>k=\"{array}\"</script><form action=\"/k/{path}\"></form>"), String::new(), seg[..16].to_owned()),
            ("body in a link", format!("<script>k=\"{k}\"</script><a href=\"/x?k={enc}\">x</a>"), String::new(), needle.to_owned()),
            ("body in the seed", format!("<script>k=\"{k}\"</script>"), format!("?k={enc}"), needle.to_owned()),
            (
                "body in form attributes",
                format!("<script>k=\"{k}\"</script><form enctype=\"{b}\" method=\"{b}\"><input type=\"{b}\" name=\"{b}\" value=\"{b}\" placeholder=\"{b}\"></form>"),
                String::new(),
                needle.to_owned(),
            ),
            (
                "service account key without header",
                format!("<script>k={}</script><a href=\"/x?k={enc}\">x</a>", sa("", "", &b, "")),
                String::new(),
                needle.to_owned(),
            ),
            (
                "service account key with escaped slashes",
                format!("<script>k={}</script><a href=\"/x?k={enc}\">x</a>", sa("", "", &k.replace('/', "\\/"), "")),
                String::new(),
                needle.to_owned(),
            ),
        ];
        // providers-code-review-v2-1: a key string that starts with a non-ASCII character
        let mut rows = rows;
        for (name, lead) in [("byte-order mark", "\u{feff}"), ("no-break space", "\u{a0}"), ("curly quote", "\u{201c}")] {
            let label = |what: &str| -> &'static str { Box::leak(format!("{name}, {what}").into_boxed_str()) };
            rows.push((
                label("PEM, body in a link"),
                format!("<script>k={}</script><a href=\"/x?k={enc}\">x</a>", sa("", "", &format!("{lead}{k}"), "")),
                String::new(),
                needle.to_owned(),
            ));
            rows.push((
                label("no header, body in the seed"),
                format!("<script>k={}</script>", sa("", "", &format!("{lead}{b}"), "")),
                format!("?k={enc}"),
                needle.to_owned(),
            ));
            rows.push((
                label("no header, body in a form value"),
                format!("<script>k={}</script><form><input name=\"n\" value=\"{b}\"></form>", sa("", "", &format!("{lead}{b}"), "")),
                String::new(),
                needle.to_owned(),
            ));
        }
        for (label, html, suffix, needle) in rows {
            let (report, surface) = crawl_page(html, &suffix).await;
            assert!(!surface.secret_findings.is_empty(), "{label}: the key itself is reported");
            assert_eq!(surface.secret_coverage, Coverage::Complete, "{label}");
            let found: Vec<_> = leaked(&report, &surface, &needle).into_iter().filter(|p| !p.contains("secret_findings")).collect();
            assert!(found.is_empty(), "{label}: key text reached {found:?}");
        }
    }

    // ---- security-v1-3: value text in another case --------------------------------------------------
    #[tokio::test]
    async fn a_value_as_a_host_name_or_in_a_partly_encoded_attribute_is_withheld() {
        let (id, g) = (aws("QNZGKIQY56JQ7WML"), gh('p'));
        let rows = [
            ("host name", format!("<script>k=\"{id}\"</script><form action=\"https://{id}.cdn.invalid/\"></form>"), id.clone()),
            ("encoded enctype", format!("<script>k=\"{g}\"</script><form action=\"/f\" enctype=\"{}\"></form>", g.replacen('p', "%70", 1)), g[4..].to_owned()),
            ("encoded enctype, AWS", format!("<script>k=\"{id}\"</script><form action=\"/f\" enctype=\"{}\"></form>", id.replacen('A', "%41", 1)), id[1..].to_owned()),
        ];
        for (label, html, needle) in rows {
            let (report, surface) = crawl_page(html, "").await;
            assert!(!surface.secret_findings.is_empty(), "{label}");
            let found = leaked(&report, &surface, &needle);
            assert!(found.is_empty(), "{label}: the value reached {found:?}");
        }
    }

    // ---- code-review-v1-4 and security-v1-4: a cap that drops a candidate sets the flag -------------
    fn nested(depth: usize, before: &str, after: &str) -> String {
        format!("{{{before}\"a\":{}{}{after}}}", "{".repeat(depth), "}".repeat(depth))
    }

    #[tokio::test]
    async fn an_object_dropped_at_the_nesting_cap_sets_the_partial_flag_in_both_member_orders() {
        let type_first = nested(65_536, "\"type\":\"service_account\",", ",\"private_key\":\"opaque\"");
        let both_after = nested(65_536, "", ",\"type\":\"service_account\",\"private_key\":\"opaque\"");
        for (label, object) in [("type before the nested part, key after", type_first), ("both members after it", both_after)] {
            let (_, surface) = crawl_page(format!("<script>var c={object};</script>"), "").await;
            assert_eq!(surface.secret_coverage, Coverage::Partial, "{label}");
        }
    }

    #[tokio::test]
    async fn a_pem_block_over_the_size_cap_sets_the_flag_only_when_it_would_be_reported() {
        let lines = |width: usize, bytes: usize| {
            let line = "Ab3/".repeat(width / 4);
            format!("k='{BEGIN_LINE}\\n{}{END_LINE}'", format!("{line}\\n").repeat(bytes / (width + 2)))
        };
        let apart = |comment: &str| format!("h=\"{BEGIN_LINE}\";{comment}{}f=\"{END_LINE}\"", "var a=1;".repeat(9000));
        // 296 bytes of clean base64 lines, then code: not key text, whatever its first 296 bytes look like
        let clean_start = format!("h=\"{BEGIN_LINE}\\n{}\";{}f=\"{END_LINE}\"", "AAAA\\n".repeat(100), "var a=1;".repeat(9000));
        let rows = [
            ("32-character lines, 20 KB", lines(32, 20_000), Coverage::Complete, true),
            ("32-character lines, 70 KB", lines(32, 70_000), Coverage::Partial, false),
            ("64-character lines, 70 KB", lines(64, 70_000), Coverage::Partial, false),
            ("constants 70 KB apart", apart(""), Coverage::Complete, false),
            ("constants 70 KB apart, comment after the header", apart(" // the header text of every exported key\n"), Coverage::Complete, false),
            ("clean start, code after it", clean_start, Coverage::Complete, false),
        ];
        for (label, script, coverage, reported) in rows {
            let (_, surface) = crawl_page(format!("<script>{script}</script>"), "").await;
            assert_eq!(surface.secret_coverage, coverage, "{label}");
            assert_eq!(!surface.secret_findings.is_empty(), reported, "{label}");
        }
    }
}


// ======================= repair 3: closing tests for the verification-2 findings ===================

// ---- providers-code-review-v2-2: a key reported in two forms keeps its own location ------------------
#[test]
fn a_key_reported_in_two_forms_keeps_its_own_location_but_not_a_third_keys_text() {
    let pct = |k: &str| k.replace('\\', "%5C").replace('+', "%2B").replace(' ', "%20");
    let escaped = noisy_key(21);
    let real_breaks = escaped.replace("\\n", "\n");
    assert_ne!(real_breaks, escaped);
    let third = noisy_key(22);
    let url = |query: String| format!("https://e.invalid/x?{query}");
    let keep = |own: SecretFinding, others: Vec<SecretFinding>| -> bool {
        let at = own.url.clone();
        let mut all = vec![own];
        all.extend(others);
        redacted(serde_json::json!({}), all, false)["secret_findings"][0]["url"] == at.as_str()
    };
    // a key with real line breaks, at a URL that holds it with `\n` escapes, also reported in that form
    let own = finding("private-key", &real_breaks, &url(format!("k={}", pct(&escaped))));
    let twin = finding("private-key", &escaped, "https://e.invalid/other.js");
    assert!(keep(own.clone(), vec![twin.clone()]), "its own text in the other form withheld the location");
    // control: another key's text in the same location still withholds it
    let mut with_third = own.clone();
    with_third.url = url(format!("k={}&j={}", pct(&escaped), pct(&third)));
    assert!(!keep(with_third, vec![twin, finding("private-key", &third, "https://e.invalid/third.js")]));
    // a service-account object at a URL that holds its own key, while that key is also reported
    let object = sa("", "", &escaped, "");
    let own = finding("gcp", &object, &url(format!("k={}", pct(&escaped))));
    let key = finding("private-key", &escaped, "https://e.invalid/other.js");
    assert!(keep(own.clone(), vec![key.clone()]), "the object's own key withheld its location");
    let mut with_third = own;
    with_third.url = url(format!("k={}&j={}", pct(&escaped), pct(&third)));
    assert!(!keep(with_third, vec![key, finding("private-key", &third, "https://e.invalid/third.js")]));
}

// ---- providers-code-review-v2-3: the own-key range ends at the first END line --------------------------
#[test]
fn a_second_firm_key_in_the_own_string_stays_firm_when_the_first_is_broken_by_escapes() {
    // the first key's decoded text is a valid key, but its raw text has a `\uXXXX` escape every 29
    // characters, so no 40-character run and no clean base64 block exists in the raw text
    let first = body_of(&noisy_key(31));
    let broken: String = first
        .chars()
        .enumerate()
        .map(|(i, c)| if i % 29 == 0 { format!("\\u{:04x}", c as u32) } else { c.to_string() })
        .collect();
    let first_key = format!("{BEGIN_LINE}\\n{broken}\\n{END_LINE}");
    let second = noisy_key(32);
    let body = format!("var c={};", sa("", "", &format!("{first_key}\\n{second}"), ""));
    assert_eq!(kinds(&body), [("gcp".into(), Confidence::Firm), ("private-key".into(), Confidence::Firm)]);
    assert_eq!(key_values(&body), [second.as_str()]);
}

// ---- providers-code-review-v3-1: the own key is decided by the decoded string ---------------------------
#[test]
fn a_second_firm_key_stays_firm_when_a_line_of_the_first_is_written_with_escapes() {
    let esc = |line: &str| line.replace("PRIVATE KEY", "PRIVATE\\u0020KEY");
    let second = noisy_key(42);
    let first_body = body_of(&noisy_key(41));
    // the object's own key is the first key of the decoded string, whichever of its lines is escaped
    for (label, begin, end) in [
        ("END escaped", BEGIN_LINE.to_owned(), esc(END_LINE)),
        ("BEGIN escaped", esc(BEGIN_LINE), END_LINE.to_owned()),
        ("both escaped", esc(BEGIN_LINE), esc(END_LINE)),
    ] {
        let first = format!("{begin}\\n{first_body}\\n{end}");
        let alone = format!("var c={};", sa("", "", &first, ""));
        assert_eq!(kinds(&alone), [("gcp".into(), Confidence::Firm)], "{label}: an own key alone is no separate finding");
        let both = format!("var c={};", sa("", "", &format!("{first}\\n{second}"), ""));
        assert_eq!(kinds(&both), [("gcp".into(), Confidence::Firm), ("private-key".into(), Confidence::Firm)], "{label}");
        assert_eq!(key_values(&both), [second.as_str()], "{label}");
    }
}

// ---- providers-security-v3-3: one-character own key strings cannot erase another key's text ------------
#[test]
fn one_character_own_key_strings_do_not_uncover_another_keys_body_in_the_location() {
    let other = noisy_key(51);
    let url = format!("https://e.invalid/x?k={}", body_of(&other).replace('+', "%2B").replace('/', "%2F"));
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let members: String = alphabet.chars().map(|c| format!("\"private_key\":\"{c}\",")).collect();
    let object = format!("{{\"type\":\"service_account\",{members}\"client_email\":\"s@x.invalid\"}}");
    let out = redacted(
        serde_json::json!({}),
        vec![finding("gcp", &object, &url), finding("private-key", &other, "https://e.invalid/other.js")],
        false,
    );
    assert!(out["secret_findings"][0]["url"] == REDACTED, "another key's body stayed in the location");
}

// ---- code-review-v4-2: another object with a very short key string is compared with the location ------
#[test]
fn another_object_with_a_one_character_key_string_is_not_a_second_form_of_this_key() {
    let other = noisy_key(51);
    assert!(other.contains('x'), "the fixture key needs the letter the other object holds");
    let object = r#"{"type":"service_account","private_key":"x","client_email":"s@x.invalid"}"#;
    let encoded: String = object.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect();
    let out = redacted(
        serde_json::json!({}),
        vec![finding("gcp", object, "https://e.invalid/app.js"), finding("private-key", &other, &format!("https://e.invalid/x?o={encoded}"))],
        false,
    );
    assert!(out["secret_findings"][1]["url"] == REDACTED, "the location holds another object and was kept");
}

// ---- providers-code-review-v3-2: values chosen against the node hash cost no more than ordinary ones ----
/// Sixteen key-shaped values of about 32 KB each. With `evil`, every trie edge is chosen to fall low in a
/// table of 2^20 slots under the multiplicative mix of the former `NodeHash` (replicated here only to
/// choose input); without it the text is pseudo-random.
fn values_chosen_against_the_former_hash(evil: bool) -> Vec<String> {
    const LOW: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789+/";
    let slot = |node: u64, byte: u8| {
        let mixed = (node << 8 | u64::from(byte)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (mixed ^ (mixed >> 32)) & 0xf_ffff
    };
    let mut node = 27u64;
    (0..16)
        .map(|i| {
            let mut body = vec![LOW[i]];
            node += 1;
            while body.len() < 32_300 - 27 - 25 {
                let at = node;
                let pseudo = LOW[(at.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % LOW.len()];
                body.push(if evil { *LOW.iter().min_by_key(|b| slot(at, **b)).unwrap() } else { pseudo });
                node += 1;
            }
            node += 25;
            format!("{BEGIN_LINE}{}{END_LINE}", String::from_utf8(body).unwrap())
        })
        .collect()
}

#[test]
fn values_chosen_against_the_matcher_hash_are_redacted_in_the_time_of_ordinary_ones() {
    for evil in [false, true] {
        let values = values_chosen_against_the_former_hash(evil);
        let findings: Vec<SecretFinding> =
            values.iter().enumerate().map(|(i, v)| finding("private-key", v, &format!("https://e.invalid/{i}.js"))).collect();
        // near misses of every value: the search keeps falling back along the failure links
        let near: String = values.iter().map(|v| format!("{}~", &v[..v.len() - 6])).collect();
        let attribute = near.repeat((256 * 1024) / near.len() + 1);
        let fields = serde_json::json!({"forms": [{
            "url": "https://e.invalid/", "method": "GET", "action": "https://e.invalid/f", "enctype": attribute, "inputs": [],
        }]});
        let started = std::time::Instant::now();
        let _ = redacted(fields, findings, false);
        assert!(started.elapsed() < std::time::Duration::from_secs(8), "evil={evil}: redaction took {:?}", started.elapsed());
    }
}

// ---- providers-code-review-v2-4: `%` in recovered schemas and constraints is an ordinary character ----
#[cfg(feature = "proto")]
#[test]
fn schema_and_constraint_text_keeps_a_malformed_percent_and_withheld_names_stay_distinct() {
    let g = gh('p');
    let leaf = |pattern: serde_json::Value, values: serde_json::Value| {
        serde_json::json!({"field_type": "string", "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": pattern, "enum_values": values, "items": null,
            "properties": {}})
    };
    let mut schema = leaf(serde_json::json!("^[0-9]+%$"), serde_json::json!(["b%", format!("c{g}")]));
    schema["properties"] = serde_json::json!({
        "rate%": leaf(serde_json::Value::Null, serde_json::json!([])),
        format!("a{g}"): leaf(serde_json::Value::Null, serde_json::json!([])),
        format!("b{g}"): leaf(serde_json::Value::Null, serde_json::json!([])),
        "plain": leaf(serde_json::Value::Null, serde_json::json!([])),
    });
    let fields = serde_json::json!({
        "rest_operations": [{
            "method": "POST", "path": "/p", "server": "https://e.invalid/", "params": [], "has_request_body": true,
            "request_body_media_types": [], "security": [], "provenance": [], "reachable": true, "mutating": false,
            "request_body_schema": schema,
        }],
        "declared_invariants": [{
            "method": "POST", "path": "/p", "field": "f", "kind": "NumericBounds", "source": "Declared",
            "constraint": {"pattern": "^[0-9]+%$", "rate%": "50% off", format!("x{g}"): 1, format!("y{g}"): 2},
        }],
    });
    let out = redacted(fields, vec![finding("github", &g, "https://e.invalid/app.js")], false);
    let schema = &out["rest_operations"][0]["request_body_schema"];
    assert_eq!(schema["pattern"], "^[0-9]+%$");
    assert_eq!(schema["enum_values"][0], "b%");
    assert_eq!(schema["enum_values"][1], REDACTED);
    let names: Vec<&str> = schema["properties"].as_object().unwrap().keys().map(String::as_str).collect();
    assert!(names.contains(&"rate%") && names.contains(&"plain"), "{names:?}");
    assert_eq!(names.len(), 4, "two withheld property names must stay two entries: {names:?}");
    let constraint = out["declared_invariants"][0]["constraint"].as_object().unwrap();
    assert_eq!(constraint["pattern"], "^[0-9]+%$");
    assert_eq!(constraint["rate%"], "50% off");
    assert_eq!(constraint.len(), 4, "two withheld keys must stay two entries");
    assert_eq!(holders(&out, &g[4..]), Vec::<String>::new());
}

// ---- providers-security-v2-1: an upper-case marker as a host name on a partial surface ---------------
#[test]
fn a_dropped_id_served_as_a_host_name_is_withheld_on_a_partial_surface_and_ordinary_hosts_are_not() {
    let id = aws("QNZGKIQY56JQ7WML");
    let twilio = format!("{}{}", "SK", "0123456789abcdef0123456789ABCDEF");
    let admitted = finding("github", &gh('p'), "https://e.invalid/app.js");
    let withheld = [
        format!("https://{}.apps.invalid/", id.to_ascii_lowercase()),
        format!("https://{}.apps.invalid/x", id.replacen("ASIA", "AKIA", 1).to_ascii_lowercase()),
        format!("https://cdn.{}/x", twilio.to_ascii_lowercase()),
    ];
    let kept = ["https://asia.example/", "https://sk.example/", "https://skills.example/a", "https://akia-store.example/", "https://e.invalid/safe"];
    let urls: Vec<String> = withheld.iter().cloned().chain(kept.iter().map(|u| (*u).to_owned())).collect();
    let mut findings = vec![admitted.clone()];
    findings.extend(urls.iter().map(|url| SecretFinding { url: url.clone(), ..admitted.clone() }));
    let out = redacted(serde_json::json!({}), findings, true);
    for (i, url) in urls.iter().enumerate() {
        let got = out["secret_findings"][i + 1]["url"].as_str().unwrap();
        assert_eq!(got == url, i >= withheld.len(), "{url}: location is {}", if got == url { "kept" } else { "withheld" });
    }
}

// ---- redaction time: proportional to locations plus values -------------------------------------------
#[test]
fn redaction_time_does_not_grow_with_the_product_of_attribute_and_values() {
    // 4,000 short values and one 2 MiB attribute; a pass costs 38 s per MiB when it compares each value
    let values: Vec<String> = (0..4000).map(|i| format!("{}{:0>36}", "ghp_", i)).collect();
    let findings: Vec<SecretFinding> = values.iter().map(|v| finding("github", v, "https://e.invalid/app.js")).collect();
    // every chunk shares a 36-character prefix with most of the values
    let chunk = format!("{}{}x ", "ghp_", "0".repeat(32));
    let attribute = chunk.repeat(2 * 1024 * 1024 / chunk.len());
    let fields = serde_json::json!({"forms": [{
        "url": "https://e.invalid/", "method": "GET", "action": "https://e.invalid/f", "enctype": attribute,
        "inputs": [{"name": "n", "type": "text", "value": values[2500], "placeholder": "ordinary"}],
    }]});
    let started = std::time::Instant::now();
    let out = redacted(fields, findings, false);
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "redaction took {:?}", started.elapsed());
    assert_eq!(out["forms"][0]["enctype"], attribute.as_str(), "an ordinary attribute was withheld");
    assert_eq!(out["forms"][0]["inputs"][0]["value"], REDACTED);
    assert_eq!(out["forms"][0]["inputs"][0]["placeholder"], "ordinary");
}

// ---- security-v4-4: an object hides only the key that its parser value is -----------------------------
#[test]
fn a_service_account_object_hides_only_the_key_its_parser_returns() {
    // two valid keys; the second member's name is written with an escape, so a JSON parser takes it
    // (the last `private_key`) while a raw search finds the first
    let mut other = der();
    other[8] = 1;
    let first = serde_json::to_string(&pem("", "", &der(), "\n")).unwrap();
    let second = serde_json::to_string(&pem("", "", &other, "\n")).unwrap();
    let object = format!(
        r#"{{"type":"service_account","private_key_id":"a","client_email":"e@x.invalid","private_key":{first},"private\u005fkey":{second}}}"#
    );
    let found = scan(&format!("var c={object};"));
    let kinds: Vec<_> = found.iter().map(|f| (f.provider.as_str(), f.confidence)).collect();
    // the raw first key is not the object's key, so the object is Tentative and hides nothing
    assert_eq!(kinds, [("gcp", Confidence::Tentative), ("private-key", Confidence::Firm), ("private-key", Confidence::Firm)]);
    let line = |key: &str| key.trim_matches('"').split("\\n").nth(1).unwrap().to_owned();
    assert!(found[1].value.expose().contains(&line(&first)), "the first key keeps its own finding");
    assert!(found[2].value.expose().contains(&line(&second)), "the second key keeps its own finding");
}

// ---- code-review-v5-3: an escaped surrogate pair outside the key block keeps the object Firm -----------
#[test]
fn an_escaped_surrogate_pair_outside_the_key_block_keeps_the_object_firm() {
    let key = pem("", "", &der(), "\\n");
    for (before, after) in [("\\ud83d\\udd11 ", ""), ("", " \\ud83d\\udd11")] {
        let object = format!(
            r#"{{"type":"service_account","private_key_id":"a","client_email":"e@x.invalid","private_key":"{before}{key}{after}"}}"#
        );
        let found = scan(&format!("var c={object};"));
        let kinds: Vec<_> = found.iter().map(|f| (f.provider.as_str(), f.confidence)).collect();
        assert_eq!(kinds, [("gcp", Confidence::Firm)], "pair {before:?} {after:?}");
    }
}

/// An answer field name comes from the site, like a property name of a body.
#[cfg(feature = "proto")]
#[test]
fn a_credential_in_an_answer_field_name_is_withheld() {
    let g = gh('p');
    let fields = serde_json::json!({
        "rest_operations": [{
            "method": "POST", "path": "/p", "server": "https://e.invalid/", "params": [], "has_request_body": true,
            "request_body_media_types": [], "security": [], "provenance": [], "reachable": true, "mutating": false,
            "answer_fields": {format!("a{g}"): "string", format!("b{g}"): "string", "plain": "boolean"},
        }],
    });
    let out = redacted(fields, vec![finding("github", &g, "https://e.invalid/app.js")], false);
    let names = out["rest_operations"][0]["answer_fields"].as_object().unwrap();
    assert_eq!((names.len(), names["plain"].as_str()), (3, Some("boolean")), "{names:?}");
    // `holders` reads the values only, and these are names
    assert!(!names.keys().any(|name| name.contains(&g[4..])), "{names:?}");
}
