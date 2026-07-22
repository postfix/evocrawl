//! v16.0 P93 (H2DESYNC-02 / SEC-18, Branch B) — the source-scoped NO-SMUGGLING-PREFIX assertion.
//!
//! The P91 H2DESYNC-02 feasibility spike recorded a typed `gate_result: verdict: infeasible` (the
//! transmit side is walled). Per the ROADMAP's Branch B, P93 builds NO tunnelling oracle: the
//! `tunnelling` family renders `Unavailable` citing the P91 verdict + wall proof. This test is the
//! architectural proof that the branch was honoured — a static scan over `src/detect/**` asserting
//! that NO code constructs a smuggling primitive:
//!
//!   (1) NO raw `h2` frame control anywhere under `src/detect/**` — `SendStream` / `send_data(` /
//!       `send_trailers(` / `h2::client` / `h2::server`. Every send an oracle causes rides the ONE
//!       gated well-behaved reqwest→hyper→h2 door in `harness.rs`; a raw `h2` codec in `detect::`
//!       would be a banned second egress. This is the "no raw h2 SendStream framing" clause.
//!   (2) NO queueable-request-prefix builder inside the `src/detect/h2desync/**` family — no raw
//!       `\r\n` CRLF wire bytes. (The CRLF-response-splitting oracle in
//!       `src/detect/header_injection.rs` legitimately injects `\r\n` PAYLOADS through the gated
//!       door as query-param values — a different CWE-113 family, NOT a queued h2→h1 tunnel prefix
//!       — so clause (2) is scoped to the h2desync family, where no legit code emits raw wire bytes.)
//!
//! SEC-18 safe-by-construction, Branch B = ARCHITECTURALLY ABSENT: there is no third-party-poisoning
//! path because there is no smuggling code. This scan makes that a build-time invariant.
//!
//! **Genuinely fireable** (mirrors every `tests/sec_regression.rs` send-monopoly scan): the
//! `#[cfg(feature = "test-bypass")]` `_h2desync_smuggle_prefix_control` in
//! `src/detect/h2desync/mod.rs` carries BOTH banned shapes. On default / `--features h2probe` builds
//! the scanner recognises the control attribute and excludes it (PASS). Under `--features
//! test-bypass` the control counts as a violation (FAIL) — proving the scan catches a smuggling
//! primitive planted in the family. Not feature-gated: the source scan runs on every `cargo test`.
//!
//!   cargo test --test h2desync_no_smuggle

/// Raw `h2` frame-control tokens — a smuggling primitive requires raw stream/frame writes the gated
/// well-behaved client never performs. Banned across ALL of `src/detect/**`.
const RAW_H2_FRAMING: &[&str] = &[
    "SendStream",
    "send_data(",
    "send_trailers(",
    "h2::client",
    "h2::server",
];

/// The raw CRLF wire escape — a queueable request-line prefix builder. Banned inside the
/// `src/detect/h2desync/**` family only (see the module doc: `header_injection.rs` uses it legitly).
const CRLF_WIRE: &str = "\\r\\n";

/// Recursively collect every `.rs` file under `dir`.
fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read detect dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Scan one source file for the given banned `tokens`, returning `(real, control)` violation lines.
/// A `#[cfg(feature = "test-bypass")]`-guarded function is the NEGATIVE CONTROL: its banned tokens go
/// to `control` (so the scan FIRES under `test-bypass` and is inert otherwise). Comment lines are
/// skipped (doc comments name the banned tokens in prose).
fn scan_file(path: &std::path::Path, tokens: &[&str]) -> (Vec<String>, Vec<String>) {
    let source = std::fs::read_to_string(path).expect("read detect file");
    let mut real = Vec::new();
    let mut control = Vec::new();
    let mut pending = false;
    let mut in_control = false;
    let mut depth: i32 = 0;
    let mut opened = false;

    for (lineno, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("*") || t.starts_with("/*") {
            continue;
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending = true;
            continue;
        }
        if pending && t.contains("fn ") {
            in_control = true;
            pending = false;
            depth = 0;
            opened = false;
        }
        let hit = tokens.iter().any(|tok| t.contains(tok));
        if in_control {
            if hit {
                control.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
            }
            let opens = t.matches('{').count() as i32;
            let closes = t.matches('}').count() as i32;
            depth += opens - closes;
            if opens > 0 {
                opened = true;
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        } else if hit {
            real.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
        }
    }
    (real, control)
}

/// SC1 / SEC-18 (Branch B): no code under `src/detect/**` constructs a smuggling prefix — no raw
/// `h2` frame control anywhere, no raw CRLF request-line prefix inside the `h2desync` family. The
/// tunnelling oracle is architecturally ABSENT (P91 infeasible verdict). Fireable: `--features
/// test-bypass` compiles the `_h2desync_smuggle_prefix_control`, which this scan then counts.
#[test]
fn no_smuggling_prefix_in_detect() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let detect_dir = manifest.join("src/detect");
    let h2desync_dir = detect_dir.join("h2desync");

    // The h2desync family MUST exist by P93 (P92 created it) — never a vacuous pass.
    assert!(
        h2desync_dir.exists(),
        "src/detect/h2desync must exist by P93 (created in P92)"
    );

    let mut detect_files = Vec::new();
    collect_rs_files(&detect_dir, &mut detect_files);

    // (1) raw h2 frame control banned across ALL of src/detect/**.
    let mut real_framing = Vec::new();
    let mut control_framing = Vec::new();
    for f in &detect_files {
        let (r, c) = scan_file(f, RAW_H2_FRAMING);
        real_framing.extend(r);
        control_framing.extend(c);
    }

    // (2) raw CRLF wire prefix banned inside src/detect/h2desync/** only.
    let crlf_tokens = [CRLF_WIRE];
    let mut real_crlf = Vec::new();
    let mut control_crlf = Vec::new();
    for f in detect_files.iter().filter(|f| f.starts_with(&h2desync_dir)) {
        let (r, c) = scan_file(f, &crlf_tokens);
        real_crlf.extend(r);
        control_crlf.extend(c);
    }

    // No REAL (non-control) smuggling primitive may ever appear — Branch B built no oracle.
    let mut violations = real_framing;
    violations.extend(real_crlf);

    // Sanity: the planted `_h2desync_smuggle_prefix_control` MUST be present on disk (its banned
    // shapes land in the control bucket) so this scan is genuinely fireable, never vacuous. The
    // control source is always on disk regardless of feature flags.
    let control_hits = control_framing.len() + control_crlf.len();
    assert!(
        control_hits > 0,
        "expected the `_h2desync_smuggle_prefix_control` negative control in src/detect/h2desync/mod.rs"
    );

    // Real violations always fail. The control counts ONLY under `--features test-bypass`, making
    // the scan fire on a deliberately-planted smuggling primitive (mirrors `review03_…`).
    if cfg!(feature = "test-bypass") {
        violations.extend(control_framing);
        violations.extend(control_crlf);
    }
    assert!(
        violations.is_empty(),
        "smuggling primitive found under src/detect/** — Branch B (P91 infeasible) builds NO oracle:\n{}",
        violations.join("\n")
    );
}
