//! SEC-09 / [RT:B1] — the dedicated `src/oast/` send-monopoly carve-out gate + firing negative
//! control.
//!
//! The shipped probe send-monopoly source-scan (`tests/sec_regression.rs`, `sources=[detect,evo]`,
//! plus the protocol scan) does NOT see `src/oast/`. The collaborator's OWN register/poll/deregister
//! outbound is the ONE deliberate, audited extension to the send monopoly — but it must be **confined
//! and origin-locked**, not an unmonitored hole. This gate scans `src/oast/**` and asserts NO
//! HTTP-client token (`reqwest` / `.send(` / `.execute(`) appears OUTSIDE the sanctioned
//! `interactsh.rs` (which lands in P48; in P46 there is ZERO such token anywhere in `src/oast/`).
//!
//! Fireable: `src/oast/mod.rs` carries a `#[cfg(feature = "test-bypass")] _oast_bypass_direct_send`
//! NEGATIVE CONTROL; under `--features oast,test-bypass` the scan counts it as a violation (FAIL),
//! proving the gate catches a rogue direct-reqwest bypass inside `src/oast/`. Any real direct-HTTP
//! line outside the sanctioned file fails on every build.
//!
//! Reads source TEXT (not compiled code), so it runs on the default `cargo test`.

/// The single sanctioned HTTP-client file inside `src/oast/` (the origin-locked interactsh client,
/// landing in P48). Its `reqwest` usage is the audited carve-out; the exactly-one-client + origin-lock
/// assertion over its contents is added in P48 when the file exists.
const SANCTIONED: &str = "interactsh.rs";

/// Scan one `src/oast/**` source file → `(real_violations, control_violations)`. Mirrors the
/// `sec_regression.rs` detect/evo/protocol scanners: skips comments, extracts the
/// `#[cfg(feature = "test-bypass")]` control block so the scan can FIRE under that feature.
fn scan_oast_file(path: &std::path::Path, is_sanctioned: bool) -> (Vec<String>, Vec<String>) {
    let source = std::fs::read_to_string(path).expect("read oast file");
    let mut real = Vec::new();
    let mut control = Vec::new();
    let mut pending_control = false;
    let mut in_control = false;
    for (lineno, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") {
            continue; // skip comments (doc comments mention reqwest in prose)
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending_control = true;
            continue;
        }
        let has_token =
            t.contains("reqwest") || t.contains(".send(") || t.contains(".execute(");
        if pending_control {
            // The next item after the cfg attr is the control fn; mark the region.
            in_control = true;
            pending_control = false;
        }
        if in_control {
            if has_token {
                control.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
            }
            // A blank line after the control body ends the region (the control is a small fn).
            if t == "}" {
                in_control = false;
            }
            continue;
        }
        if has_token && !is_sanctioned {
            real.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
        }
    }
    (real, control)
}

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    for entry in std::fs::read_dir(dir).expect("read_dir oast") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// [RT:B1] The `src/oast/` carve-out: no HTTP-client token outside the sanctioned `interactsh.rs`;
/// fireable under `--features oast,test-bypass` via `_oast_bypass_direct_send`.
#[test]
fn oast_send_monopoly_carveout_confined_to_interactsh() {
    let oast_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/oast");
    // The oast module is a v8 deliverable; if it were ever removed, fail loudly rather than pass.
    assert!(
        oast_dir.is_dir(),
        "src/oast/ must exist (v8 OAST module): {}",
        oast_dir.display()
    );

    let mut files: Vec<std::path::PathBuf> = Vec::new();
    collect_rs_files(&oast_dir, &mut files);
    assert!(!files.is_empty(), "src/oast/ has source files to scan");

    // Coverage assertion: the scan actually covered the module root.
    let scanned: Vec<String> = files
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        scanned.iter().any(|f| f == "mod.rs"),
        "oast send-monopoly scan must cover src/oast/mod.rs (found: {scanned:?})"
    );

    let mut real = Vec::new();
    let mut control = Vec::new();
    for f in &files {
        let is_sanctioned = f.file_name().and_then(|n| n.to_str()) == Some(SANCTIONED);
        let (mut r, mut c) = scan_oast_file(f, is_sanctioned);
        real.append(&mut r);
        control.append(&mut c);
    }

    // The monopoly check: real violations always fail; the control counts ONLY when compiled in
    // (`--features test-bypass`), making the check genuinely fireable on a deliberate bypass.
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        assert!(
            !control.is_empty(),
            "under test-bypass the _oast_bypass_direct_send control must be present + detected"
        );
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "send-monopoly carve-out violated — src/oast/ code outside {SANCTIONED} reaches an HTTP \
         client directly:\n{}",
        violations.join("\n")
    );
}

/// [RT:B1]/[RT:M1] The sanctioned carve-out is CONFINED: `src/oast/interactsh.rs` constructs EXACTLY
/// ONE HTTP client, origin-locked (`redirect::Policy::none()`), and the listener makes zero outbound.
#[test]
fn carveout_interactsh_client_is_single_and_origin_locked() {
    let interactsh = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/oast/interactsh.rs");
    // interactsh.rs lands in P48; once present, enforce exactly-one + origin-lock.
    if !interactsh.exists() {
        return; // P46 state: no client yet (the confined-scan test above covers "zero anywhere").
    }
    let src = std::fs::read_to_string(&interactsh).expect("read interactsh.rs");
    let builds = src.matches("reqwest::Client::builder(").count()
        + src.matches("reqwest::Client::new(").count();
    assert_eq!(
        builds, 1,
        "src/oast/interactsh.rs must construct EXACTLY ONE reqwest client (found {builds})"
    );
    assert!(
        src.contains("redirect::Policy::none()"),
        "the collaborator client must be origin-locked with redirect::Policy::none()"
    );

    // The listener (if present) makes ZERO outbound: no HTTP-client token at all.
    let listener = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/oast/listener.rs");
    if listener.exists() {
        let lsrc = std::fs::read_to_string(&listener).expect("read listener.rs");
        for line in lsrc.lines() {
            let t = line.trim();
            if t.starts_with("//") || t.starts_with('*') {
                continue;
            }
            assert!(
                !t.contains("reqwest") && !t.contains(".execute("),
                "the listener must be capture-only (zero outbound): `{t}`"
            );
        }
    }
}
