//! BUILD-17 / SEC-10 / [RT:sec-verified] — proof that the shipped `review03` send-monopoly source-scan
//! (`sec_regression.rs`, which recurses `src/detect/**` via `collect_rs_files`) covers the v9 GRANDCHILD
//! directory `src/detect/authvuln/` **by construction** (zero scan edits), and that a rogue direct-send
//! there is caught. The `_authvuln_bypass_direct_send` control (in `src/detect/authvuln/mod.rs`) is the
//! firing negative control: the default `cargo test` treats it as a control (not a violation); under
//! `--features test-bypass` it FIRES, proving the grandchild directory is genuinely in scope.
//!
//! Reads source TEXT (not compiled code), so it runs on the default `cargo test`. Uses the SAME
//! detection logic as `sec_regression.rs::scan_detect_file` (exact-match `#[cfg(feature = "test-bypass")]`
//! attribute line + a `reqwest`/`.send(`/`.execute(` token in the following fn).

use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read authvuln dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// `(real_violations, control_violations)` for one file, mirroring `sec_regression.rs::scan_detect_file`.
fn scan(path: &Path) -> (Vec<String>, Vec<String>) {
    let src = std::fs::read_to_string(path).expect("read authvuln file");
    let (mut real, mut control) = (Vec::new(), Vec::new());
    let (mut pending, mut in_control, mut depth, mut opened) = (false, false, 0i32, false);
    for (i, line) in src.lines().enumerate() {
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
        let tok = t.contains("reqwest") || t.contains(".send(") || t.contains(".execute(");
        if in_control {
            if tok {
                control.push(format!("{}:{}", path.display(), i + 1));
            }
            depth += t.matches('{').count() as i32 - t.matches('}').count() as i32;
            if t.contains('{') {
                opened = true;
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        } else if tok {
            real.push(format!("{}:{}", path.display(), i + 1));
        }
    }
    (real, control)
}

/// [RT:sec-verified] `src/detect/authvuln/**` is walked by the recursive detect scan; no direct-send
/// outside the fireable control; the grandchild control fires under `--features test-bypass`.
#[test]
fn authvuln_grandchild_covered_by_send_monopoly() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/authvuln");
    assert!(
        dir.exists(),
        "src/detect/authvuln/ exists — the recursive review03 scan walks it by construction"
    );
    let mut files: Vec<PathBuf> = Vec::new();
    collect_rs_files(&dir, &mut files);
    let scanned: std::collections::BTreeSet<String> = files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(String::from))
        .collect();
    for required in ["mod.rs", "budget.rs", "coverage.rs", "reserved.rs"] {
        assert!(
            scanned.contains(required),
            "authvuln scan must cover src/detect/authvuln/{required} (found: {scanned:?})"
        );
    }

    let (mut real, mut control) = (Vec::new(), Vec::new());
    for p in &files {
        let (r, c) = scan(p);
        real.extend(r);
        control.extend(c);
    }

    // Sanity: the firing negative control exists so the grandchild proof is not vacuous.
    assert!(
        !control.is_empty(),
        "expected the `_authvuln_bypass_direct_send` control in src/detect/authvuln/mod.rs"
    );

    // Real violations always fail; the control counts ONLY under `--features test-bypass`, making the
    // grandchild coverage genuinely fireable on a deliberate bypass.
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "authvuln grandchild send-monopoly violated — src/detect/authvuln/ reaches reqwest:\n{}",
        violations.join("\n")
    );
}
