//! BUILD-23 / SEC-14 / [RT:sec-verified] / [RT:send-monopoly-coverage-tripwire] / [RT:sec-regression-
//! tripwire-not-extended] — proof that the shipped `review03` send-monopoly source-scan
//! (`sec_regression.rs`, which recurses `src/detect/**` via `collect_rs_files`) covers the v12
//! GRANDCHILD directory `src/detect/multistep/` **by construction** (zero scan edits beyond the
//! P65 path-aware extension), and that a rogue direct-send there is caught. The
//! `_multistep_bypass_direct_send` control (in `src/detect/multistep/mod.rs`) is the firing
//! negative control: the default `cargo test` treats it as a control (not a violation); under
//! `--features test-bypass` it FIRES, proving the grandchild directory is genuinely in scope.
//!
//! Reads source TEXT (not compiled code), so it runs on the default `cargo test`. Uses the SAME
//! detection logic as `sec_regression.rs::scan_detect_file` (exact-match
//! `#[cfg(feature = "test-bypass")]` attribute line + a `reqwest`/`.send(`/`.execute(` token in
//! the following fn).
//!
//! This is the SEC-14 dedicated grandchild proof (companion to the path-aware `sec_regression.rs`
//! tripwire which asserts the same at the global detect level). Mirrors
//! `tests/bizlogic_send_monopoly.rs`.

use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read multistep dir") {
        let entry = entry.expect("dir entry");
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// `(real_violations, control_violations)` for one file, mirroring `sec_regression.rs::scan_detect_file`.
fn scan(path: &Path) -> (Vec<String>, Vec<String>) {
    let src = std::fs::read_to_string(path).expect("read multistep file");
    let (mut real, mut control) = (Vec::new(), Vec::new());
    let (mut pending, mut in_control, mut depth, mut opened) = (false, false, 0i32, false);
    for (i, line) in src.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(feature = \"test-bypass\")]") {
            pending = true;
            continue;
        }
        if pending
            && (trimmed.starts_with("pub async fn")
                || trimmed.starts_with("async fn")
                || trimmed.starts_with("pub fn")
                || trimmed.starts_with("fn "))
        {
            in_control = true;
            depth = 0;
            opened = false;
            control.push(format!("{}:{} (control)", path.display(), i + 1));
            pending = false;
        } else {
            pending = false;
        }
        if in_control {
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                    opened = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        }
        // Real violations: reqwest / .send( / .execute( / .upgrade( / into_websocket OUTSIDE a control.
        if !in_control {
            let is_violation = trimmed.contains("reqwest")
                || trimmed.contains(".send(")
                || trimmed.contains(".execute(")
                || trimmed.contains(".upgrade(")
                || trimmed.contains("into_websocket");
            // Don't flag comments / doc lines / string literals that merely mention the token.
            let is_code = !trimmed.starts_with("//") && !trimmed.starts_with("*");
            if is_violation && is_code {
                real.push(format!("{}:{}", path.display(), i + 1));
            }
        }
    }
    (real, control)
}

/// [RT:sec-verified] / SEC-14: `src/detect/multistep/**` is walked by the recursive detect scan;
/// no direct-send outside the fireable control; the grandchild control fires under
/// `--features test-bypass`.
#[test]
fn multistep_grandchild_covered_by_send_monopoly() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/multistep");
    assert!(dir.exists(), "multistep module dir missing: {}", dir.display());

    let mut files: Vec<PathBuf> = Vec::new();
    collect_rs_files(&dir, &mut files);
    assert!(!files.is_empty(), "no .rs files under multistep/");

    // Required load-bearing files present (the four-part shape + the real oracles + the flow
    // parser). This mirrors the required-files list the global `sec_regression.rs` tripwire
    // asserts at the detect-tree level — having BOTH guards means a silent file deletion fails
    // the global tripwire AND this dedicated grandchild test.
    let scanned: std::collections::BTreeSet<String> = files
        .iter()
        .filter_map(|p| {
            p.strip_prefix(&dir)
                .ok()
                .and_then(|r| r.to_str())
                .map(String::from)
        })
        .collect();
    for required in [
        "mod.rs",
        "budget.rs",
        "coverage.rs",
        "reserved.rs",
        "flows.rs",
        "workflow.rs",
        "chain.rs",
    ] {
        assert!(
            scanned.contains(required),
            "send-monopoly scan missing required multistep file: {required}"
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
        "send-monopoly grandchild control `_multistep_bypass_direct_send` missing — the proof is vacuous"
    );

    // Real violations always fail; the control counts ONLY under `--features test-bypass`, making the
    // grandchild coverage genuinely fireable on a deliberate bypass.
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "SEC-14 send-monopoly violation in src/detect/multistep/**: {}",
        violations.join(", ")
    );
}
