//! BUILD-39 — the local cfg-coverage gate for the `secretscan` feature: the DEFAULT rlib carries
//! nothing of the passive secret scan, and the `--features secretscan` rlib carries all of it, so the
//! gate is not vacuous. A symbol diff (`nm`) plus a byte search for two strings that only the scan
//! holds. Network-free; each build has its own target directory. Mirrors `tests/oast_cfg_coverage.rs`.
//! Not gated on any feature: it runs on the default `cargo test`.

use std::process::Command;

/// Names that exist only in code compiled under `secretscan` (symbols).
const SYMBOLS: &[&str] = &["secretscan", "merge_literals", "admit_findings"];
/// Text that only the scan's code holds (string data).
const STRINGS: &[&str] = &["T3BlbkFJ", "prefix signature ran over the bodies"];

/// A built rlib in a private target directory that is removed when dropped (also on a panic).
struct Built {
    rlib: std::path::PathBuf,
    dir: std::path::PathBuf,
}

impl Drop for Built {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Build the lib rlib with `features` into its own directory below the target directory in use.
fn build_rlib(features: &[&str], name: &str) -> Built {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
    let dir = base.join("cfg-cov").join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // created before the build, so that a failed build or assertion still removes it
    let built = Built { rlib: dir.join("debug/libevocrawl.rlib"), dir: dir.clone() };
    let mut args: Vec<String> =
        ["build", "--lib", "-p", "evocrawl", "--target-dir"].map(String::from).into();
    args.push(dir.to_string_lossy().into_owned());
    if !features.is_empty() {
        args.push("--features".into());
        args.push(features.join(","));
    }
    let out = Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args(&args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cargo build");
    assert!(out.status.success(), "cargo build ({features:?}) failed:\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(built.rlib.exists(), "rlib not found at {}", built.rlib.display());
    built
}

fn nm_symbols(rlib: &std::path::Path) -> String {
    let out = Command::new("nm").arg(rlib).output().expect("run nm (binutils)");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// The DEFAULT rlib contains no `secretscan` symbol and none of its strings.
#[test]
fn default_rlib_has_nothing_of_the_secret_scan() {
    let rlib = build_rlib(&[], "secretscan-default");
    let symbols = nm_symbols(&rlib.rlib);
    assert!(symbols.contains("run_scan"), "nm produced no evocrawl symbols: the gate would be vacuous");
    let bytes = std::fs::read(&rlib.rlib).unwrap();
    let leaked: Vec<&str> = SYMBOLS
        .iter()
        .copied()
        .filter(|m| symbols.contains(m))
        .chain(STRINGS.iter().copied().filter(|s| holds(&bytes, s)))
        .collect();
    assert!(leaked.is_empty(), "cfg-coverage FAILED: secretscan code leaked into the DEFAULT rlib: {leaked:?}");
}

/// NEGATIVE CONTROL: the `--features secretscan` rlib holds all of them.
#[test]
fn negative_control_secretscan_rlib_has_the_secret_scan() {
    let rlib = build_rlib(&["secretscan"], "secretscan-on");
    let symbols = nm_symbols(&rlib.rlib);
    let bytes = std::fs::read(&rlib.rlib).unwrap();
    let missing: Vec<&str> = SYMBOLS
        .iter()
        .copied()
        .filter(|m| !symbols.contains(m))
        .chain(STRINGS.iter().copied().filter(|s| !holds(&bytes, s)))
        .collect();
    assert!(missing.is_empty(), "NEGATIVE CONTROL: expected every secretscan marker in the secretscan rlib; missing: {missing:?}");
}
