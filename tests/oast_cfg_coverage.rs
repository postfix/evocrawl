//! BUILD-15 / [RT:B1] — the LOCAL cfg-coverage gate for the v8 `oast` feature: the load-bearing
//! local proof that the OAST foundation leaves the DEFAULT single-static-musl rlib byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen, and the
//! binary-hash/`ldd`/reproducible legs are CI-only (no local musl toolchain). So the local gate is a
//! **symbol diff**: build the default rlib and assert it contains NONE of the `oast`-only symbols; the
//! negative control builds `--features oast` and asserts they ARE present — proving the gate is not
//! vacuous and WOULD fire if a v8 hunk in an always-compiled file were left un-`#[cfg]`-gated.
//! Network-free (a local `cargo build` + `nm`). Mirrors `tests/inject_cfg_coverage.rs`.
//!
//! Not gated on any feature — it MUST run on the default `cargo test` so a future un-gated leak fails
//! by default. Each build uses its OWN target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in the `oast`-gated code. If any appears in the DEFAULT
/// rlib, a v8 hunk leaked past its `#[cfg(feature="oast")]` gate.
const OAST_MARKERS: &[&str] = &[
    "PendingRegistry",
    "drain_and_correlate",
    "MockCollaborator",
    "MockClock",
    "PendingProbe",
    "BlindTimeDetector",
    "OobDetector",
];

/// Build the `evocrawl` lib rlib for the given features into `target_subdir` and return its path.
fn build_rlib(features: &[&str], target_subdir: &str) -> std::path::PathBuf {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let manifest = env!("CARGO_MANIFEST_DIR");
    let target_dir = std::path::Path::new(manifest)
        .join("target")
        .join(target_subdir);

    let mut args: Vec<String> = vec![
        "build".into(),
        "--lib".into(),
        "-p".into(),
        "evocrawl".into(),
        "--target-dir".into(),
        target_dir.to_string_lossy().into_owned(),
    ];
    if !features.is_empty() {
        args.push("--features".into());
        args.push(features.join(","));
    }
    let out = Command::new(cargo)
        .args(&args)
        .current_dir(manifest)
        .output()
        .expect("run cargo build");
    assert!(
        out.status.success(),
        "cargo build ({features:?}) failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rlib = target_dir.join("debug/libevocrawl.rlib");
    assert!(rlib.exists(), "rlib not found at {}", rlib.display());
    rlib
}

/// `nm` symbol dump of an rlib.
fn nm_symbols(rlib: &std::path::Path) -> String {
    let out = Command::new("nm")
        .arg(rlib)
        .output()
        .expect("run nm (binutils)");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// [RT:B1] The DEFAULT rlib contains NO `oast`-only symbol — the local byte-unchanged-default proof.
#[test]
fn default_rlib_has_no_oast_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-oast-default");
    let syms = nm_symbols(&rlib);
    assert!(
        syms.contains("run_scan"),
        "nm produced no evocrawl symbols — the gate would be vacuous"
    );
    let leaked: Vec<&str> = OAST_MARKERS
        .iter()
        .copied()
        .filter(|m| syms.contains(m))
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: oast-only symbols leaked into the DEFAULT rlib: {leaked:?} \
         — a v8 hunk in an always-compiled file is not #[cfg(feature=\"oast\")]-gated"
    );
}

/// NEGATIVE CONTROL: the `--features oast` rlib DOES contain the oast-only symbols — proving the gate
/// is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_oast_rlib_contains_oast_symbols() {
    let rlib = build_rlib(&["oast"], "cfg-cov-oast-on");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = OAST_MARKERS
        .iter()
        .copied()
        .filter(|m| !syms.contains(m))
        .collect();
    assert!(
        missing.is_empty(),
        "NEGATIVE CONTROL: expected every oast marker in the oast rlib; missing: {missing:?}"
    );
}
