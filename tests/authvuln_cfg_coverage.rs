//! BUILD-17 / [RT:B1] — the LOCAL cfg-coverage gate for the v9 `authvuln` feature: the load-bearing
//! local proof that the auth/session foundation leaves the DEFAULT single-static-musl rlib byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen (the v6-B2
//! failure mode), and the binary-hash/`ldd`/reproducible legs are CI-only (no local musl toolchain).
//! In particular the `retain_headers` additive (AUTHVULN-02) is a fn-local const `nm` cannot see, so the
//! WHOLE-const cfg swap's byte-neutrality rides on this symbol gate PLUS the AUTHVULN-02 behavior test.
//! The gate is a **symbol diff**: build the default rlib and assert it contains NONE of the
//! `authvuln`-only symbols; the negative control builds `--features authvuln` and asserts they ARE
//! present — proving the gate is not vacuous and WOULD fire if a v9 hunk in an always-compiled file were
//! left un-`#[cfg]`-gated. Network-free (a local `cargo build` + `nm`). Mirrors `inject_cfg_coverage.rs`.
//!
//! Not gated on any feature — it MUST run on the default `cargo test`. Each build uses its OWN
//! target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in the `authvuln`-gated code AND emit an `nm` symbol (a type
/// with impls + two pub fns — a bare `const` like `AUTHVULN_FAMILIES` is inlined and emits no symbol, so
/// it is deliberately excluded). If any appears in the DEFAULT rlib, a v9 hunk leaked past its
/// `#[cfg(feature="authvuln")]` gate.
const AUTHVULN_MARKERS: &[&str] = &[
    "ReservedAuthvulnDetector",
    "baseline_bearer_token",
    "honest_status",
];
/// Build the `evocrawl` lib rlib for the given features into `target_subdir` and return its path.
fn build_rlib(features: &[&str], target_subdir: &str) -> std::path::PathBuf {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let manifest = env!("CARGO_MANIFEST_DIR");
    let target_dir = std::path::Path::new(manifest).join("target").join(target_subdir);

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

/// [RT:B1] The DEFAULT rlib contains NO `authvuln`-only symbol — the local byte-unchanged-default proof.
#[test]
fn default_rlib_has_no_authvuln_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-authvuln-default");
    let syms = nm_symbols(&rlib);
    assert!(
        syms.contains("run_scan"),
        "nm produced no evocrawl symbols — the gate would be vacuous"
    );
    let leaked: Vec<&str> = AUTHVULN_MARKERS
        .iter()
        .copied()
        .filter(|m| syms.contains(m))
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: authvuln-only symbols leaked into the DEFAULT rlib: {leaked:?} \
         — a v9 hunk in an always-compiled file is not #[cfg(feature=\"authvuln\")]-gated"
    );
}

/// NEGATIVE CONTROL: the `--features authvuln` rlib DOES contain the authvuln-only symbols — proving the
/// gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_authvuln_rlib_contains_authvuln_symbols() {
    let rlib = build_rlib(&["authvuln"], "cfg-cov-authvuln-on");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = AUTHVULN_MARKERS
        .iter()
        .copied()
        .filter(|m| !syms.contains(m))
        .collect();
    assert!(
        missing.is_empty(),
        "NEGATIVE CONTROL: expected every authvuln marker in the authvuln rlib; missing: {missing:?}"
    );
}
