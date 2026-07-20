//! BUILD-21 / [RT:B1] — the LOCAL cfg-coverage gate for the v11 `bizlogic` feature: the load-bearing
//! local proof that the typed-invariant foundation leaves the DEFAULT single-static-musl rlib
//! byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen (the v6-B2
//! failure mode), and the binary-hash/`ldd`/reproducible legs are CI-only (no local musl toolchain).
//! In particular the additive `declared_invariants` `AttackSurface` field (a Vec field ⇒ inlined, `nm`
//! cannot see it) and the `honest_status` delegate (now in `capability.rs`, compiled under
//! inject/proto) ride on this symbol gate PLUS the unchanged-default behavior test. The gate is a
//! **symbol diff**: build the default rlib and assert it contains NONE of the `bizlogic`-only symbols;
//! the negative control builds `--features bizlogic` and asserts they ARE present — proving the gate
//! is not vacuous and WOULD fire if a v11 hunk in an always-compiled file were left un-`#[cfg]`-gated.
//! Network-free (a local `cargo build` + `nm`). Mirrors `tests/authvuln_cfg_coverage.rs`.
//!
//! Not gated on any feature — it MUST run on the default `cargo test`. Each build uses its OWN
//! target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in the `bizlogic`-gated code AND emit an `nm` symbol. The
/// reserved-detector type + the per-family budget-partition record are both defined in
/// `src/detect/bizlogic/**` (compiled iff `bizlogic` is on) and carry impls ⇒ they emit symbols (a bare
/// `const` like `BIZLOGIC_FAMILIES` is inlined and emits no symbol, so it is deliberately excluded; a
/// field name like `declared_invariants` is likewise inlined and invisible to `nm`). If any marker
/// appears in the DEFAULT rlib, a v11 hunk leaked past its `#[cfg(feature="bizlogic")]` gate.
///
/// Both names are UNIQUE to bizlogic (authvuln has `ReservedAuthvulnDetector` / its own
/// `FamilyBudgets`, NOT these), so there is no substring collision with the v9 suite.
const BIZLOGIC_MARKERS: &[&str] = &["ReservedBizlogicDetector", "FamilyPartition"];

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

/// [RT:B1] The DEFAULT rlib contains NO `bizlogic`-only symbol — the local byte-unchanged-default proof.
#[test]
fn default_rlib_has_no_bizlogic_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-bizlogic-default");
    let syms = nm_symbols(&rlib);
    // Sanity: nm actually read symbols (an always-present library symbol).
    assert!(
        syms.contains("run_scan"),
        "nm returned no symbols for the default rlib — gate is vacuous"
    );
    let leaked: Vec<&str> = BIZLOGIC_MARKERS
        .iter()
        .filter(|m| syms.contains(*m))
        .copied()
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: bizlogic-only symbols leaked into the DEFAULT rlib: {leaked:?} \
         — a v11 hunk in an always-compiled file is not #[cfg(feature=\"bizlogic\")]-gated"
    );
}

/// NEGATIVE CONTROL: the `--features bizlogic` rlib DOES contain the bizlogic-only symbols — proving
/// the gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_bizlogic_rlib_contains_bizlogic_symbols() {
    let rlib = build_rlib(&["bizlogic"], "cfg-cov-bizlogic-on");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = BIZLOGIC_MARKERS
        .iter()
        .filter(|m| !syms.contains(*m))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "negative-control FAILED: bizlogic-only symbols MISSING from the --features bizlogic rlib: \
         {missing:?} — the marker set is stale (pick symbols the bizlogic build actually emits)"
    );
}
