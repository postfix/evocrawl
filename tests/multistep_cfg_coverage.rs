//! BUILD-23 / [RT:B1] — the LOCAL cfg-coverage gate for the v12 `multistep` feature: the
//! load-bearing local proof that the multi-step foundation leaves the DEFAULT single-static-musl rlib
//! byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen (the v6-B2
//! failure mode), and the binary-hash/`ldd`/reproducible legs are CI-only (no local musl toolchain).
//! In particular the additive `declared_flows` `AttackSurface` field (a Vec field ⇒ inlined, `nm`
//! cannot see it) and the `Harness::replay_flow` orchestrator ride on this symbol gate PLUS the
//! unchanged-default behavior test. The gate is a **symbol diff**: build the default rlib and assert
//! it contains NONE of the `multistep`-only symbols; the negative control builds `--features
//! multistep` and asserts they ARE present — proving the gate is not vacuous and WOULD fire if a v12
//! hunk in an always-compiled file were left un-`#[cfg]`-gated. Network-free (a local `cargo build` +
//! `nm`). Mirrors `tests/bizlogic_cfg_coverage.rs`.
//!
//! Not gated on any feature — it MUST run on the default `cargo test`. Each build uses its OWN
//! target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in the `multistep`-gated code AND emit an `nm` symbol.
/// The reserved detector + the per-family budget record + the taint-chain registry + the replay_flow
/// result are all UNIQUE to multistep (bizlogic/authvuln have their own reserved detectors + budget
/// structs, NOT these names). If any marker appears in the DEFAULT rlib, a v12 hunk leaked past its
/// `#[cfg(feature="multistep")]` gate.
const MULTISTEP_MARKERS: &[&str] = &[
    "ReservedMultistepDetector",
    "MultistepFamilyPartition",
    "TaintChainRegistry",
    "PendingChain",
    "replay_flow",
    // v12.0 P71: the real workflow-bypass oracle + the flow parser are new multistep-only symbols.
    "WorkflowBypassDetector",
    "parse_flows",
    // v12.0 P72: the real source-to-sink chain oracle (5 sink classes).
    "ChainDetector",
    "ChainClass",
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

/// [RT:B1] The DEFAULT rlib contains NO `multistep`-only symbol — the local byte-unchanged-default proof.
#[test]
fn default_rlib_has_no_multistep_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-multistep-default");
    let syms = nm_symbols(&rlib);
    // Sanity: nm actually read symbols (an always-present library symbol).
    assert!(
        syms.contains("run_scan"),
        "nm returned no symbols for the default rlib — gate is vacuous"
    );
    let leaked: Vec<&str> = MULTISTEP_MARKERS
        .iter()
        .filter(|m| syms.contains(*m))
        .copied()
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: multistep-only symbols leaked into the DEFAULT rlib: {leaked:?} \
         — a v12 hunk in an always-compiled file is not #[cfg(feature=\"multistep\")]-gated"
    );
}

/// NEGATIVE CONTROL: the `--features multistep` rlib DOES contain the multistep-only symbols — proving
/// the gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_multistep_rlib_contains_multistep_symbols() {
    let rlib = build_rlib(&["multistep"], "cfg-cov-multistep-on");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = MULTISTEP_MARKERS
        .iter()
        .filter(|m| !syms.contains(*m))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "negative-control FAILED: multistep-only symbols MISSING from the --features multistep rlib: \
         {missing:?} — the marker set is stale (pick symbols the multistep build actually emits)"
    );
}
