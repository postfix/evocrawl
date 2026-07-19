//! BUILD-19 / [RT:B1] — the LOCAL cfg-coverage gate for the v10 `proto-soap`/`proto-grpcweb`/
//! `proto-asyncapi` features: the load-bearing local proof that the new protocol families leave the
//! DEFAULT single-static-musl rlib byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen (the v6-B2
//! byte-unchanged-default guarantee), and the binary-hash/`ldd`/reproducible legs are CI-only (no
//! local musl toolchain). So the local gate is a **symbol diff**: build the default rlib and assert it
//! contains NONE of the v10-only symbols; the negative control builds all three v10 features and
//! asserts they ARE present — proving the gate is not vacuous and WOULD fire if a v10 hunk in an
//! always-compiled file (a `Locus::ProtoBody` arm, the `inject_proto` door, the adapter registry, any
//! `retain_headers` touch) were left un-`#[cfg]`-gated. Network-free (a local `cargo build` + `nm`).
//! Mirrors `tests/oast_cfg_coverage.rs`.
//!
//! Not gated on any feature — it MUST run on the default `cargo test`. Each build uses its OWN
//! target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in the v10 `proto-*`-gated code. If any appears in the
/// DEFAULT rlib, a v10 hunk leaked past its `#[cfg(...)]` gate. The three adapter types are
/// constructed in `adapter_capability_table()` (so they are emitted when their feature is on);
/// `inject_proto`/`allowlist_proto_headers` are the shared gated door in always-compiled `harness.rs`.
const V10_MARKERS: &[&str] = &[
    "SoapAdapter",
    "GrpcWebAdapter",
    "AsyncApiAdapter",
    "inject_proto",
    "allowlist_proto_headers",
];

/// The three v10 features (proto-asyncapi pulls proto-ws; all pull proto).
const V10_FEATURES: &[&str] = &["proto-soap", "proto-grpcweb", "proto-asyncapi"];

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

/// [RT:B1] The DEFAULT rlib contains NO v10 `proto-*`-only symbol — the local byte-unchanged proof.
#[test]
fn default_rlib_has_no_v10_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-v10-default");
    let syms = nm_symbols(&rlib);
    assert!(
        syms.contains("run_scan"),
        "nm produced no evocrawl symbols — the gate would be vacuous"
    );
    let leaked: Vec<&str> = V10_MARKERS
        .iter()
        .copied()
        .filter(|m| syms.contains(m))
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: v10-only symbols leaked into the DEFAULT rlib: {leaked:?} \
         — a v10 hunk in an always-compiled file is not #[cfg(feature=\"proto-*\")]-gated"
    );
}

/// NEGATIVE CONTROL: the all-three-v10-features rlib DOES contain the v10-only symbols — proving the
/// gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_v10_rlib_contains_v10_symbols() {
    let rlib = build_rlib(V10_FEATURES, "cfg-cov-v10-on");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = V10_MARKERS
        .iter()
        .copied()
        .filter(|m| !syms.contains(m))
        .collect();
    assert!(
        missing.is_empty(),
        "NEGATIVE CONTROL: expected every v10 marker in the proto-* rlib; missing: {missing:?}"
    );
}
