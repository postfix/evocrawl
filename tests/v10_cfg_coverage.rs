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
fn build_rlib(features: &[&str], target_subdir: &str) -> Built {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let manifest = env!("CARGO_MANIFEST_DIR");
    let target_dir = scratch_target_dir(target_subdir);
    // Created before the build so that a failed build or assertion still removes the directory.
    let built = Built {
        rlib: target_dir.join("debug/libevocrawl.rlib"),
        dir: target_dir.clone(),
    };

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
    assert!(
        built.rlib.exists(),
        "rlib not found at {}",
        built.rlib.display()
    );
    built
}

/// A built rlib in a private target directory that is removed when dropped (also on a panic).
/// Derefs to the rlib path, so it passes wherever a `&Path` is expected.
struct Built {
    rlib: std::path::PathBuf,
    dir: std::path::PathBuf,
}

impl std::ops::Deref for Built {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.rlib
    }
}

impl Drop for Built {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A fresh build directory below the target directory in use (`CARGO_TARGET_DIR` when set), unique
/// per process and name, so parallel tests, parallel test processes and rlibs left by an earlier
/// run never meet. Directories of ended processes are removed first.
fn scratch_target_dir(sub: &str) -> std::path::PathBuf {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
    let root = base.join("cfg-cov");
    remove_ended_runs(&root);
    let dir = root.join(format!("{sub}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Remove the build directories (`<name>-<pid>`) that a run left behind when it was interrupted or
/// killed: those whose process no longer exists and that have not changed for an hour. A running
/// process keeps its directories, and so does a process this one cannot see (another process
/// namespace or container sharing the target directory), whose directory is recent. Nothing is
/// removed when `root` is a link, because the entries below it are not ours. Needs `/proc` (Linux);
/// without it nothing is removed.
fn remove_ended_runs(root: &std::path::Path) {
    const OLD: std::time::Duration = std::time::Duration::from_secs(3600);
    let proc = std::path::Path::new("/proc");
    if !proc.join("self").exists() || std::fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let pid = name.to_str().and_then(|n| n.rsplit_once('-')).and_then(|(_, pid)| pid.parse::<u32>().ok());
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|age| age >= OLD));
        if old && pid.is_some_and(|pid| !proc.join(pid.to_string()).exists()) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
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
