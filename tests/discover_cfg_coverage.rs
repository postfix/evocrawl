//! BUILD-25 / [RT:B1] — the LOCAL cfg-coverage gate for the v13 `discover` feature: the
//! load-bearing local proof that the discovery substrate leaves the DEFAULT single-static-musl
//! rlib byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen (the v6-B2
//! failure mode). This gate is a **symbol diff**: build the default rlib and assert it contains
//! NONE of the `discover`-only symbols; the negative control builds `--features discover` and
//! asserts they ARE present — proving the gate is not vacuous and WOULD fire if a v13 hunk in an
//! always-compiled file were left un-`#[cfg]`-gated. Network-free (a local `cargo build` + `nm`).
//! Mirrors `tests/multistep_cfg_coverage.rs`.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in `discover`-gated code AND emit an `nm` symbol.
/// If any marker appears in the DEFAULT rlib, a v13 hunk leaked past its `#[cfg(feature=
/// "discover")]` gate.
const DISCOVER_MARKERS: &[&str] = &[
    "OpRevealMap",
    "realize_invoke",
    "realize_invoke_metered",
    "dependency_ordered_op",
    "DiscoveryProvenance",
    "NoOpRevealMap",
    "StaticOpRevealMap",
    "producer_before_consumer_holds",
    "_discover_bypass_direct_send",
    // P75 discovery-engine symbols (the normalize/correlate/synthesize surface).
    "InferredSchema",
    "InferredType",
    "SchemaAccumulator",
    "correlate_observations",
    "detect_type",
    "schema_derived_bindings",
    // P76 active-probe symbols (functions + impl-bearing types that emit nm symbols; consts
    // and bare enums without impls are inlined/not symbolized, so they aren't useful markers).
    "DiscoveryBudget",
    "classify_probe",
    "discover_active",
    "mint_discriminator_token",
    "probe_with_token",
    "reachability_verdict",
    "DiscoveryEvidence",
    // P77 op-level loop-closure symbol (ObservedOpRevealMap — impl-bearing type emits nm).
    "ObservedOpRevealMap",
    // P85 coordinator-dispatch symbols (pub fns emit nm symbols — proves the crawl.rs dispatch
    // path's helpers are absent from the default rlib / present under discover).
    "fold_ops_into_surface",
    "seed_op_genes",
    // P87 SOAP metered door (discover-gated harness method — absent from the default rlib).
    "inject_proto_metered",
    // P88 AsyncAPI ws-publish metered door (discover-gated harness method — absent from default).
    "ws_send_metered",
    // P107 v19.0 UNDOC-01 undoc gene-source (pub fns emit nm symbols — proves they are absent from
    // the default rlib / present under discover; the GUESSED_* consts are inlined, not markers).
    "seed_undoc_op_genes",
    "gene_is_guessed",
    "undoc_rest_wordlist",
    "undoc_graphql_wordlist",
    // P108 v19.0 UNDOC-03 REST calibrated-differential oracle (pub fns + impl-bearing types emit nm
    // symbols — absent from the default rlib / present under discover; GUESSED_METHOD_KEY +
    // UNDOC_CALIBRATION_K are inlined consts, deliberately omitted per policy).
    "undoc_oracle_confirm",
    "op_differential_confirmed",
    "param_reflection_confirmed",
    "method_widening_confirmed",
    "ResponseFingerprint",
    "MissProfile",
    "response_fingerprint",
    "miss_profile",
    "undoc_control_segment",
    "undoc_reflection_token",
    // P109 v19.0 UNDOC-04a/04b GraphQL field-existence oracle + arg binding (pub fns emit nm symbols —
    // absent from the default rlib / present under discover; GRAPHQL_ARG_PREFIX + GUESSED_ENDPOINT_KEY
    // are inlined consts, deliberately omitted per policy).
    "undoc_graphql_oracle_confirm",
    "graphql_field_verdict",
    "field_not_found_error",
];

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

/// [RT:B1] The DEFAULT rlib contains NO `discover`-only symbol — the local byte-unchanged-default
/// proof (the cfg-gated `Invoke` match arm compiles to nothing under default; the `discover.rs`
/// module is absent; `SequenceOutcome`'s discover fields don't exist).
#[test]
fn default_rlib_has_no_discover_only_symbols() {
    // Build with DEFAULT features (jstier2) ONLY — no `discover`.
    let rlib = build_rlib(&[], "discover_cfg_default");
    let symbols = nm_symbols(&rlib);
    for marker in DISCOVER_MARKERS {
        assert!(
            !symbols.contains(marker),
            "DEFAULT rlib contains discover-only symbol `{marker}` — a v13 hunk leaked past its \
             #[cfg(feature=\"discover\")] gate:\n{}",
            rlib.display()
        );
    }
}

/// NEGATIVE CONTROL: the `--features discover` rlib DOES contain the discover-only symbols —
/// proving the gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_discover_rlib_contains_discover_symbols() {
    let rlib = build_rlib(&["discover"], "discover_cfg_feature");
    let symbols = nm_symbols(&rlib);
    let mut found = 0;
    for marker in DISCOVER_MARKERS {
        if symbols.contains(marker) {
            found += 1;
        }
    }
    assert!(
        found >= DISCOVER_MARKERS.len() - 1,
        "discover rlib must contain discover-only symbols (found {found}/{total}); the gate would \
         be vacuous otherwise",
        total = DISCOVER_MARKERS.len()
    );
}
