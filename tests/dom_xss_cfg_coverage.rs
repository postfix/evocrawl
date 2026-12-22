//! v20.0 Phase 112 (DOMFIT-02) — the LOCAL cfg-coverage gate for the `dom-xss` feature: the
//! load-bearing local proof that the DOM-XSS fitness-loop-closure carriers leave the DEFAULT
//! single-static-musl rlib byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen. This gate is
//! a **symbol diff**: build the default rlib and assert it contains NONE of the `dom-xss`-only
//! symbols; the negative control builds `--features dom-xss` and asserts they ARE present — proving
//! the gate is not vacuous and WOULD fire if a v20 `w_dom`/`taint_flow_count` hunk in an
//! always-compiled file were left un-`#[cfg]`-gated. Network-free (a local `cargo build` + `nm`).
//! Mirrors `tests/discover_cfg_coverage.rs`.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in `dom-xss`-gated code AND emit an `nm` symbol. If any
/// marker appears in the DEFAULT rlib, a v20 hunk leaked past its `#[cfg(feature="dom-xss")]` gate.
///
/// - `firm_flow_count` (P112): the NAMED `SidecarExecutor` method (`sidecar_executor.rs`) computing
///   the Firm-tier delta — a genuine helper (read twice in `absorb`), reliably nm-emitted. `w_dom`
///   and `taint_flow_count` are struct FIELDS + inline `let`-rebinds that emit no standalone nm
///   symbol, so the method is the enrollable marker (as with discover, where fields alone are not).
/// - `DOM_XSS_TAINT_SOURCES` (P114, DOMSINK-01 / ✎RT-M4 / ✎I-B1): the NAMED `#[cfg(feature="dom-xss")]`
///   `static` extending the taint SOURCES (`default_executor.rs`), chained into `mint_markers`. It is
///   a `static` (not a `const`) SPECIFICALLY so it emits an `nm` data symbol — a `const` is inlined
///   and nm-invisible (empirically confirmed against `TAINT_SOURCES`), which would let a leak into
///   the always-compiled default `.rodata` pass the symbol-blind nm gate. This enrollment closes the
///   DOMSINK-01 ↔ BUILD-37 gap: the default `TAINT_SOURCES` stays a byte-unchanged 5-entry const.
/// - `gadget_firm_count` (P116, DOMFIT-01 completion / ✎RT-B1): the NAMED `SidecarExecutor` method
///   computing the SEPARATE per-candidate gadget-execution delta that wires `w_dom` to the gadget
///   families — a genuine helper (read twice in `absorb`), reliably nm-emitted, `dom-xss`-only.
const DOM_XSS_MARKERS: &[&str] = &["firm_flow_count", "gadget_firm_count", "DOM_XSS_TAINT_SOURCES"];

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

/// The DEFAULT rlib contains NO `dom-xss`-only symbol — the local byte-unchanged-default proof (the
/// `w_dom` term compiles to nothing under default; the `taint_flow_count` field + `firm_flow_count`
/// helper do not exist).
#[test]
fn default_rlib_has_no_dom_xss_only_symbols() {
    let rlib = build_rlib(&[], "dom_xss_cfg_default");
    let symbols = nm_symbols(&rlib);
    for marker in DOM_XSS_MARKERS {
        assert!(
            !symbols.contains(marker),
            "DEFAULT rlib contains dom-xss-only symbol `{marker}` — a v20 hunk leaked past its \
             #[cfg(feature=\"dom-xss\")] gate:\n{}",
            rlib.display()
        );
    }
}

/// NEGATIVE CONTROL: the `--features dom-xss` rlib DOES contain the dom-xss-only symbols — proving the
/// gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_dom_xss_rlib_contains_dom_xss_symbols() {
    let rlib = build_rlib(&["dom-xss"], "dom_xss_cfg_feature");
    let symbols = nm_symbols(&rlib);
    let mut found = 0;
    for marker in DOM_XSS_MARKERS {
        if symbols.contains(marker) {
            found += 1;
        }
    }
    assert_eq!(
        found,
        DOM_XSS_MARKERS.len(),
        "dom-xss rlib must contain every dom-xss-only marker (found {found}/{total}); the gate would \
         be vacuous otherwise",
        total = DOM_XSS_MARKERS.len()
    );
}
