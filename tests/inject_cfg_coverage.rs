//! BUILD-13 / [RT:B1] — the LOCAL cfg-coverage gate: the load-bearing local proof that the v7
//! `inject` feature leaves the DEFAULT single-static-musl rlib byte-neutral.
//!
//! `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen (the v6-B2
//! failure mode), and the binary-hash/`ldd`/reproducible legs are CI-only (no local musl toolchain).
//! So the local gate is a **symbol diff**: build the default rlib and assert it contains NONE of the
//! `inject`-only symbols; the negative control builds `--features inject` and asserts they ARE present
//! — proving the gate is not vacuous and WOULD fire if a v7 hunk in an always-compiled file were left
//! un-`#[cfg]`-gated. Network-free (a local `cargo build` + `nm`).
//!
//! Not gated on any feature — it MUST run on the default `cargo test` so a future un-gated leak fails
//! by default. Each build uses its OWN target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// Distinctive identifiers that exist ONLY in the `inject`-gated code (a subset guaranteed present in
/// an inject-only rlib — `synthesize_protocol_candidates` is `all(inject,proto)` so excluded here).
/// If any appears in the DEFAULT rlib, a v7 hunk leaked past its `#[cfg(feature="inject")]` gate.
const INJECT_MARKERS: &[&str] = &[
    "FamilyCoverage",
    "FamilyBudgets",
    "ReservedInjectDetector",
    "reserved_detectors",
    "three_way_differential",
    "family_coverage",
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
    // nm exits non-zero on archive members with no symbols; stdout still carries the real symbols.
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// [RT:B1] The DEFAULT rlib contains NO `inject`-only symbol — the local byte-unchanged-default proof.
#[test]
fn default_rlib_has_no_inject_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-default");
    let syms = nm_symbols(&rlib);
    // Sanity: nm actually read symbols (an always-present library symbol).
    assert!(
        syms.contains("run_scan"),
        "nm produced no evocrawl symbols — the gate would be vacuous"
    );
    let leaked: Vec<&str> = INJECT_MARKERS
        .iter()
        .copied()
        .filter(|m| syms.contains(m))
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: inject-only symbols leaked into the DEFAULT rlib: {leaked:?} \
         — a v7 hunk in an always-compiled file is not #[cfg(feature=\"inject\")]-gated"
    );
}

/// NEGATIVE CONTROL: the `--features inject` rlib DOES contain the inject-only symbols — proving the
/// gate is not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_inject_rlib_contains_inject_symbols() {
    let rlib = build_rlib(&["inject"], "cfg-cov-inject");
    let syms = nm_symbols(&rlib);
    let present: Vec<&str> = INJECT_MARKERS
        .iter()
        .copied()
        .filter(|m| syms.contains(m))
        .collect();
    assert!(
        present.len() == INJECT_MARKERS.len(),
        "NEGATIVE CONTROL: expected every inject marker in the inject rlib; missing: {:?}",
        INJECT_MARKERS
            .iter()
            .filter(|m| !syms.contains(*m))
            .collect::<Vec<_>>()
    );
}

/// robustness2-8: a run that was interrupted leaves its build directories; the next run removes those
/// of processes that no longer exist, and only those. The helper is the same in every
/// `*_cfg_coverage.rs`, so one test covers it.
#[test]
fn build_directories_of_ended_processes_are_removed_only_when_an_hour_old() {
    let root = scratch_target_dir("stale-probe-own").parent().unwrap().to_path_buf();
    let mut ended = Command::new("true").spawn().expect("spawn true");
    let ended_pid = ended.id();
    ended.wait().unwrap();
    let mut running = Command::new("sleep").arg("60").spawn().expect("spawn sleep");
    let old = root.join(format!("stale-probe-{ended_pid}"));
    // a process this one cannot see (another process namespace, another container) has no `/proc`
    // entry here: its directory is fresh, and must stay
    let fresh = root.join("stale-probe-4294967295");
    let live = root.join(format!("stale-probe-{}", running.id()));
    let unrelated = root.join("stale-probe-notapid");
    for dir in [&old, &fresh, &live, &unrelated] {
        std::fs::create_dir_all(dir.join("debug")).unwrap();
        std::fs::write(dir.join("debug/libevocrawl.rlib"), b"x").unwrap();
    }
    let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
    for dir in [&old, &live] {
        std::fs::File::open(dir).unwrap().set_modified(two_hours_ago).unwrap();
    }
    let _ = scratch_target_dir("stale-probe-new");
    let (old_left, fresh_left, live_left, unrelated_left) = (old.exists(), fresh.exists(), live.exists(), unrelated.exists());
    running.kill().unwrap();
    running.wait().unwrap();
    for dir in [&live, &unrelated, &fresh, &old] {
        let _ = std::fs::remove_dir_all(dir);
    }
    assert!(!old_left, "the old directory of an ended process stays");
    assert!(fresh_left, "a fresh directory of a process that is not visible here was removed");
    assert!(live_left, "the directory of a running process was removed");
    assert!(unrelated_left, "a directory whose name does not end in a process id was removed");
}

#[test]
fn a_cfg_cov_that_is_a_link_is_left_alone() {
    let base = scratch_target_dir("link-probe").parent().unwrap().parent().unwrap().to_path_buf();
    let elsewhere = base.join(format!("cfg-cov-link-target-{}", std::process::id()));
    let link = base.join(format!("cfg-cov-link-{}", std::process::id()));
    let mut ended = Command::new("true").spawn().expect("spawn true");
    let ended_pid = ended.id();
    ended.wait().unwrap();
    let victim = elsewhere.join(format!("victim-{ended_pid}"));
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::File::open(&victim)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600))
        .unwrap();
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    remove_ended_runs(&link);
    let left = victim.exists();
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir_all(&elsewhere);
    assert!(left, "a directory below a link was removed");
}
