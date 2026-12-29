//! BUILD-33 (v18.0 P101) — the LOCAL byte-unchanged-default proofs for the three v18 gRPC-completion
//! features `proto-h2-reflect` / `proto-grpcweb-import` / `proto-grpcweb-mutate`. Mirrors
//! `tests/h2probe_cfg_coverage.rs` + the multi-feature `tests/v10_cfg_coverage.rs`, and honours
//! ✎RT-MAJOR-D (extend the WHOLE source-diff cfg-coverage guard SUITE, SEPARATE per-feature nm marker
//! sets — the v18 symbols CANNOT go in `REFLECT_MARKERS`, whose negative control builds `--features
//! proto-grpcweb-reflect` only + asserts ALL present).
//!
//! THREE independent proofs:
//! (a) **`nm` cfg-coverage gate** — the DEFAULT rlib contains NONE of the v18-only marker symbols;
//!     each feature's OWN rlib contains its OWN markers (SEPARATE per-feature sets, built WITH that
//!     feature). `cargo tree` catches only *crate* drift; it is blind to un-gated intra-crate codegen
//!     — this symbol diff is the load-bearing local proof.
//! (b) **cargo-tree default-graph sha256** == the pinned HEAD value (all three features are
//!     off-by-default; `h2` enters ONLY the proto-h2-reflect graph, the import/mutate legs add zero
//!     crate over reflect+discover, so the DEFAULT graph is byte-unchanged).
//! (c) **no-always-compiled-source-diff guard** — after stripping every v18 `#[cfg(...)]` region from
//!     each always-compiled file this phase edited (`src/lib.rs`, `src/protocol/mod.rs`,
//!     `src/detect/mod.rs` — the module registrations), (1) NO v18 marker survives, and (2) the
//!     stripped text equals the same file at `git show <baseline>:<file>` stripped (the last reviewed
//!     phase commit named in `tests/guard_baseline.txt`; a later phase re-pins it there) — no non-`#[cfg]` line
//!     changed.
//!
//! Not gated on any feature — it MUST run on the default `cargo test`. Each build uses its OWN
//! target-dir so the gate is hermetic + independent of prior state.

use std::process::Command;

/// SEPARATE per-feature nm marker sets (✎RT-MAJOR-D / BUILD-33). Each is a `pub`, non-generic,
/// `#[inline(never)]` reserved marker in the fully-gated skeleton module for that feature; it appears
/// in that feature's rlib and is ABSENT from the default rlib. They CANNOT go in `REFLECT_MARKERS`
/// (whose negative control builds `--features proto-grpcweb-reflect` only, which enables none of
/// these). P102/P103/P105 replace the reserved bodies with real symbols (extend these sets then).
const H2_REFLECT_MARKERS: &[&str] = &["h2_reflect_transport_marker"];
const IMPORT_MARKERS: &[&str] = &["descriptor_pool_from_bytes"];
const MUTATE_MARKERS: &[&str] = &[
    "mutate_injection_verdict",
    "mutate_mass_assignment_verdict",
    "mutate_robustness_verdict",
];

/// Every v18 marker (union) — for the DEFAULT-absent assertion.
fn all_v18_markers() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    v.extend_from_slice(H2_REFLECT_MARKERS);
    v.extend_from_slice(IMPORT_MARKERS);
    v.extend_from_slice(MUTATE_MARKERS);
    v
}

/// The DEFAULT dependency PACKAGE SET, hashed. Renamed from `HEAD_CARGO_TREE_SHA256` deliberately:
/// the old constant hashed raw `cargo tree` stdout, which embeds the absolute checkout path, so it
/// only ever matched on the machine that recorded it. Renaming forces a deliberate re-take rather
/// than letting a stale value compile through.
const DEFAULT_GRAPH_PACKAGE_SET_SHA256: &str =
    "5b4342dddd858f1413a0c6ffe529ef4a4ce815dace0636f4d6a8d67418f776f9";

/// Always-compiled files edited in P101/P102: every hunk in them MUST be a v18-`#[cfg]`-gated region.
/// The source-diff guard strips the v18 regions and proves nothing else changed.
/// P101: `src/lib.rs` (the `proto-h2-reflect` transport reg — NOT in any prior guard's list),
/// `src/protocol/mod.rs` (the `proto-grpcweb-import` shim reg — also covered by the reflect guard),
/// `src/detect/mod.rs` (the `proto-grpcweb-mutate` engine reg — also covered by the h2probe/race
/// guards). P102 (Leg 2 import): `src/cli.rs` (the `--grpc-descriptor` Scan flag) + `src/main.rs`
/// (the Scan-path import enrichment `let` shadow) — both fully `proto-grpcweb-import`-gated. The
/// skeleton/impl module bodies live in NEW, fully-gated files (not always-compiled ⇒ not listed).
const ALWAYS_COMPILED_EDITED: &[&str] = &[
    "src/lib.rs",
    "src/protocol/mod.rs",
    "src/detect/mod.rs",
    "src/cli.rs",
    "src/main.rs",
    "src/detect/sarif.rs",
];

// ── nm cfg-coverage gate ────────────────────────────────────────────────────────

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

fn nm_symbols(rlib: &std::path::Path) -> String {
    let out = Command::new("nm")
        .arg(rlib)
        .output()
        .expect("run nm (binutils)");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The DEFAULT rlib contains NO v18-only symbol — the local byte-unchanged-default proof.
#[test]
fn default_rlib_has_no_v18_only_symbols() {
    let rlib = build_rlib(&[], "cfg-cov-v18-default");
    let syms = nm_symbols(&rlib);
    assert!(
        syms.contains("run_scan"),
        "nm returned no symbols for the default rlib — gate is vacuous"
    );
    let leaked: Vec<&str> = all_v18_markers()
        .into_iter()
        .filter(|m| syms.contains(*m))
        .collect();
    assert!(
        leaked.is_empty(),
        "cfg-coverage FAILED: v18-only symbols leaked into the DEFAULT rlib: {leaked:?} — a P101 \
         hunk in an always-compiled file is not gated behind its `proto-*` feature"
    );
}

/// NEGATIVE CONTROL (proto-h2-reflect): its OWN rlib contains its OWN marker(s) — proving the gate is
/// not vacuous and would fire on an un-gated leak into the default build.
#[test]
fn negative_control_h2_reflect_rlib_contains_its_symbols() {
    let rlib = build_rlib(&["proto-h2-reflect"], "cfg-cov-v18-h2reflect");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = H2_REFLECT_MARKERS
        .iter()
        .filter(|m| !syms.contains(*m))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "negative-control FAILED: proto-h2-reflect markers MISSING from the --features \
         proto-h2-reflect rlib: {missing:?}"
    );
}

/// NEGATIVE CONTROL (proto-grpcweb-import): its OWN rlib contains its OWN marker(s).
#[test]
fn negative_control_import_rlib_contains_its_symbols() {
    let rlib = build_rlib(&["proto-grpcweb-import"], "cfg-cov-v18-import");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = IMPORT_MARKERS
        .iter()
        .filter(|m| !syms.contains(*m))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "negative-control FAILED: proto-grpcweb-import markers MISSING from the --features \
         proto-grpcweb-import rlib: {missing:?}"
    );
}

/// NEGATIVE CONTROL (proto-grpcweb-mutate): its OWN rlib contains its OWN marker(s).
#[test]
fn negative_control_mutate_rlib_contains_its_symbols() {
    let rlib = build_rlib(&["proto-grpcweb-mutate"], "cfg-cov-v18-mutate");
    let syms = nm_symbols(&rlib);
    let missing: Vec<&str> = MUTATE_MARKERS
        .iter()
        .filter(|m| !syms.contains(*m))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "negative-control FAILED: proto-grpcweb-mutate markers MISSING from the --features \
         proto-grpcweb-mutate rlib: {missing:?}"
    );
}

// ── cargo-tree default-graph invariant ──────────────────────────────────────────

/// Normalise `cargo tree --prefix none` output into a stable PACKAGE SET.
///
/// This replaced a raw hash of `cargo tree` stdout, which was pinned to the ABSOLUTE PATH OF THE
/// CHECKOUT: cargo prints local workspace packages as `name vX.Y.Z (/abs/path)`, so the guard
/// passed only on the machine where its constant was recorded. Proven by reproduction —
/// substituting a CI runner's checkout path into this machine's output reproduces the exact hash CI
/// reported. Three things are removed:
///
///  1. the absolute manifest path on local packages, replaced by `(local)` rather than deleted, so a
///     local package stays distinguishable from a published one of the same name and version;
///  2. the ` (*)` marker cargo appends where it elides an already-printed subtree, so one package
///     cannot appear as two distinct entries;
///  3. ordering and repetition, by sorting and de-duplicating.
///
/// `(proc-macro)` is deliberately KEPT — it is a property of the package, not of the machine.
fn package_set(raw: &str) -> String {
    let mut lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let l = l.strip_suffix(" (*)").unwrap_or(l);
            match l.find(" (/") {
                Some(i) if l.ends_with(')') => format!("{} (local)", &l[..i]),
                _ => l.to_string(),
            }
        })
        .collect();
    lines.sort();
    lines.dedup();
    lines.join("\n")
}

/// The default graph's package set: `cargo tree -e no-dev --prefix none`, normalised.
fn default_graph_package_set() -> String {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let manifest = env!("CARGO_MANIFEST_DIR");
    let out = Command::new(cargo)
        .args(["tree", "-e", "no-dev", "--prefix", "none"])
        .current_dir(manifest)
        .output()
        .expect("run cargo tree");
    assert!(out.status.success(), "cargo tree failed");
    package_set(&String::from_utf8_lossy(&out.stdout))
}

/// The default dependency graph is unchanged: the optional `h2` dep and the four v18 features are
/// off-by-default, so new crates enter ONLY their own graphs.
#[test]
fn cargo_tree_default_graph_byte_unchanged() {
    let sha = sha256_hex(default_graph_package_set().as_bytes());
    assert_eq!(
        sha, DEFAULT_GRAPH_PACKAGE_SET_SHA256,
        "the DEFAULT dependency package set changed — the v18 features / optional h2 dep must not \
         touch the default dependency graph"
    );
}

/// REGRESSION TEST for the defect this replaced: the same graph under two different checkout paths
/// must compare equal. Against the old raw-stdout hash these differed, which is exactly why every
/// one of these guards failed on CI while passing locally.
#[test]
fn package_set_ignores_the_checkout_path() {
    let here = "evocrawl v0.1.0 (/home/dev/src/evocrawl)\nserde v1.0.228\n";
    let there = "evocrawl v0.1.0 (/home/runner/work/evocrawl/evocrawl)\nserde v1.0.228\n";
    assert_ne!(
        here, there,
        "the fixture must actually differ, or the test is vacuous"
    );
    assert_eq!(
        package_set(here),
        package_set(there),
        "the package set must not depend on where the repository is checked out"
    );
}

/// The set must not depend on how cargo chose to draw or order the tree.
#[test]
fn package_set_ignores_tree_rendering() {
    let a = "serde v1.0.228\nanyhow v1.0.103\nserde v1.0.228 (*)\n";
    let b = "anyhow v1.0.103\nserde v1.0.228\n";
    assert_eq!(package_set(a), package_set(b));
}

/// ...but it MUST still notice a package entering. A normaliser widened until everything compares
/// equal would satisfy the other tests while leaving the guard useless.
#[test]
fn package_set_detects_an_added_package() {
    let before = "serde v1.0.228\nanyhow v1.0.103\n";
    let after = "serde v1.0.228\nanyhow v1.0.103\nredb v4.1.0\n";
    assert_ne!(package_set(before), package_set(after));
    assert!(package_set(after).contains("redb v4.1.0"));
}

/// `(proc-macro)` is part of the package's identity, not the machine's, so it survives.
#[test]
fn package_set_keeps_proc_macro_marker() {
    let raw = "serde_derive v1.0.228 (proc-macro)\nserde_derive v1.0.228 (proc-macro) (*)\n";
    assert_eq!(package_set(raw), "serde_derive v1.0.228 (proc-macro)");
}

/// The process-level control: enabling a feature that pulls in a real crate must move the set.
#[test]
fn package_set_fires_on_a_real_added_dependency() {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let manifest = env!("CARGO_MANIFEST_DIR");
    let out = Command::new(cargo)
        .args([
            "tree",
            "-e",
            "no-dev",
            "--prefix",
            "none",
            "--features",
            "persist",
        ])
        .current_dir(manifest)
        .output()
        .expect("run cargo tree --features persist");
    assert!(out.status.success(), "cargo tree failed");
    let with_persist = package_set(&String::from_utf8_lossy(&out.stdout));
    assert_ne!(
        default_graph_package_set(),
        with_persist,
        "the guard did not notice redb entering via --features persist — it is vacuous"
    );
    assert!(
        with_persist.contains("redb v"),
        "expected redb in the persist graph"
    );
}

// ── no-always-compiled-source-diff guard ────────────────────────────────────────

/// The non-default v18 `#[cfg(...)]` families whose regions are stripped by the source-diff guard —
/// the three P101 module-registration gates (all single-feature; P101 uses no compound `all(...)`
/// forms). Stripping these leaves the truly-DEFAULT-compiled source, so the guard asserts no line
/// that lands in the default single-static-musl binary changed.
const NON_DEFAULT_CFGS: &[&str] = &[
    "#[cfg(feature=\"proto-h2-reflect\")]",
    "#[cfg(feature=\"proto-grpcweb-import\")]",
    "#[cfg(feature=\"proto-grpcweb-mutate\")]",
    // v19.0 P107 (UNDOC-01): `discover` is OFF by default (since v13); its regions are absent from
    // the DEFAULT single-static-musl binary, so the byte-unchanged-default source-diff guard must
    // strip them too — else a legitimately default-inert `#[cfg(feature="discover")]` addition to an
    // always-compiled file falsely trips the HEAD comparison.
    "#[cfg(feature=\"discover\")]",
    // v20.0 P118 (OUT-22): `dom-xss`/`sidecar` are OFF by default; the two-axis §9.3 SARIF property
    // (`evocrawl/dom_capabilities`) is `#[cfg(any(feature="dom-xss",feature="sidecar"))]`-gated ⇒ it is
    // absent from the DEFAULT single-static-musl binary, so the byte-unchanged-default source-diff
    // guard must strip that region too — else this legitimately default-inert P118 addition to an
    // always-compiled file (`src/detect/sarif.rs`) falsely trips the HEAD comparison.
    "#[cfg(any(feature=\"dom-xss\",feature=\"sidecar\"))]",
    // v21.0 secret-exposure detection: `secretscan` is OFF by default; its module declaration
    // in src/lib.rs and its conversion in src/detect/mod.rs are absent from the DEFAULT
    // single-static-musl binary, so the byte-unchanged-default source-diff guard must strip
    // that region too — same precedent as `discover` (P107) and `dom-xss`/`sidecar` (P118).
    "#[cfg(feature=\"secretscan\")]",
    // The capability module is shared by the protocol adapters, the injection families and the
    // secret scan: its gate in src/lib.rs names all three. Both forms are off by default.
    "#[cfg(any(feature=\"proto\",feature=\"inject\"))]",
    "#[cfg(any(feature=\"proto\",feature=\"inject\",feature=\"secretscan\"))]",
];

/// The v18-only gate (part-(1) marker-survival strip) — same three forms.
const V18_CFG: &[&str] = NON_DEFAULT_CFGS;

/// Strip every region gated by ANY `#[cfg(...)]` attribute in `cfgs` (INCLUDING the item's leading
/// doc-comment / attribute block, which attaches to the gated item) from `src`. Returns the remaining
/// lines. (Copied verbatim from the sibling cfg-coverage guards — self-contained per test binary.)
fn strip_cfg_regions(src: &str, cfgs: &[&str]) -> Vec<String> {
    let is_lead = |t: &str| {
        t.starts_with("///") || t.starts_with("//!") || t.starts_with("//") || t.starts_with("#[")
    };
    let lines: Vec<&str> = src.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        let norm: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        if cfgs.contains(&norm.as_str()) {
            while out.last().map(|l| is_lead(l.trim())).unwrap_or(false) {
                out.pop();
            }
            i += 1;
            while i < lines.len() {
                let tt = lines[i].trim();
                if tt.is_empty() || is_lead(tt) {
                    i += 1;
                } else {
                    break;
                }
            }
            let mut depth: i32 = 0;
            let mut paren: i32 = 0;
            let mut saw_brace = false;
            while i < lines.len() {
                let l = lines[i];
                i += 1;
                depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
                paren += l.matches('(').count() as i32 - l.matches(')').count() as i32;
                if l.contains('{') {
                    saw_brace = true;
                }
                if saw_brace && depth <= 0 {
                    break;
                }
                if !saw_brace && paren <= 0 {
                    let trimmed = l.trim_end();
                    if trimmed.ends_with(';') || trimmed.ends_with(',') {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(lines[i].to_string());
        i += 1;
    }
    out
}

/// Strip only the v18 regions (part-(1) marker survival).
fn strip_v18_cfg(src: &str) -> Vec<String> {
    strip_cfg_regions(src, V18_CFG)
}

/// The non-blank, trimmed-right lines after stripping EVERY v18 gated region — leaving the
/// truly-default-compiled source for the byte-unchanged comparison (blank-line-insensitive).
fn normalize(src: &str) -> Vec<String> {
    strip_cfg_regions(src, NON_DEFAULT_CFGS)
        .into_iter()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.trim().is_empty())
        .collect()
}

/// The commit that the always-compiled files are compared with: the last reviewed phase commit, kept
/// in `tests/guard_baseline.txt` (one line, the full commit id) so that every cfg guard reads the same
/// one. A later phase re-pins the guards by editing that file; no test source changes.
const GUARD_BASELINE_FILE: &str = include_str!("guard_baseline.txt");

/// `git show <baseline>:<rel>` — the file content at the guard baseline.
///
/// PANICS when the baseline cannot be read: a guard that compared nothing would report green. On a
/// shallow clone the commit is missing; deepen it (`git fetch --unshallow`, CI: fetch-depth 0).
fn git_show_baseline(rel: &str) -> String {
    let baseline = GUARD_BASELINE_FILE.trim();
    let out = Command::new("git")
        .args(["show", &format!("{baseline}:{rel}")])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap_or_else(|e| panic!("run git show {baseline}:{rel}: {e}"));
    assert!(
        out.status.success(),
        "cannot read {baseline}:{rel}, the commit named in tests/guard_baseline.txt.\n\
         This guard compares always-compiled files with that commit and cannot run without it; \
         skipping would report a green result having compared nothing. If this is a shallow \
         clone, deepen it (`git fetch --unshallow`, CI: fetch-depth 0); if the commit is gone, \
         re-pin the file to the last reviewed phase commit."
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// FIREABLE CONTROL — the claim this guard exists to make.
///
/// A guard that cannot fail proves nothing, and that is exactly what this one had become: while the
/// comparison read `HEAD`, it held each file against itself and always agreed. This control takes the
/// baseline text of a protected file, splices in an ordinary NON-cfg-gated line, and asserts the
/// normalised forms now differ — i.e. the comparison can still tell an un-gated change from no change.
///
/// It is the same discipline as `docs_guard_fires_on_a_banned_number` and
/// `build07_negative_control_gate_fires_on_redb_via_persist`: prove the check fires, do not assume it.
#[test]
fn guard_fires_on_a_non_cfg_change() {
    let rel = "src/detect/sarif.rs";
    let baseline = git_show_baseline(rel);
    let clean = normalize(&baseline);
    assert!(
        clean.len() > 10,
        "baseline for {rel} normalised to almost nothing — the control would be vacuous"
    );

    // An ordinary line: no `#[cfg]`, not a comment, so nothing strips it.
    let tampered = format!("{baseline}\npub fn smuggled_in_without_a_cfg_gate() {{}}\n");
    let dirty = normalize(&tampered);
    assert_ne!(
        clean, dirty,
        "the source-diff comparison did NOT notice an un-gated addition to {rel} — the guard is \
         vacuous and cannot detect an unauthorised change"
    );

    // And the reverse: a cfg-gated addition IS stripped, so the guard stays silent about a
    // legitimately default-inert change. Without this half the control could "pass" simply by
    // flagging everything.
    let gated =
        format!("{baseline}\n#[cfg(feature = \"discover\")]\npub fn legitimately_gated() {{}}\n");
    assert_eq!(
        clean,
        normalize(&gated),
        "a properly cfg-gated addition to {rel} was NOT stripped — the guard would fire on \
         legitimate default-inert work"
    );
}

/// Reviewed changes to always-compiled files that are ON in the default build, as (file, exact
/// line). The cfg strip cannot remove them, so before the comparison with the baseline each listed
/// line is removed from its file; nothing else is exempt. A listed line must be present EXACTLY
/// ONCE in the current file, otherwise the guard fails: a duplicated, edited or missing line is a
/// change nobody reviewed. Adding an entry is a decision for the user.
///
/// Empty: the guards compare with the last reviewed phase commit (`tests/guard_baseline.txt`), and
/// the lines listed here while the baseline predated them (`src/main.rs`: the `jstier2`
/// `jsanalyze::init_process()` call that runs first in `main`) are part of that commit, so they are
/// no difference any more. The mechanism stays, and `reviewed_lines_exempt_only_themselves` runs it
/// on a synthetic list.
const REVIEWED_DEFAULT_LINES: &[(&str, &str)] = &[];

/// The line that the reviewed lines of a file must directly follow, in the listed order.
const REVIEWED_ANCHORS: &[(&str, &str)] = &[];

/// `lines` (normalised) without the reviewed lines of `rel`. `Err` names a reviewed line that is not
/// present exactly once, or that does not directly follow the anchor of its file.
fn without_reviewed(rel: &str, lines: Vec<String>) -> Result<Vec<String>, String> {
    without_reviewed_in(REVIEWED_DEFAULT_LINES, REVIEWED_ANCHORS, rel, lines)
}

/// `without_reviewed` for an explicit list, so the control can run the mechanism on a synthetic one.
fn without_reviewed_in(
    listed: &[(&str, &str)],
    anchors: &[(&str, &str)],
    rel: &str,
    lines: Vec<String>,
) -> Result<Vec<String>, String> {
    let reviewed: Vec<&str> = listed
        .iter()
        .filter(|(file, _)| *file == rel)
        .map(|(_, line)| *line)
        .collect();
    for want in &reviewed {
        let found = lines.iter().filter(|l| l.trim() == *want).count();
        if found != 1 {
            return Err(format!(
                "reviewed line `{want}` of {rel} is present {found} times, expected exactly once"
            ));
        }
    }
    if let Some((_, anchor)) = anchors.iter().find(|(file, _)| *file == rel) {
        let at = lines.iter().position(|l| l.trim() == *anchor);
        let in_place = at.is_some_and(|at| {
            reviewed
                .iter()
                .enumerate()
                .all(|(i, want)| lines.get(at + 1 + i).is_some_and(|l| l.trim() == *want))
        });
        if !in_place {
            return Err(format!(
                "the reviewed lines of {rel} do not directly follow `{anchor}`, in order"
            ));
        }
    }
    Ok(lines
        .into_iter()
        .filter(|l| !reviewed.contains(&l.trim()))
        .collect())
}

/// FIREABLE CONTROL for the reviewed-lines list: it exempts exactly the listed lines. The production
/// list is empty, so against the baseline an added line is a difference whatever it says. The
/// mechanism is run on a synthetic list: the baseline with the listed lines added is accepted; with
/// an unlisted line added, with a listed line twice, edited, moved or separated from its anchor, or
/// with a listed line of another file, it is not.
#[test]
fn reviewed_lines_exempt_only_themselves() {
    const LISTED: &[(&str, &str)] = &[
        ("src/main.rs", "synthetic_first();"),
        ("src/main.rs", "synthetic_second();"),
    ];
    const ANCHORS: &[(&str, &str)] = &[("src/main.rs", "async fn main() -> Result<()> {")];
    let rel = "src/main.rs";
    let clean = normalize(&git_show_baseline(rel));

    // The production list: the baseline is accepted as it is, and an added line is a difference.
    assert_eq!(without_reviewed(rel, clean.clone()).unwrap(), clean);
    let mut added = clean.clone();
    added.push("    std::process::exit(1);".to_string());
    assert_ne!(
        without_reviewed(rel, added).unwrap(),
        clean,
        "an unlisted line was exempted"
    );

    // The mechanism, on the synthetic list.
    let reviewed: Vec<String> = LISTED.iter().map(|(_, l)| format!("    {l}")).collect();
    let anchor = ANCHORS[0].1;
    let anchor_at = clean
        .iter()
        .position(|l| l.trim() == anchor)
        .expect("the baseline has the anchor");
    // The reviewed lines directly after the anchor, then `extra` at the end.
    let with = |extra: &[&str]| {
        let mut v = clean.clone();
        for (i, l) in reviewed.iter().enumerate() {
            v.insert(anchor_at + 1 + i, l.clone());
        }
        v.extend(extra.iter().map(|l| l.to_string()));
        v
    };
    let check = |lines: Vec<String>| without_reviewed_in(LISTED, ANCHORS, rel, lines);

    // The reviewed lines alone: accepted.
    assert_eq!(check(with(&[])).unwrap(), clean);
    // An unlisted line next to them: still a difference.
    let unlisted = check(with(&["    std::process::exit(1);"])).unwrap();
    assert_ne!(unlisted, clean, "an unlisted line was exempted");
    // A listed line twice: refused.
    assert!(check(with(&[reviewed[1].as_str()])).is_err());
    // A listed line edited: the listed text is no longer there, so it is refused.
    let edited: Vec<String> = with(&[])
        .into_iter()
        .map(|l| {
            l.replace(
                "synthetic_second();",
                "synthetic_second(); std::process::exit(1);",
            )
        })
        .collect();
    assert!(check(edited).is_err());
    // The reviewed lines moved behind the argument parsing: refused.
    let mut moved = clean.clone();
    let at = moved
        .iter()
        .position(|l| l.contains("Cli::parse()"))
        .expect("main parses its arguments");
    for (i, l) in reviewed.iter().enumerate() {
        moved.insert(at + 1 + i, l.clone());
    }
    assert!(
        check(moved).is_err(),
        "the lines were moved behind Cli::parse() and still accepted"
    );
    // Another line between the anchor and the reviewed lines, or the lines swapped: refused.
    let mut gap = with(&[]);
    gap.insert(anchor_at + 1, "    let early = 1;".to_string());
    assert!(check(gap).is_err());
    let mut swapped = with(&[]);
    swapped.swap(anchor_at + 1, anchor_at + 2);
    assert!(check(swapped).is_err());
    // A listed line of main.rs is no exemption for another file.
    assert_ne!(
        without_reviewed_in(LISTED, ANCHORS, "src/cli.rs", with(&[])).unwrap(),
        clean
    );
}

/// The pinned baseline must be readable for every protected file. Failing here names the problem
/// directly instead of surfacing it deep inside a comparison.
#[test]
fn guard_baseline_is_readable() {
    for &rel in ALWAYS_COMPILED_EDITED {
        let content = git_show_baseline(rel);
        assert!(
            content.len() > 100,
            "pinned baseline for {rel} came back suspiciously short — the anchor may be wrong"
        );
    }
}

#[test]
fn no_always_compiled_source_diff_under_v18_cfg() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let markers = all_v18_markers();
    for &rel in ALWAYS_COMPILED_EDITED {
        let current = std::fs::read_to_string(manifest.join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));

        // (1) DURABLE: after stripping v18 regions, NO v18 marker survives — every v18 reference in
        //     an always-compiled file is inside its `proto-*` cfg region.
        let stripped = strip_v18_cfg(&current).join("\n");
        for marker in &markers {
            assert!(
                !stripped.contains(marker),
                "always-compiled file {rel}: v18 marker `{marker}` survives outside a v18 \
                 `#[cfg(feature=\"proto-*\")]` region — the P101 edit is not fully gated"
            );
        }

        // Sanity: the strip left a non-trivial always-compiled body (not vacuously empty).
        assert!(
            stripped.len() > 100,
            "strip of {rel} produced suspiciously little output — guard may be broken"
        );

        // (2) MEANINGFUL vs the guard baseline (tests/guard_baseline.txt): stripping the non-default regions from both
        //     the current file and the baseline yields the same NON-v18 source — so no non-`#[cfg]`
        //     line changed. (Blank-line-insensitive.) Unconditional: an unreadable baseline now
        //     panics inside `git_show_baseline` rather than silently skipping the comparison.
        let baseline = git_show_baseline(rel);
        let current_lines = without_reviewed(rel, normalize(&current))
            .unwrap_or_else(|e| panic!("always-compiled file {rel}: {e}"));
        assert_eq!(
            current_lines,
            normalize(&baseline),
            "always-compiled file {rel}: a NON-v18 line changed vs the guard baseline commit \
             in tests/guard_baseline.txt (after stripping every non-default `#[cfg(...)]` region) — the \
             default binary is not byte-unchanged"
        );
    }
}

// ── minimal sha256 (no dev-dep; self-contained) ─────────────────────────────────

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, wi) in w.iter_mut().enumerate().take(16) {
            *wi = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ ((!v[4]) & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3].wrapping_add(t1);
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1.wrapping_add(t2);
        }
        for (hi, vi) in h.iter_mut().zip(v.iter()) {
            *hi = hi.wrapping_add(*vi);
        }
    }
    let mut s = String::with_capacity(64);
    for word in h {
        s.push_str(&format!("{word:08x}"));
    }
    s
}
