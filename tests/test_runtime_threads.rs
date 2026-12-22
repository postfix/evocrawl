//! Every multi-thread `tokio::test` runtime must bound its workers.
//!
//! Without `worker_threads`, tokio starts one worker per core for every test. Tests run side by side,
//! so a scan of the suite wants hundreds of threads; under a task cap (`systemd-run ... TasksMax=512`)
//! a spawn fails, a runtime whose worker never starts leaves its tasks unrun, and the test hangs.
//! This test reads every `.rs` file under `tests/` and `src/` and names `file:line` of each offender.

use std::path::{Path, PathBuf};

/// 1-based line numbers of `tokio::test` attributes that ask for the multi-thread flavor without
/// `worker_threads`. An attribute may span lines; it ends at the `)]` that closes it.
fn unbounded_attributes(source: &str) -> Vec<usize> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim_start().starts_with("#[tokio::test") {
            let start = i;
            let mut attr = String::from(lines[i]);
            while !attr.contains(")]") && !attr.trim_end().ends_with(']') && i + 1 < lines.len() {
                i += 1;
                attr.push_str(lines[i]);
            }
            if attr.contains("multi_thread") && !attr.contains("worker_threads") {
                found.push(start + 1);
            }
        }
        i += 1;
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_multi_thread_test_runtime_bounds_its_workers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for sub in ["tests", "src"] {
        rust_files(&root.join(sub), &mut files);
    }
    files.sort();
    let mut offenders = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file).expect("read source");
        for line in unbounded_attributes(&source) {
            offenders.push(format!("{}:{line}", file.strip_prefix(root).unwrap().display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "multi_thread tokio::test without worker_threads (add `worker_threads = 4`):\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_scan_reads_single_and_multi_line_attributes() {
    let source = "\
@[tokio::test]
async fn plain() {}
@[tokio::test(flavor = \"multi_thread\")]
async fn unbounded() {}
@[tokio::test(flavor = \"multi_thread\", worker_threads = 4)]
async fn bounded() {}
@[tokio::test(
    flavor = \"multi_thread\"
)]
async fn unbounded_over_lines() {}
@[tokio::test(
    flavor = \"multi_thread\",
    worker_threads = 2
)]
async fn bounded_over_lines() {}
@[tokio::test(flavor = \"current_thread\")]
async fn current() {}
"
    .replace('@', "#");
    assert_eq!(unbounded_attributes(&source), vec![3, 7]);
}
