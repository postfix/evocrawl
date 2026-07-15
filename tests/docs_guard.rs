//! Docs guard (OUT-06, RT:MINOR-4): shipped prose (README.md + docs/*.md) must NEVER restate the
//! EvoCrawl paper's **grey-box headline figures** as ours. The paper's coverage / form-submission
//! headline numbers were measured with server-side coverage instrumentation + a DB binlog on
//! instrumented targets over 24h — signals v3 has BANNED. v3 is black-box + inferred, so quoting
//! those figures as our results would be dishonest.
//!
//! This mirrors the send-monopoly negative-control discipline: the guard passes on the current
//! docs, and is proven **fireable** — `docs_guard_fires_on_a_banned_number` feeds a synthetic line
//! carrying a banned figure to the SAME scanner and asserts it is flagged. (A full manual proof:
//! insert `59% coverage` into README.md and this test FAILS; revert and it passes.)

use std::path::{Path, PathBuf};

use regex::RegexSet;

/// Banned phrasings (case-insensitive) — the paper's grey-box HEADLINE figures. Each pattern is
/// specific enough that it never matches honest prose but fires the moment the figure is inserted.
fn banned_patterns() -> Vec<&'static str> {
    vec![
        // The headline code-coverage figure (paper §V), grey-box, measured with instrumentation.
        r"(?i)59\s*%",
        r"(?i)59\s*percent",
        // The "5× more form submissions" headline (grey-box DB-binlog reward).
        r"(?i)5\s*[x×]\s*(more\s+)?(form|submission|coverage|code)",
        r"(?i)5\s*times\s*(more\s+)?(form|submission|coverage|code)",
    ]
}

/// Scan one doc's prose for banned grey-box headline figures. Returns each `(line_no, line)` that
/// matches a banned pattern.
fn scan_docs_prose(text: &str) -> Vec<(usize, String)> {
    let set = RegexSet::new(banned_patterns()).expect("valid banned patterns");
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if set.is_match(line) {
            hits.push((i + 1, line.to_string()));
        }
    }
    hits
}

/// Collect the shipped doc files: `README.md` + every `*.md` directly under `docs/`.
fn shipped_docs() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut docs = vec![root.join("README.md")];
    let docs_dir = root.join("docs");
    if let Ok(entries) = std::fs::read_dir(&docs_dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("md") {
                docs.push(p);
            }
        }
    }
    docs
}

/// OUT-06 docs guard: no shipped prose restates the paper's grey-box headline figures as ours.
#[test]
fn shipped_docs_never_restate_paper_greybox_headline_numbers() {
    let mut violations = Vec::new();
    for path in shipped_docs() {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for (line_no, line) in scan_docs_prose(&text) {
            violations.push(format!("{}:{}: `{}`", path.display(), line_no, line.trim()));
        }
    }
    assert!(
        violations.is_empty(),
        "docs restate the paper's grey-box headline figures as ours (we are black-box + inferred):\n{}",
        violations.join("\n")
    );
}

/// Fireable proof: the SAME scanner flags a synthetic doc line carrying a banned figure. This makes
/// the guard genuinely enforceable (not vacuously green), mirroring the send-monopoly control.
#[test]
fn docs_guard_fires_on_a_banned_number() {
    let banned_samples = [
        "EvoCrawl achieves 59% code coverage on our targets.",
        "We hit 59 percent coverage.",
        "It performs 5x more form submissions than the baseline.",
        "5× more form submissions were observed.",
        "5 times more coverage than a plain crawler.",
    ];
    for sample in banned_samples {
        let hits = scan_docs_prose(sample);
        assert!(
            !hits.is_empty(),
            "the docs guard must FIRE on a banned figure, but did not flag: `{sample}`"
        );
    }
    // Negative control: honest prose (no headline figures) must NOT be flagged.
    let honest = "v3 is black-box + inferred: submission is inferred and XSS is structural, so we \
                  do not restate the paper's grey-box coverage or form-submission headline figures.";
    assert!(
        scan_docs_prose(honest).is_empty(),
        "honest fidelity prose must not be flagged by the docs guard: `{honest}`"
    );
}
