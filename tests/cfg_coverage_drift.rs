//! Drift guarantee for the duplicated `package_set` graph guard.
//!
//! `package_set` is copied verbatim into four cfg-coverage test binaries. Each copy normalises
//! `cargo tree` output — stripping the `(*)` repeat marker, rewriting an absolute checkout path to
//! `(local)`, sorting and deduping — and each pins the same digest of the resulting default graph.
//! Nothing enforced that the four copies stay in agreement, so three of them could quietly stop
//! checking what the fourth still checks. That is what this binary enforces.
//!
//! It compares only what MUST agree. The four files legitimately differ elsewhere: they cover
//! different cfg features, and `v18_cfg_coverage.rs` carries additional tests of its own.
//!
//! The expected helper digest is PINNED rather than derived by comparing the copies to each other.
//! A pure cross-comparison passes when all four drift identically — for instance when a single
//! careless edit is applied to every copy at once — which is exactly the failure a duplicated guard
//! invites. Pinning forces any legitimate edit to be re-pinned deliberately.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// Every file carrying a copy of the guard.
const COPIES: [&str; 4] = [
    "tests/grpcweb_reflect_cfg_coverage.rs",
    "tests/h2probe_cfg_coverage.rs",
    "tests/race_cfg_coverage.rs",
    "tests/v18_cfg_coverage.rs",
];

/// The expected `package_set` body, pinned verbatim as measured 2026-09-01 across all four copies.
///
/// Pinned as TEXT rather than as a digest, deliberately. Hashing would need a digest crate, and
/// `sha2` is an optional dependency in this workspace — pulling one in for a test would add to the
/// very dependency graph these guards exist to keep minimal. Text also fails better: the assertion
/// prints the actual difference instead of two opaque hex strings.
///
/// Re-pin deliberately if the helper is ever legitimately changed — in every copy at once.
const EXPECTED_HELPER: &str = r#"fn package_set(raw: &str) -> String {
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
}"#;

/// The pinned default-graph digest each copy asserts against.
const EXPECTED_PINNED_CONST: &str =
    "5b4342dddd858f1413a0c6ffe529ef4a4ce815dace0636f4d6a8d67418f776f9";

/// The control proving each copy's guard is not vacuous: it makes `redb` enter the graph through
/// `--features persist` and asserts the package set actually changes. A copy without it pins a
/// digest with no local evidence that the digest could ever move.
const VACUITY_CONTROL: &str = "package_set_fires_on_a_real_added_dependency";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_copy(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Extract the `package_set` body: from the line opening the function through the first line that
/// is exactly `}`.
///
/// Deliberately line-based rather than brace-balanced. The body contains `format!("{} (local)")`,
/// whose braces sit inside a string literal; a brace counter that does not lex string literals is
/// only accidentally correct there, and would break on the next edit that adds an unbalanced brace
/// to a literal.
fn extract_helper(src: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in src.lines() {
        if !inside && line.starts_with("fn package_set(") {
            inside = true;
        }
        if inside {
            out.push(line);
            if line == "}" {
                return Some(out.join("\n"));
            }
        }
    }
    None
}

/// Extract the pinned default-graph digest: the first 64-character hex string on the line after
/// the `DEFAULT_GRAPH_PACKAGE_SET_SHA256` declaration, or on the declaration line itself.
fn extract_pinned_const(src: &str) -> Option<String> {
    let mut seen_decl = false;
    for line in src.lines() {
        if line.contains("DEFAULT_GRAPH_PACKAGE_SET_SHA256") {
            seen_decl = true;
        }
        if !seen_decl {
            continue;
        }
        if let Some(found) = hex64(line) {
            return Some(found);
        }
    }
    None
}

fn hex64(line: &str) -> Option<String> {
    let bytes: Vec<char> = line.chars().collect();
    for start in 0..bytes.len() {
        if bytes.len() - start < 64 {
            break;
        }
        let candidate: String = bytes[start..start + 64].iter().collect();
        if candidate.chars().all(|c| c.is_ascii_hexdigit()) {
            let before_ok = start == 0 || !bytes[start - 1].is_ascii_hexdigit();
            let after_ok = start + 64 >= bytes.len() || !bytes[start + 64].is_ascii_hexdigit();
            if before_ok && after_ok {
                return Some(candidate);
            }
        }
    }
    None
}

#[test]
fn package_set_helper_is_identical_across_all_copies() {
    let mut bodies: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for rel in COPIES {
        let src = read_copy(rel);
        let helper = extract_helper(&src)
            .unwrap_or_else(|| panic!("{rel}: no `fn package_set(` body found — did it move?"));
        bodies.entry(helper).or_default().push(rel);
    }

    assert_eq!(
        bodies.len(),
        1,
        "the four copies of `package_set` have drifted apart; groups: {:?}",
        bodies.values().collect::<Vec<_>>()
    );
    let (actual, _) = bodies.iter().next().expect("one body");
    assert_eq!(
        actual.as_str(),
        EXPECTED_HELPER,
        "all four copies agree with each other but no longer match the pinned body — they drifted \
         together. If this edit is intended, re-pin EXPECTED_HELPER deliberately."
    );
}

#[test]
fn pinned_constant_is_identical_across_all_copies() {
    for rel in COPIES {
        let src = read_copy(rel);
        let pinned = extract_pinned_const(&src)
            .unwrap_or_else(|| panic!("{rel}: no DEFAULT_GRAPH_PACKAGE_SET_SHA256 value found"));
        assert_eq!(
            pinned, EXPECTED_PINNED_CONST,
            "{rel} pins a different default-graph digest than its siblings"
        );
    }
}

/// Firing control. A guard that has never been observed failing is indistinguishable from a guard
/// that cannot fail, so this mutates a helper in memory and asserts the comparison notices.
#[test]
fn extractor_fires_on_a_mutated_helper() {
    let src = read_copy(COPIES[0]);
    let original = extract_helper(&src).expect("helper present");

    let mutated = original.replacen("lines.sort();", "lines.sort(); // drift", 1);
    assert_ne!(mutated, original, "the mutation did not apply — control is vacuous");
    assert_ne!(
        mutated.as_str(),
        EXPECTED_HELPER,
        "a changed helper still matched the pin — the comparison is not live"
    );
    assert_eq!(
        original.as_str(),
        EXPECTED_HELPER,
        "the unmutated helper must still match the pin"
    );
}

/// The extractor must fail loudly rather than silently returning nothing useful.
#[test]
fn extractor_reports_absence_rather_than_guessing() {
    assert!(extract_helper("fn something_else() {\n}\n").is_none());
    assert!(extract_pinned_const("no digest here").is_none());
    assert_eq!(
        hex64(&format!("    \"{EXPECTED_PINNED_CONST}\";")).as_deref(),
        Some(EXPECTED_PINNED_CONST)
    );
}

/// Strip `//` line comments so a commented-out or merely-mentioned control cannot satisfy a
/// presence check. Deliberately not a full lexer: it does not understand block comments or `//`
/// inside a string literal, which is sufficient here because the thing being located is a top-level
/// `fn` declaration.
fn without_line_comments(src: &str) -> String {
    src.lines()
        .map(|line| match line.find("//") {
            Some(i) => &line[..i],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every copy must keep the control that proves its own guard can still fail. Added in slice 2,
/// which is the slice that made it true across all four copies.
///
/// Matches the DECLARATION, not the bare name. A code review of this slice reproduced the weaker
/// form passing against a file whose control had been deleted and replaced by
/// `// TODO: restore package_set_fires_on_a_real_added_dependency` — a guard defeated by a comment,
/// which is the exact defect class this binary exists to prevent.
#[test]
fn every_copy_carries_the_vacuity_control() {
    let needle = format!("fn {VACUITY_CONTROL}");
    let missing: Vec<&str> = COPIES
        .into_iter()
        .filter(|rel| !without_line_comments(&read_copy(rel)).contains(&needle))
        .collect();

    assert!(
        missing.is_empty(),
        "these copies pin a digest with no local proof it can ever change — they lack \
         `{VACUITY_CONTROL}`: {missing:?}"
    );
}

/// Regression for the code-review finding: a comment that merely names the control must NOT satisfy
/// the presence guarantee.
#[test]
fn a_commented_out_control_does_not_count_as_present() {
    let commented = format!("// TODO: restore {VACUITY_CONTROL} one day\n");
    let needle = format!("fn {VACUITY_CONTROL}");
    assert!(
        !without_line_comments(&commented).contains(&needle),
        "a comment naming the control satisfied the presence check"
    );

    let real = format!("#[test]\nfn {VACUITY_CONTROL}() {{\n}}\n");
    assert!(
        without_line_comments(&real).contains(&needle),
        "a real declaration was not recognised"
    );
}
