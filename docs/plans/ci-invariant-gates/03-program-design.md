# Program Design: CI invariant gates

## Files

| File | New/edit | Why it lives there |
|---|---|---|
| `scripts/ci-lib.sh` | new | The three-outcome vocabulary (`PASS`/`FAIL`/`SKIPPED`) and the roll-up exit code, in one place so all three groups report identically. Lives beside the gate scripts it wraps. |
| `scripts/ci-correctness.sh` | new | Group 1: clippy ×2 and the deterministic suite. A script, not YAML, so a maintainer runs exactly what CI runs. |
| `scripts/ci-invariants.sh` | new | Group 2: the existing safety gates plus their negative controls. Wraps `isolation-gate.sh` / `banned-dep-gate.sh` rather than reimplementing them. |
| `scripts/ci-release-shape.sh` | new | Group 3: musl static build, `ldd` linkage assertion, sidecar build. Separate because it is the only group needing a cross toolchain. |
| `.github/workflows/ci.yml` | new | The thin wrapper: triggers, three parallel jobs, one `run:` line each. The only file with no local witness, kept as small as possible for that reason. |
| `tests/common/mod.rs` | edit | Gains `classify_spec_output` + its unit tests. Both SMTC callers already `mod common;` (`idor_integration.rs:12`, `xss_integration.rs:7`), so the fix and its tests live once. |
| `tests/idor_integration.rs` | edit | Replaces the brittle `Ok(_)` assert at `:459` with the three-outcome classifier. |
| `tests/xss_integration.rs` | edit | Same change at `:401`. |
| `docs/BUILD.md` | edit | Points "Invariant checks (run at release)" at the scripts and records the openly-skipped formatting guarantee. |

No file under `src/` changes, so the default dependency-graph hash `a7753795…` and the shipped binary are untouched.

## Types & signatures

```sh
# scripts/ci-lib.sh — sourced, never executed directly.
ci_pass    <guarantee>                 # prints "PASS     <guarantee>"
ci_fail    <guarantee> <detail>        # prints "FAIL     <guarantee>: <detail>", sets CI_FAILED=1
ci_skip    <guarantee> <reason>        # prints "SKIPPED  <guarantee>: <reason>" — never a failure
ci_run     <guarantee> <cmd> [args..]  # runs cmd; exit 0 => ci_pass, else ci_fail with the exit code
ci_summary                             # prints the roll-up; exit 1 iff any ci_fail fired, else 0
```

Every group script is `set -eu`, sources `ci-lib.sh`, calls `ci_run`/`ci_skip` once per guarantee, and
ends in `ci_summary`. A guarantee is never merely absent: it is `PASS`, `FAIL`, or `SKIPPED` with a
stated reason.

```rust
// tests/common/mod.rs
/// How an SMTC analyzer-spec invocation actually turned out. The point of the type is that
/// "the tool could not answer" is a distinct outcome from "the tool found a violation".
#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)] // not every test binary that includes `common` uses this
pub enum SpecOutcome {
    /// The spec ran and reported zero findings.
    Clean,
    /// The spec ran and reported at least one finding — a real invariant violation.
    Findings(String),
    /// The spec did not produce a verdict (absent binary, daemon timeout, cold index, crash).
    Unavailable(String),
}

#[allow(dead_code)]
pub fn classify_spec_output(exited_ok: bool, combined: &str) -> SpecOutcome;
```

Classification rule, in order — **corrected 2026-09-01**:

1. **A rendered verdict wins first.** Every `N finding(s)` count in the body is scanned; any non-zero
   count is `Findings`, an all-zero report is `Clean`. This is checked BEFORE any error handling.
2. Otherwise, a body carrying `"ok": false` or an `"error"` object with a `code` is `Unavailable`
   (the shape a timed-out daemon returns).
3. Otherwise, a non-zero exit with no finding text is `Unavailable`.

**What this paragraph said before, and why it was wrong.** It put the error check first: *"a body
carrying `"ok": false` or an `"error"` object with a `code` is `Unavailable` … otherwise
`0 finding(s)` is `Clean`"*. That ordering is the security-relevant one and it was stated backwards.
Under it, a spec that reported real findings AND carried error text would be classified
`Unavailable` — an unavailable tool masking a reported violation, which is the exact failure the
implementation was written to prevent.

The shipped code and its `spec_findings_beat_error_text` test have always done it the right way
round; only this prose was wrong. It is corrected rather than deleted so the discrepancy is on the
record: a reader who trusted this document over the code would have re-implemented the masking bug.

## Call stack

```
push / pull_request on AE
├─ job "correctness"  ->  bash scripts/ci-correctness.sh
│    . scripts/ci-lib.sh
│    ci_run  "clippy (default)"   cargo clippy --all-targets -- -D warnings -A clippy::manual_contains
│    ci_run  "clippy (features)"  cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc -- -D warnings -A clippy::manual_contains
│    ci_skip "clippy::manual_contains" "1 known instance at src/detect/sarif.rs:171; unfixable while the v18 guard diffs that file against HEAD (F-1)"
│    ci_skip "rustfmt"             "1394 diffs; blocked behind F-1"
│    ci_run  "deterministic suite" cargo test -p evocrawl --no-fail-fast
│    ci_summary
├─ job "invariants"   ->  bash scripts/ci-invariants.sh
│    ci_run "binary isolation"        scripts/isolation-gate.sh
│    ci_run "banned dependency class" scripts/banned-dep-gate.sh
│    ci_run "banned-dep control"      scripts/banned-dep-gate.sh --negative-control
│    ci_run "send monopoly"           cargo test -p evocrawl --test sec_regression
│    ci_run "banned-dep gate test"    cargo test -p evocrawl --test banned_dep_gate
│    ci_run "v18 cfg coverage"        cargo test -p evocrawl --test v18_cfg_coverage
│    ci_summary
└─ job "release-shape" -> bash scripts/ci-release-shape.sh
     ci_run "musl static build"  cargo build -p evocrawl --release --target x86_64-unknown-linux-musl
     ci_run "static linkage"     assert_ldd_static target/x86_64-unknown-linux-musl/release/evocrawl
     ci_run "sidecar builds"     cargo build -p evocrawl-sidecar --release
     ci_summary

tests/{idor,xss}_integration.rs :: send_monopoly_still_holds
  └─ text scan over the detector source            (unchanged; load-bearing per docs/BUILD.md)
  └─ Command::new("smtc").args([...]).output()
       Err(_)  -> SpecOutcome::Unavailable("smtc not installed")   -> eprintln!, no panic
       Ok(out) -> common::classify_spec_output(out.status.success(), &combined)
                    Clean          -> test passes
                    Findings(body) -> panic!  (a real send-monopoly violation)
                    Unavailable(r) -> eprintln!("send-monopoly spec SKIPPED: {r}"), no panic
```

## Test plan

Unit tests for `classify_spec_output`, in `tests/common/mod.rs`:

- `spec_zero_findings_is_clean` — a `0 finding(s)` body classifies `Clean`.
- `spec_reported_findings_is_findings` — a body naming one or more findings classifies `Findings`, so a
  genuine violation still fails the suite.
- `spec_timeout_body_is_unavailable` — **the F-2 regression test.** Feeds the exact body observed on
  2026-08-29 (`"ok": false` with `error.code: "timeout"`) and asserts `Unavailable`. This test fails
  against the pre-change code, where that body reached the `0 finding(s)` assert and panicked.
- `spec_nonzero_exit_without_findings_is_unavailable` — a crashed tool is unavailable, not a violation.
- `spec_findings_beat_error_text` — a body that reports findings *and* contains the word error still
  classifies `Findings`; unavailability must never mask a real violation.

Behaviour tests for `scripts/ci-lib.sh`:

- `ci_summary` exits 0 when every guarantee is `PASS` or `SKIPPED`.
- `ci_summary` exits 1 when any guarantee is `FAIL`, and the roll-up names it.
- A `SKIPPED` guarantee always appears in the output — the silent-omission regression.

Negative controls (each must FAIL, proving the group is fireable):

- `ci-invariants.sh` goes red when a banned dependency class is grafted onto the default graph
  (the mechanism `banned-dep-gate.sh --negative-control` already documents).
- `ci-correctness.sh` goes red when a new clippy warning other than the allowed exception is introduced.

## Least confident decisions

1. **Allowing `clippy::manual_contains` repository-wide to get `-D warnings`.** Verified today:
   `cargo clippy --all-targets -- -D warnings` fails on the one unfixable instance. Blanket-allowing
   that lint also hides *new* instances elsewhere. The alternative — asserting an exact warning count
   — is brittle in a different way. Current choice is the blanket allow plus a printed `SKIPPED` line
   naming the exception, but this is the decision most worth challenging.
2. **Putting the classifier in `tests/common/mod.rs`.** That module has no `#![allow(dead_code)]`, so
   the helper needs per-item `#[allow(dead_code)]` or it will warn in the test binaries that include
   `common` without using it — which would break the very `-D warnings` gate this feature adds.
   Duplicating ~10 lines into the two callers avoids the coupling entirely.
3. **Running `banned-dep-gate.sh --negative-control` in CI.** It proves the gate fires, which is the
   point, but it builds with `--features persist` and costs time in the budget.
4. **`v18_cfg_coverage` in CI is vacuous by construction.** On a clean checkout the working tree
   equals `HEAD`, so its diff check always passes. Running it is nearly free and guards the *other*
   assertions in that file, but it must not be presented as verifying the v18 claim (F-1).
5. **The 15-minute budget depends entirely on caching** that has never run for this project. A cold
   first run compiles the whole graph and will exceed it.
6. **Three parallel jobs each pay their own compile cost** unless the cache is shared effectively;
   this may make parallelism slower in wall-clock terms than a single sequential job.

## Security model

Trigger: this feature changes the failure handling of a security control (the send-monopoly spec
check) and introduces a new external boundary (a hosted build service executing repository content).

- **Entry points.** Repository events (`push`, `pull_request`) on the main line; the third-party
  actions the workflow invokes; the SMTC tool output parsed by `classify_spec_output`.
- **Boundaries.** The build service is outside the repository trust boundary. A `pull_request` from
  a fork executes untrusted contributor content.
- **Assets.** The repository contents and the integrity of the invariant verdicts themselves. There
  are no credentials in scope: the workflow consumes no secret and publishes nothing.
- **Threat mechanisms.**
  (a) *Weakened control* — the change makes a formerly-failing case (`Ok` with an error body) into a
  non-failure. If classification is too permissive, a real violation could be reported as
  unavailable and silently pass.
  (b) *Supply chain* — a floating action tag could be repointed at hostile code with write access to
  the checkout.
  (c) *Fork pull requests* — untrusted code executing in the workflow.
- **Mitigations.**
  (a) `Findings` is evaluated with priority over `Unavailable` (`spec_findings_beat_error_text`
  pins this), the text-scan leg remains load-bearing and unconditional per `docs/BUILD.md`, and an
  unavailable spec is printed loudly rather than swallowed.
  (b) Third-party actions are pinned by commit SHA, not tag.
  (c) The workflow declares read-only permissions, holds no secrets, and publishes nothing, so a
  fork PR gains no privilege it did not already have.
- **Audit checks.** The negative controls above are the audit: the invariant group must go red on a
  grafted banned dependency, and `spec_findings_beat_error_text` must fail if classification is ever
  loosened enough to mask a finding.

No `UNKNOWN` remains: every trigger above is either mitigated or explicitly out of scope.
