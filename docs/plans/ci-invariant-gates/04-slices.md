# Vertical slices: CI invariant gates

Build order. Every slice ends in a working, runnable state with at least one direct witness that a
maintainer can execute on this machine. The only thing no local witness can settle is whether the
hosted build service accepts the workflow file; that is stated in slice 6 and closed by its first
real run.

| Slice | Outcome | Dependencies | Exact files | Direct witness | Test prerequisites | Temporary artifacts | Visible review triggers |
|---|---|---|---|---|---|---|---|
| 1 | Tracer bullet: the shared reporting vocabulary and one real safety check run end to end and print a verdict | none | scripts/ci-lib.sh, scripts/ci-invariants.sh, .github/workflows/ci.yml | Run: bash scripts/ci-invariants.sh — expect a PASS line for binary isolation, a SKIPPED line with its reason, and exit 0. Then run: CI_FORCE_FAIL=1 bash scripts/ci-invariants.sh — expect a FAIL line naming the guarantee and exit 1 | none | CI_FORCE_FAIL is a temporary probe hook used only to witness the roll-up; removed in slice 2 | none |
| 2 | The invariants group runs every existing safety gate and proves it can still fire | 1 | scripts/ci-invariants.sh | Run: bash scripts/ci-invariants.sh — expect PASS for binary isolation, banned dependency class, banned-dep negative control, send monopoly, banned-dep gate test, and v18 cfg coverage, and exit 0. Negative control: run scripts/banned-dep-gate.sh --negative-control directly and confirm it reports the gate firing on redb | Rust toolchain 1.96.0 per rust-toolchain.toml; no network target and no browser | none | Security — this group is the machine enforcement of the send-monopoly and banned-dependency invariants |
| 3 | The correctness group runs both linters and the deterministic suite, printing the two skipped guarantees out loud | 1 | scripts/ci-correctness.sh | Run: bash scripts/ci-correctness.sh — expect PASS for both clippy invocations and the suite, a SKIPPED line for rustfmt naming F-1, a SKIPPED line for the clippy manual_contains exception naming sarif.rs, and exit 0. Requires SMTC_CLIENT_TIMEOUT_MS=0 until slice 4 lands | SMTC daemon reachable, or slice 4 already merged; suite takes several minutes | none | Code review — the linter exception is a deliberate blanket allow whose blast radius was flagged at Gate 3 |
| 4 | A broken safety tool reports itself unavailable instead of impersonating a send-monopoly violation | none | tests/common/mod.rs, tests/idor_integration.rs, tests/xss_integration.rs | Run: cargo test -p evocrawl --test idor_integration --test xss_integration — expect the five classifier unit tests to pass including the one replaying the 2026-08-29 timeout body. Falsification: stash the change and run the same timeout body through the old assert, which panics; that is the pre-change failure the test encodes. Then run the suite with no SMTC_CLIENT_TIMEOUT_MS override and expect no timeout-driven failure | Rust toolchain; a cold or absent SMTC daemon is the interesting case, not a blocker | none | Security — this relaxes a failure path on a security control, so violation must still outrank unavailable; Adversarial — the classifier is parsing untrusted tool output |
| 5 | The release-shape group proves the shipped binary is still a static musl artifact and the sidecar still builds | 1 | scripts/ci-release-shape.sh | Run: bash scripts/ci-release-shape.sh — expect PASS for the musl release build, PASS for the linkage assertion with ldd reporting a statically linked or not-a-dynamic-executable binary, PASS for the sidecar build, and exit 0. The musl target, musl-gcc, zig and cargo-zigbuild are all present on this machine, so this is an automated witness rather than a manual one | musl target installed; a release build is the slowest step in the plan | none | none |
| 6 | All three groups are wired into the build service and the project documentation points at them | 2, 3, 5 | .github/workflows/ci.yml, docs/BUILD.md | Run: uv run --with pyyaml python -c to parse .github/workflows/ci.yml and assert it declares exactly three jobs whose run steps invoke the three scripts, that permissions are read-only, and that every third-party action is pinned to a 40-character commit SHA. Run: cargo test -p evocrawl --test docs_guard to confirm the documentation edit introduces no banned figure. Manual, deferred: whether the hosted service accepts and schedules the workflow is unobservable here and is closed by the first real run after push | Slices 2, 3 and 5 merged so all three scripts exist | none | Code review — the workflow is the one artifact with no executable local witness |
| 7 | An unavailable send-monopoly spec is visible on every run instead of being swallowed by test output capture | 2, 4 | scripts/ci-invariants.sh | Run: bash scripts/ci-invariants.sh — expect a named guarantee line for the send-monopoly SMTC spec that reads PASS when the spec answers cleanly, FAIL when it reports findings, or SKIPPED with the reason when it cannot answer, and expect that line to appear in ordinary captured output. Falsification: with the spec unable to answer, confirm the SKIPPED line and its reason are present in the group's normal stdout — the current in-test eprintln is absent from it | Slices 2 and 4 merged | none | Security — this closes an OPEN Gate 3 mitigation on a security control, so the audit must confirm the guarantee is genuinely visible rather than merely emitted |
| 8 | A broken package mirror stops looking identical to a binary that is no longer self-contained | 5, 6 | scripts/ci-release-shape.sh, .github/workflows/ci.yml | Run: bash scripts/ci-release-shape.sh — expect a named guarantee line for the musl toolchain reading PASS when it is present or installable, and SKIPPED with the reason when it cannot be installed, before the build and linkage guarantees. Falsification: make the toolchain check fail deterministically and confirm the group prints a named FAIL or SKIPPED line rather than dying with no guarantee at all, and that the workflow keeps exactly one run step per job | Slices 5 and 6 merged | The forced toolchain failure used for the falsification is reverted within the slice | Code review — this moves setup that currently bypasses the reporting vocabulary into it, and the review must confirm no guarantee is silently dropped in the move |
| 9 | The slice-4 security failure is closed against the current, already-shipped guarantee instead of being left permanently open and disclosed | 7 | none (verification only; no product file changes) | Run: `bash scripts/ci-invariants.sh` with `smtc` reachable and again with it absent — expect `PASS     send-monopoly SMTC spec` on the first and `SKIPPED  send-monopoly SMTC spec: <reason>` on the second, both in ordinary captured stdout, exit 0 in each case. Then `{"command":"check","planRoot":"docs/plans/ci-invariant-gates"}` — expect the router to report zero open failures. Falsification: if the audit against the current subject finds the guarantee is still merely emitted rather than visible, the failure stays open and this slice fails | Slice 7 merged; CI run 33380983533 already witnessed the absent-`smtc` path on a real runner | none | Security — this closes an OPEN Gate 3 mitigation on a security control, so a fresh obligation must be opened for the same question and the audit re-run against the current subject rather than inherited from the inline run |

**Third amendment (2026-08-31), to close failure `bff59ef2` against evidence.** Slice 9 was added by
a replan to Gate 4. Slice 7 genuinely implemented the mitigation this failure records, and CI run
`33380983533` confirmed it in the one environment that matters — the `safety invariants` job
succeeded on a runner with no `smtc` installed, which is exactly the condition the failure describes.
But the failure could not be *recorded* as fixed: the Hand settled its obligation with a carry before
sending `recheck-failure`, orphaning it. Both recovery paths were tested rather than assumed —
`recheck-failure` rejects with `review result requires its exact selected obligation`, and `recover`
settles an interrupted write via a retained lock token, of which there is none. Slice 9 therefore
opens a fresh obligation for the same question and re-runs the audit against the current subject, so
the failure closes against evidence instead of being disclosed as permanently open. No product file
changes; the Gate 3 threat model and mitigation are unchanged and remain approved.

**Second amendment (2026-08-31), after the code-review re-run.** Slice 8 was added by a further
replan to Gate 4. The code review — also originally performed inline — returned FIX FIRST: the
release group's toolchain setup (`rustup target add`, `apt-get install musl-tools`) are bare `run:`
steps in the workflow, outside the group script and outside the reporting vocabulary. A transient
package-mirror outage therefore fails the job with no guarantee line, indistinguishable from the
shipped binary having stopped being self-contained — the same conflation this feature exists to
remove, one layer up from where F-2 fixed it.

**Amendment after the security re-run (2026-08-31).** Slice 7 was added by a replan to Gate 4. The
re-run of slice 4's security check — originally performed inline, see the provenance disclosure in
`00-status.md` — reproduced an OPEN Gate 3 mitigation: *"an unavailable spec is printed loudly rather
than swallowed"* is not in place. libtest captures `eprintln!` from passing tests, so on every CI run
(where `smtc` is absent) the spec leg is silently skipped while the job reports green. Verified by
execution: the test ran 100 s, reported `ok`, and the skip message appeared zero times in default
output.

The design was not wrong — the mitigation was correctly specified at Gate 3. Implementing it requires
`scripts/ci-invariants.sh`, slice 2's file and outside slice 4's approved scope, which is why this is
a slice-plan change rather than a design change.

Slices 1–6 remain complete and are unaffected.

**Red team: not triggered.** Every slice but the last carries an executable local witness, the two
riskiest decisions were already surfaced and recorded at Gate 3, and the single unwitnessable
element — acceptance of the workflow by the hosted service — is isolated into the final slice and
declared rather than assumed. No consequential assumption remains for an adversarial pre-mortem to
overturn.

**Note on slice ordering.** Slice 4 has no dependency on slice 1 and could run first. It is placed
fourth because slice 3's witness currently needs `SMTC_CLIENT_TIMEOUT_MS=0` as a workaround, and
slice 4 removes the need for that workaround — so building 3 before 4 documents the workaround and
then retires it, which is the honest order rather than hiding the dependency.
