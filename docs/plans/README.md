# Software Factory targets

This repository is migrating from the GSD/anvil milestone workflow to the **Software Factory**
four-gate workflow (Product → Architecture → Program Design → Vertical Slices, each with explicit
user approval before implementation code).

**What changes.** New work runs through `software-factory start <feature>`, which creates
`docs/plans/<feature-slug>/` with `00-status.md` (gate approvals + slice checklist),
`01-product.md`, `02-architecture.md`, `03-program-design.md`, and `04-slices.md`.

**What does not change.** `.planning/` is **frozen as history, not deleted** — `MILESTONES.md`,
`PROJECT.md`, `.planning/phases/<N>/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`, the per-milestone
audits, security reviews, and research remain the authoritative record of v1.0–v20.0 and the source
of the backlog below. `.planning/STATE.md` stops being the live position marker once a Software
Factory plan exists; `docs/plans/<slug>/00-status.md` is.

Repository orientation for a fresh session lives in [`docs/codebase-overview.md`](../codebase-overview.md).

---

## Gate-worthy targets

Each of these is a real feature — multiple files, a diff nobody wants to review in one sitting — so
each runs the full four gates in its own plan directory.

| Slug | Target | Source | Notes |
|---|---|---|---|
| `secret-exposure-detection` | Passive secret / credential exposure detection (the v21.0 milestone) | `.planning/REQUIREMENTS.md` (SECRET-01..09, OUT-23, SEC-22, BUILD-39/40) | Scope + FORK-0 (passive, read-only, zero new egress) already locked. Carries an unresolved BLOCKER — see "Open findings" below. |
| ~~`ci-invariant-gates`~~ | **COMPLETE 2026-08-31** — all four gates approved, **nine** slices complete, zero open failures, zero open obligations (router revision 107, phase `complete`). Plan: [`ci-invariant-gates/`](ci-invariant-gates/00-status.md) | — | Three parallel jobs wrap `scripts/ci-{correctness,invariants,release-shape}.sh`. Hosted-service acceptance is **settled**: CI run `33380983533` is green on all three jobs. Two guarantees remain openly SKIPPED (rustfmt, blocked on F-1; and the one unfixable lint). |
| `grpc-native-h2-execute` | Native-h2 on the execute/mutation path | Deferred beyond v18.0 | Today's native-h2 is reflection-recon only. Also in this family: full gRPC client/bidi streaming; protobuf cleanup automation for destructive mutation; `.proto`-text import (IMPORT-04, deferred as a +4-crate cost). |
| `dom-taint-byte-precise` | Byte-precise engine-level DOM taint | Deferred since v4.0; v20.0 ceiling | v20 shipped char/substring provenance and explicitly labels byte-precise engine taint as its ceiling. |
| `greybox-lab-fitness` | Grey-box lab-mode fitness (DB-binlog / coverage signal) | Deferred since v3.0 | The longest-standing deferral. Would relax the black-box-fitness-only invariant — a Gate 2 question, not an assumption. |
| `bola-index-sourced-ids` | BOLA sibling-id sourcing from index endpoints | Deferred beyond v4.0 | Smaller than the others; replaces the pure `W(base)=base±k ∪ {1,2}` enumeration window with observed ids. |
| `non-linux-targets` | Non-Linux target support | Deferred since v3.0 | Touches the single-static-musl invariant directly. |

**Not a feature — do first.** The v19 (phases 107–111) and v20 (112–118) implementation is on disk
but **uncommitted** on branch `AE`: 29 modified tracked files (+4217/−271) plus ~40 untracked test
and fixture files and `.planning/phases/107…118/`. Every target above builds on that tree. Commit or
explicitly park it before starting a gate.

## Fast-path work — no gates

Per the Software Factory rule on when to run gates, these are trivial or single-site fixes and
should just be done, not gated.

**Done (2026-08-29).**

- 16 of the 17 clippy warnings fixed: a `field_reassign_with_default` and a manual `saturating_sub`
  in lib code, five `doc_lazy_continuation` doc comments, three complex types now behind a
  `HeaderLog` alias, three manual ASCII case comparisons, a useless `format!`, and one
  `result_large_err` allowed with a reason because figment imposes the signature.
- **The 17th — the carried `manual_contains` at `src/detect/sarif.rs:171` — is deliberately left
  in place.** Fixing it fails `v18_cfg_coverage::no_always_compiled_source_diff_under_v18_cfg`,
  which asserts that always-compiled files are unchanged vs `HEAD`. `sarif.rs` is on that list, so
  **no** edit to it survives the guard — an `#[allow]` annotation would fail it too. Removing one
  style warning is not worth touching a v18 invariant guard; see the finding below.
- `scripts/real-chrome-tests.sh` automates the real-Chrome `#[ignore]` partition: builds the
  sidecar, runs one binary at a time with `--test-threads=1`, and clears the shared
  `/tmp/chromiumoxide-runner` profile between binaries (targeted `pkill` on that profile only —
  it never touches the operator's own browser).

**Reclassified — these were not fast-path after all.**

- *LOW-01 was already resolved* at v18 close (`chore(v18-close)`; see `SECURITY-REVIEW-v18.md`).
  The surviving caveat is that its fix is a **static-substring scan** — an accepted evidence tier,
  same as the v17 Info-01, not an open defect. Raising that tier means replacing text scanning with
  semantic analysis: a gate-worthy change, not a sweep item.
- *The fixed 30s transport timeout is consistent by design.* `MILESTONE-AUDIT-v18:91` records that
  no `ScanConfig` timeout is threaded to **any** door, the reqwest ones included. Making it
  configurable is a cross-cutting change to every send path, not a one-line fix.

**Blocked on F-1 — repository-wide rustfmt drift.**

`cargo fmt --check` (a documented gate in `docs/BUILD.md`) fails with **1394 diffs across ~170
files**, most in modules v19/v20 never touched, so the drift is long-standing.

This was attempted on 2026-08-29 and **reverted**: `cargo fmt` rewrites 3 of the 6 files the v18
source guard protects — `src/detect/mod.rs` (156 lines), `src/main.rs` (146),
`src/protocol/mod.rs` (22) — and `no_always_compiled_source_diff_under_v18_cfg` fails immediately.
The whole change was 167 files, +6616/−2169.

Committing anyway would make the guard pass, because its baseline is `HEAD` — but that is exactly
the F-1 loophole, and using it would push a 6600-line rewrite of always-compiled files past a check
whose entire purpose is proving those files unchanged. **Order of work: fix F-1 first (pin the
baseline to the real pre-P101 commit), then format, then re-run the suite.** Formatting first would
overwrite the baseline that F-1's fix needs to pin.

**F-1 is now done (2026-08-30), so the format is next in line — but it is not simply unblocked.**
Reformatting still fails the guard, correctly, because it changes non-cfg lines in three of the six
protected files. The path is: run `cargo fmt`, commit it, then **re-pin `PRE_V18_BASELINE` to a
post-format commit** and re-run the suite. That re-pin is now an explicit step someone has to take
and justify, which is the point.

**Deliberately not taken — the three v19 optional follow-ups.**

Each is conditional on evidence or a future state that does not exist yet, so acting now would be
speculative: the 405/Allow-header method witness would extend `retain_headers` and widen what
evidence is retained (a SEC-02-adjacent change); tuning `w_novel_ops` to replace-not-add is gated
on the double-credit steering "proving too aggressive", which has not been measured; 04b arg-name
validation is gated on the argument name ever becoming server-sourced, which it is not.

## Open findings that belong to a target, not a target of their own

`.planning/REQUIREMENTS-INTERROGATION-v21.md` returned **RESHAPE-NEEDED** (1 BLOCKER · 6 MAJOR ·
4 MINOR) against the v21 requirements. These are **inputs to `secret-exposure-detection`'s Gate 2
and Gate 3**, not separate features:

- **BLOCKER-1** — `#[cfg(secretscan)] AttackSurface.retained_content` marked `#[serde(skip)]` cannot
  cross the crawl→file→scan boundary (`Command::Scan` always deserializes from JSON,
  `src/main.rs:372-374`), so the family would report **zero findings, silently, on every run**. Three
  buildable resolutions are named in the interrogation; one must be locked at Gate 2.
- MAJOR-1 FNV-1a is not one-way and `fnv1a` is private (`src/detect/sarif.rs:49`) — use
  `ring::digest::SHA256`, already in the default graph.
- MAJOR-2 the JSON/config bodies to scan are never read today.
- MAJOR-3 aggregate retention memory is unbounded (self-OOM).
- MAJOR-4 the §9.3 coverage-status rule is unspecified.
- MAJOR-5 the `redact.rs` keyword extension cannot cover the entropy path.
- MAJOR-6 a hardcoded internal endpoint is not a secret and must not render as
  `kind: "secret: exposed"`.
- MINOR-1..4 anchor drift · phantom SARIF-snippet vector · three providers lumped under one
  "CRC32-base62" · `status.is_success()` retention dropping error-body secrets.

## Findings from the 2026-08-29 sweep

Two problems surfaced while running the gates. Neither was known; both are recorded here rather
than fixed in a sweep, because each touches load-bearing test infrastructure.

### F-1 — the v18 always-compiled source guard has an expiring baseline, and half of it is now vacuous

**RESOLVED 2026-08-30** by the `v18-guard-baseline` feature — plan:
[`v18-guard-baseline/`](v18-guard-baseline/00-status.md). The comparison is anchored to
`b74a11ae` (pre-P101) instead of `HEAD`, an unreadable anchor now fails loudly instead of skipping,
and `guard_fires_on_a_non_cfg_change` pins the ability to detect a change in both directions. The
metric moved from 0 of 6 protected files detectable to 6 of 6, demonstrated on two of them directly.

**Correction to what F-1 was thought to block.** An earlier reading of this finding — carried into
that feature's Gate 1 — said fixing it would unblock the `manual_contains` fix and the repo-wide
format. It does not, and a replan corrected the record. Refusing an un-gated edit to those six files
is the guard *working*. Both items still require the anchor to be explicitly re-pinned after their
change is committed; that obligation is recorded in the constant's doc comment. What changed is that
the re-pin is now a visible, deliberate act instead of something that happened silently on commit.


`tests/v18_cfg_coverage.rs::no_always_compiled_source_diff_under_v18_cfg` compares each
always-compiled file against **`git show HEAD:<file>`**. Its own comment states the assumption:
*"This phase is UNCOMMITTED, so HEAD is the pre-P101 baseline."* That assumption expired the moment
v18 was committed.

- Check (1) — no v18 marker survives outside a `#[cfg(feature="proto-*")]` region — still works and
  is still valuable.
- Check (2) — the diff against `HEAD` — now compares committed files **against themselves**. For
  committed code it validates nothing.
- Net effect today: the guard forbids *uncommitted* edits to always-compiled files and proves
  nothing about committed ones. It is why the `manual_contains` warning above cannot be fixed.

Fixing it means pinning the baseline to the actual pre-P101 commit instead of `HEAD`. Getting that
wrong either breaks the build or silently weakens a security-adjacent invariant, so it is a
gate-worthy change, not a sweep item.

### F-2 — the default `cargo test` gate is not self-contained; it depends on a live, warm SMTC daemon

`tests/idor_integration.rs::send_monopoly_still_holds` shells out to the SMTC `send-monopoly` spec
and asserts it reports no findings. With a cold index the daemon exceeds the client read timeout and
the test fails after ~600 s with `error.code: "timeout"` — not with a send-monopoly violation. The
repository's SMTC analysis index currently reports `not_built`, so this reproduces from a clean
checkout.

**Confirmed as timeout, not violation:** re-running the full suite with `SMTC_CLIENT_TIMEOUT_MS=0`
(wait indefinitely, letting the cold index build) gives **414 passed / 0 failed** — the spec itself
is healthy. The defect is the failure mode, not the invariant.

`CLAUDE.md` and `docs/BUILD.md` both describe the gating suite as *deterministic and network-free*.
It is neither independent of external tooling nor bounded in time when SMTC is cold, and a daemon
timeout is indistinguishable from a real failure at the exit code. `docs/BUILD.md` already notes the
source-scan tests (`review03_send_monopoly_no_direct_reqwest_in_detect`,
`evo_send_monopoly_no_direct_reqwest_in_evo`) are the load-bearing enforcement when SMTC is
degraded — so the spec assertion could fail *soft* instead of hard. That belonged with `ci-invariant-gates`.

**RESOLVED 2026-08-30 (slice 4).** `classify_spec_output` in `tests/common/mod.rs` now returns
Clean / Findings / Unavailable, with findings detected FIRST so an unavailable tool can never mask a
violation. Seven unit tests pin it, including one replaying the exact 2026-08-29 timeout body. The
suite now passes with no `SMTC_CLIENT_TIMEOUT_MS` override.

### F-3 — the send-monopoly spec check could report CLEAN while ten violations were reported

Found by adversarial testing during `ci-invariant-gates` slice 4, in code that predated it.
The check was `combined.contains("0 finding(s)")` — which is also true of `"10 finding(s)"`, and of
20, 100, 1230: **any count ending in zero**. A spec run reporting real send-monopoly violations would
have been read as clean.

**RESOLVED 2026-08-30 (slice 4)** by parsing the integer instead of matching a substring; pinned by
`spec_ten_findings_is_not_clean`. Recorded here because it was a live hole in a load-bearing security
control, independent of F-2, and because it is the strongest argument that automating a check is not
the same as the check being correct.

### F-4 — four cfg-coverage guards hash the checkout path, so they pass locally and fail on a clean machine

**RESOLVED 2026-08-30** by the `cargo-tree-graph-guards` feature — plan:
[`cargo-tree-graph-guards/`](cargo-tree-graph-guards/00-status.md).

**Root cause, proven by reproduction (the original write-up below guessed wrong).** `cargo tree`
prints local workspace packages as `name vX.Y.Z (/absolute/path)` — two lines, `evocrawl` and
`evocrawl-sidecar-proto`. The guards hashed that, so they were pinned to *where the repository
lived*. Substituting the runner's checkout path into local output reproduces CI's hash exactly:
`/home/runner/work/evocrawl/evocrawl` -> `1e35810f…15a40964`, which is what CI reported. It was never
a cargo version difference or a rendering quirk.

All four now compare a normalised package set (path -> `(local)`, `(*)` elision stripped, sorted and
de-duplicated, `(proc-macro)` kept). Local suite 525 passed / 0 failed.

**Open follow-up (medium):** nothing detects drift between the four duplicated copies of the
normaliser. They are byte-identical today (`2de59cc5…`, verified), but editing one and not the others
makes the guards silently disagree with no test failing. Fix: a test asserting the four copies are
identical — the check currently done by hand. The duplication itself is mandated by those files'
stated self-contained-per-binary convention.

**Open follow-up (low, found by the adversarial re-run 2026-08-31):** the path substitution
discards everything from `" (/"` to end of line, so a trailing annotation such as `(proc-macro)` on a
local package is swallowed and a change between annotated and un-annotated is masked. Latent — needs
a local proc-macro workspace member, which does not exist here. Fix: bound the substitution to the
path parenthetical and pin it with a metamorphic test. Do it with the drift-detection test above,
since both touch all four copies.

**Open follow-up (low):** a Windows-style checkout path is not normalised (the rule keys on `" (/"`).
Not a regression and the project is Linux-only.

<details><summary>Original write-up, kept for the record — its stated cause was wrong</summary>


Surfaced by the FIRST CI run, 2026-08-30 — exactly the class of thing CI exists to catch, and
invisible before it. `cargo_tree_default_graph_byte_unchanged` failed in **four** files (`v18`,
`grpcweb_reflect`, `h2probe`, `race` cfg-coverage), failing both the correctness and invariants jobs.

- Deterministic, not flaky: both jobs computed the identical `1e35810f…` where the pin, and this
  machine, give `a7753795…`.
- **`Cargo.lock` was not modified on CI** (no Locking/Adding/Removing lines), so the resolved
  dependency set is identical. It is the *rendered text* of `cargo tree` that differs, not the graph.
- Not the global `~/.cargo/config.toml` — it only sets `[gc]` and `[profile.dev]`.
- Locally, `cargo tree -e no-dev`, `--target x86_64-unknown-linux-gnu` and `--target all` produce
  three different hashes, so these guards are sensitive to exactly how the tree is rendered.
- **Cause not yet confirmed.** Leading hypothesis is a cargo version difference changing rendering,
  but the failing-step logs never print a version, so it is not asserted.

Fixing it means changing what four guards hash — ideally the resolved package set rather than
rendered text. That is its own feature, and nothing has been touched.

</details>

## invariant-gate-hardening — COMPLETE 2026-09-01

Router revision 82, phase `complete`. 4/4 gates, 6/6 slices, zero open obligations, zero open
failures. Closed four recorded follow-ups plus the local-run timeout, and brought the ungated
`0a3f8a3` fix under review.

**What the reviews found that the work itself did not:**

| Finding | Found by | Status |
|---|---|---|
| Presence guarantee satisfied by a **comment** naming the control | code review, slice 2 | fixed |
| Lint inventory blind to **feature-gated** code while the allow covered it | adversarial, slice 3 | fixed |
| **Ambient env bypass** (`CI_LINK_BIN`) inside a security guarantee | security, slice 4 | fixed |
| Prose branch failed on `0 violations found` — text asserting the opposite | code review, slice 6 | fixed |

**Measurements that replaced guesses:**

- Local spec call: **100 s → 20.69 s**; `SMTC_CLIENT_TIMEOUT_MS=0` measured at 100.01 s, so the old
  advice to set it was backwards.
- A **warm** spec answer: **17–25 ms** against a 20 000 ms bound (~800× headroom), settling the risk
  slice 5 had to accept.
- Safety group: 6 guarantees → **8**, all passing, `send-monopoly SMTC spec` now PASS rather than
  SKIPPED.
- The recorded clippy cache trap **did not reproduce**; the `touch` built to defeat it is not
  load-bearing. The real protection is a fail-closed empty-result branch.

**Honest caveats:** four of six slice rows had to be corrected by replan after building exposed them,
and eleven obligations were settled by restoring receipts rather than fresh reviews — see
`invariant-gate-hardening/reevaluation-final.md`.

## Open follow-ups from ci-invariant-gates reviews

- ~~**Pinned-inventory check for the lint exception**~~ **CLOSED 2026-09-01** by `invariant-gate-hardening` slice 3. Adversarial testing found the first cut scanned only default features while the blanket allow covers both clippy runs; it now scans both and unions. Original note: CI blanket-allows
  `clippy::manual_contains` so `-D warnings` is usable, which also hides any *new* instance
  elsewhere. Add a check asserting the exception stays exactly one instance at the known location.
  Note the trap found while measuring it: clippy caches warnings and re-emits them only on
  recompile, so a naive inventory check reports **zero** and looks clean. Any implementation must
  defeat that cache.
- ~~**Linkage-skip visibility**~~ **CLOSED 2026-09-01** by `invariant-gate-hardening` slice 4. A subprocess cannot add a row to its parent's tally, so the guarantee moved into `ci-invariants.sh`. Original note: `scripts/isolation-gate.sh` runs its `ldd` leg
  only when a musl binary already exists, which is never true on a fresh CI checkout. Nothing is
  lost — `ci-release-shape.sh` asserts linkage on a binary it builds — but the skip prints inside the
  gate's own output rather than as a `SKIPPED` guarantee line, inconsistent with this feature's own
  visibility rule.
- ~~**Gate 3 prose correction**~~ **CLOSED 2026-09-01** by `invariant-gate-hardening` slice 6. The prose stated the error check first — the masking bug the code exists to prevent. Original note: `03-program-design.md` states an ordering that contradicts
  its own decision and its `spec_findings_beat_error_text` test. The decision and test were
  implemented; the prose should be corrected if that document is ever reused.
- ~~**Prose-without-count residual**~~ (security audit, slice 9 — reproduced 2026-08-31).
  **Follow-up 2026-09-01:** the fix shipped on the fast path had a MAJOR of its own, found by the
  `invariant-gate-hardening` slice 6 review: it matched the bare word `violation`, so
  `0 violations found`, `no violations detected` and `checking for violations` all FAILED the group.
  Now excludes negated and interrogative uses; all ten cases verified.
  **FIXED 2026-08-31.** `check_send_monopoly_spec` classified only by scanning for `N finding(s)`, so
  a violation reported in prose with no numeric count landed on the SKIPPED path and the group exited
  0 — confirmed with a substituted `smtc` printing `VIOLATION: send() called outside the gated
  chokepoint …`. The no-count branch now scans for a `violation`/`violations` word before deciding,
  and FAILs on it; a genuine outage says `error`/`timeout` and never uses that word, so the two stay
  distinguishable. `.smtc/analyzers/send-monopoly.yaml` contains no occurrence of the word, so a
  timeout echoing the spec cannot false-FAIL. Verified across all six classification paths: prose
  violation → FAIL exit 1; real timeout → SKIPPED exit 0; `0 finding(s)` → PASS; `3 finding(s)` →
  FAIL; `0` before `4` → FAIL; empty output → SKIPPED. Full group unchanged at 6 passed / 0 failed /
  1 skipped, exit 0.
- **Seven receipts restored rather than re-earned** (2026-08-31, process). The third Gate 4 replan
  reset every Gate-4-or-later obligation to `open`, clearing receipts. Seven were settled by
  confirming their subject bytes were unchanged since the check ran, not by re-running the checks;
  see [`ci-invariant-gates/reevaluation-replan3.md`](ci-invariant-gates/reevaluation-replan3.md) for
  the exact list. Weaker evidence than a fresh run. The one obligation whose subject had drifted
  (`scripts/ci-release-shape.sh`) was genuinely re-reviewed instead.

## Carried invariants

Every target inherits the seven locked invariants recorded in
[`docs/codebase-overview.md`](../codebase-overview.md) — single-static-musl default graph
(sha `a7753795…` byte-unchanged), the one gated send chokepoint, gate order before every send,
identity isolation, hard SEC-02 no-secret-in-evidence, black-box-only deterministic offline tests,
and the frozen crawl→scan two-pass seam. A target that would break one makes that an explicit
Gate 2 decision; it is never an implementation-time discovery.

---

*Register created 2026-08-29 at commit `1fea091`. Update it when a target starts (link its plan
directory), ships, or is dropped.*
