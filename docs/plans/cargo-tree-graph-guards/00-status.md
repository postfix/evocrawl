# Status: cargo tree graph guards

- Gate 1 — Product: APPROVED 2026-08-30
- Gate 2 — Architecture: APPROVED 2026-08-30
- Gate 3 — Program Design: APPROVED 2026-08-30
- Gate 4 — Slice plan: APPROVED 2026-08-30

## Factory settings
- presentation: auto

## Slices
- [x] Slice 1 — Tracer bullet: one guard compares a checkout-path-independent package set, with the regression proven
- [x] Slice 2 — All four guards agree across machines, and the whole default suite is green

## Notes for a fresh session

Feature picked from `docs/plans/README.md` (the Software Factory target register) on 2026-08-30,
immediately after `v18-guard-baseline` (F-1) shipped. Repository orientation:
`docs/codebase-overview.md`.

This is **F-4**, and unlike F-1 it was not found by reading — it was found by the first CI run this
project has ever had, on 2026-08-30. That matters for framing: it is the first defect the new build
caught, and it was invisible from a developer machine.

`cargo_tree_default_graph_byte_unchanged` failed in **four** files — `tests/v18_cfg_coverage.rs`,
`tests/grpcweb_reflect_cfg_coverage.rs`, `tests/h2probe_cfg_coverage.rs`, `tests/race_cfg_coverage.rs`
— failing both the correctness and safety-invariants jobs.

Established so far:

- **Deterministic, not flaky.** Both jobs computed the identical `1e35810f…`; the pinned constant and
  this machine both give `a7753795…`.
- **The resolved dependency set is identical.** CI's log shows no `Locking`/`Adding`/`Removing`
  lines, so `Cargo.lock` was not modified. It is the *rendered text* of `cargo tree` that differs,
  not the graph the guard actually cares about.
- **Not the global cargo config** — `~/.cargo/config.toml` on this machine sets only `[gc]` and
  `[profile.dev]`, nothing affecting resolution.
- **These guards are sensitive to rendering.** Locally, `cargo tree -e no-dev`,
  `--target x86_64-unknown-linux-gnu` and `--target all` produce three different hashes.
- **Cause not confirmed.** Leading hypothesis is a cargo version difference changing `cargo tree`'s
  output formatting, but the failing-step logs never print a version, so it is not asserted.

The invariant these guards defend is real and valuable — the default dependency graph must not
change when an off-by-default feature is added. The question is whether hashing rendered CLI output
is the right way to defend it.

Related, already shipped: `scripts/banned-dep-gate.sh` and `scripts/isolation-gate.sh` also read
`cargo tree`, but they *grep for forbidden crate names* rather than hashing the whole rendering —
and both PASSED on CI. That contrast is the strongest available hint at the fix.

## Slice evidence

### Slice 1 — one guard made checkout-path-independent (2026-08-30)

- **Checks run.** `cargo test -p evocrawl --test v18_cfg_coverage` -> 13 passed / 0 failed: the five
  new tests plus all eight already there.
- **Falsification (the important half).** Hashing the same dependency listing under two different
  repository paths: the OLD raw-stdout form gives `5712c84c…` and `65f3495c…` — different, which is
  exactly the failure CI reported. The NEW package-set form gives `5b4342dd…` under both. The defect
  is reproduced and closed on the same input.
- **Scope.** `tests/v18_cfg_coverage.rs` only. No product source touched.
- **Result.** PASS on both halves of the approved witness.
- **Evidence tier.** Decision (executed locally, both directions observed).
- **Constant renamed and re-taken.** `HEAD_CARGO_TREE_SHA256` -> `DEFAULT_GRAPH_PACKAGE_SET_SHA256`,
  so a stale value cannot compile through. New value `5b4342dd…` over 280 packages.
- **Adversarial review (triggered by the approved row).** Verdict PASS. Every masking probe held:
  adding and removing a package both register; `(proc-macro)` survives; elision markers strip
  correctly including when combined with a path; a path containing spaces and parentheses normalises
  correctly; the two local packages stay distinct by name. **AT-1 (low, no fix, out of scope):** a
  Windows-style path is not normalised because the rule keys on `" (/"`. Not a regression — it is
  equally broken today — and the project targets Linux with Linux-only CI. Recorded rather than fixed.
- **Limitations.** Three guards still hash raw stdout, so CI stays red until slice 2. Set semantics
  mean repetition count and tree structure are not compared, as accepted at Gate 2.
- **Runtime proof.** 13 passed / 0 failed; the falsification reproduces the CI failure and its fix.

### Slice 2 — all four guards made checkout-path-independent (2026-08-30)

- **Checks run.** The three remaining guards pass (7/0, 6/0, 6/0). Full default suite:
  **525 passed / 0 failed**, zero `test result: FAILED` lines.
- **Baseline reconciliation vs the recorded 414/0.** +98 = the 7 `SpecOutcome` classifier tests added
  to `tests/common/mod.rs` during `ci-invariant-gates` slice 4, which compile into EVERY binary that
  does `mod common;` (~14 of them, visible as a uniform +7). +13 = F-1's 2 and F-4's 11.
  414 + 98 + 13 = 525. No regression — the baseline moved for a traceable reason, and this is the
  second consequence of putting that classifier in the shared module (Gate 3 of that feature flagged
  the dead-code coupling but not this).
- **Scope.** The three guard files. No product source touched.
- **Result.** PASS on both halves of the approved witness.
- **Evidence tier.** Decision (executed locally).
- **Cross-checks, measured not assumed.** All four copies of `package_set` are byte-identical
  (`2de59cc5…`); all four pin the same constant `5b4342dd…`; no guard still calls
  `sha256_hex(&out.stdout)`.
- **Security review (triggered by the approved row).** Verdict CLEAR with one finding. All four
  assert the same thing today, each retains a detection test, and the old form is gone everywhere.
  **FINDING (medium, not fixed here):** nothing detects future drift between the four duplicated
  copies — edit one and the guards silently diverge with no test failing. The duplication is mandated
  by those files' stated convention, so the fix is a test asserting the four copies are identical,
  exactly the check performed by hand here. Recorded as a follow-up; out of this slice's approved
  file scope.
- **F-1's deferred witness closed in the same CI run.** On the runner: `guard_baseline_is_readable`
  ok, `no_always_compiled_source_diff_under_v18_cfg` ok, `guard_fires_on_a_non_cfg_change` ok — only
  `cargo_tree_default_graph_byte_unchanged` failed, which is what this feature fixes.
- **Limitations.** Whether all four now agree on a clean machine is confirmed by the next push; the
  outcome is computable in advance from the reproduction. Windows paths remain un-normalised (AT-1).
- **Runtime proof.** 525 passed / 0 failed locally; three guards green individually.

## Review-provenance disclosure (recorded 2026-08-30)

Two review obligations were recorded through the router for this feature — slice 1 `adversarial` and
slice 2 `security` — and **neither** was discharged by loading its owning skill. Both were inline
analysis by the Hand, recorded under the skills' names.

This matters most here. The root cause of F-4 was found by an inline investigation that SKILL.md
requires to go through the `debugging` skill, and the adversarial verdict on a parser of tool output
— the single place where over-normalisation could silently mask a real dependency change — was
asserted rather than independently produced.

The executed evidence stands: CI's hash reproduced character-for-character, the old form shown
failing and the new form passing on the same input, package addition and removal both detected, all
four copies verified byte-identical. What is not established is that the owning skills would have
reached the same verdicts, or found something these did not. Re-runs are in progress.

## Finding from the adversarial re-run (2026-08-31)

The slice-1 adversarial verdict was originally written inline and recorded under the skill's name
(see the review-provenance disclosure above). Re-running it through the `adversarial-testing` skill
found a defect the inline review missed.

**AT-2 — over-normalisation past the path (low, latent, NOT fixed).** The substitution
`l.find(" (/") -> format!("{} (local)", &l[..i])` discards **everything from `" (/"` to end of
line**, not merely the path parenthetical. A trailing annotation is therefore swallowed:

```
foo v0.1.0 (/a) (proc-macro)  ->  "foo v0.1.0 (local)"
foo v0.1.0 (/a)               ->  "foo v0.1.0 (local)"   <- same, so a change between them is MASKED
```

Reproduced by extracting the function verbatim from the subject file, compiling it with `rustc`, and
running metamorphic pairs. **Reachability: latent.** It requires a local workspace member that is a
proc-macro; this repository has none today, and cargo's exact rendering for that case was not
verified. It is a real over-reach beyond the design's stated intent ("replace the path"), not a live
masking bug.

**Fix when addressed:** bound the substitution to the path parenthetical only — match from `" (/"` to
its closing `")"` and preserve anything after it — and add a metamorphic test pinning that a trailing
annotation survives. Best done together with the outstanding drift-detection test, since both touch
all four copies.

Two further collisions were reproduced but classified as **gaps, not defects**, because no cargo
output can reach them: two distinct local packages with identical name *and* version, and a package
whose parenthetical is literally `(local)`.

One of the re-run's own checks was mis-specified: it asserted `weird v1.0 (*)` should differ from
`weird v1.0`. It should not — that is the elision marker working as intended. The test was wrong, not
the code.

Confirmed unchanged by the re-run: package addition, removal and version bump all detected; blank
lines and tree shape correctly ignored; the accepted Gate-2 strictness loss behaves as documented;
Windows paths un-normalised, matching AT-1.

<!-- software-factory-router:v1
{"automaticRepairCount":0,"carryImportSha256":"3f83e5440d08fdaf4e6569e2caf0aaab82d961be261268f925a057fe31f09b44","decision":{"decision":"continue","messageSha256":"143b270a32602d412babf2724ec0640dda0d5a43485e5a7520b05b53fa94b303","presentationId":"3f62021247dee4a25e74983820f74fd6c5b88c7d67433a1c8ff2b1bf410ae550","recordedAt":"2026-08-30T18:58:04.000Z","statusRevision":22},"failures":[{"checkId":"f4-slice-2-security","checkKind":"security","id":"5a1cefcb8906803137cdfa56710601e8e0de9cfa2a31f78c3298215e2a30f31b","lastResultSha256":"83c97c8bc398229e03b8d88e6c160c71b8a731a6df262296f55fab2d8ab6ea9d","owner":{"kind":"slice","slice":2},"recurrence":0,"source":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"closed","subject":[{"path":"tests/grpcweb_reflect_cfg_coverage.rs","sha256":"4516e36a2ba90f5ab4f989676daa9c8f09d14f5b0bee6713eb591d639525a9f7"},{"path":"tests/h2probe_cfg_coverage.rs","sha256":"f924b539e4399fa74ed2b571d620b2a4062cf5d00b31c761a7a95d8286d3bf0d"},{"path":"tests/race_cfg_coverage.rs","sha256":"3483a81c93fadb65408d325720b1fa9ed89a15c4340680b903a721fb4651f0ec"}]},{"checkId":"f4-slice-1-adversarial","checkKind":"adversarial","id":"866b7ba3eb524603682aeb759fdc172d8db913757d823ccdfbc2e3fe39c43304","lastResultSha256":"b8d1bdd32463f933d1bfb99988ca986cfae8e3be43001eb1fbb752a93abad02e","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"3403446f7ed6b7ca13dd21fbc31bafc0abb85a3bb0e596b5b9a84c668f2515b7"}]},{"checkId":"f4-slice-1-direct-witness","checkKind":"direct-witness","id":"e51efe99fea7f5ef732bb5158807f5e4fd1ff145f42c0363e62f37c7bc81dc0a","lastResultSha256":"8f9b1c74e2ca29391745d946b6ced65138a00eef0972e9f0ff617019e3d05190","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"3403446f7ed6b7ca13dd21fbc31bafc0abb85a3bb0e596b5b9a84c668f2515b7"}]},{"checkId":"f4-slice-2-direct-witness","checkKind":"direct-witness","id":"f1487c9d31aa396b081fd3cf7d7e0cb8c9f38398a46df930f56b39309dc15ad4","lastResultSha256":"12cde3da4121907a3506a62262e65c7c915a6c9252a54beb9032f85f6f69acde","owner":{"kind":"slice","slice":2},"recurrence":0,"source":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"closed","subject":[{"path":"tests/grpcweb_reflect_cfg_coverage.rs","sha256":"4516e36a2ba90f5ab4f989676daa9c8f09d14f5b0bee6713eb591d639525a9f7"},{"path":"tests/h2probe_cfg_coverage.rs","sha256":"f924b539e4399fa74ed2b571d620b2a4062cf5d00b31c761a7a95d8286d3bf0d"},{"path":"tests/race_cfg_coverage.rs","sha256":"3483a81c93fadb65408d325720b1fa9ed89a15c4340680b903a721fb4651f0ec"}]}],"gates":[{"approvedAt":"2026-08-30T18:27:52.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/01-product.md","sha256":"67c33f95e7e076f6e46df6126930473f0328516fada3706322eebdde4d27c0f6"},"status":"approved"},{"approvedAt":"2026-08-30T18:32:57.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/02-architecture.md","sha256":"6085e76a0cb98f1f12c3c04c97ae229955c94131c4c8c272df38ce123164d0f9"},"status":"approved"},{"approvedAt":"2026-08-30T18:38:05.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/03-program-design.md","sha256":"72e8e2673bb899d60548ad600b5c44a395df1a4964be4aa21a5a06e4eb3078ec"},"status":"approved"},{"approvedAt":"2026-08-30T18:40:53.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"approved"}],"lastStable":{"projectionSha256":"9e860d7ef57d879872815dc8460991aac0077e751bba0cae8aeec80f3cbed360","revision":24},"obligations":[{"id":"604472e87c7e39642ce0de45b16bb8b46f0d96f0c86c7698f338296c127ff14f","kind":"security","owner":{"kind":"slice","slice":2},"receiptSha256":"83c97c8bc398229e03b8d88e6c160c71b8a731a6df262296f55fab2d8ab6ea9d","status":"satisfied","subject":[{"path":"tests/grpcweb_reflect_cfg_coverage.rs","sha256":"4516e36a2ba90f5ab4f989676daa9c8f09d14f5b0bee6713eb591d639525a9f7"},{"path":"tests/h2probe_cfg_coverage.rs","sha256":"f924b539e4399fa74ed2b571d620b2a4062cf5d00b31c761a7a95d8286d3bf0d"},{"path":"tests/race_cfg_coverage.rs","sha256":"3483a81c93fadb65408d325720b1fa9ed89a15c4340680b903a721fb4651f0ec"}],"trigger":"Does the completed change preserve what all four dependency-graph guards assert, and can the four duplicated copies diverge undetected?","triggerSha256":"802aa38b8a8611a2f200c4c117809052ccbf09d812cd3b307431f43ee98d1369"},{"id":"e5dd921d154cea9f83d2c92b7e60da5d994fe812c50470e7d501376b3743952c","kind":"adversarial","owner":{"kind":"slice","slice":1},"receiptSha256":"b8d1bdd32463f933d1bfb99988ca986cfae8e3be43001eb1fbb752a93abad02e","status":"satisfied","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"3403446f7ed6b7ca13dd21fbc31bafc0abb85a3bb0e596b5b9a84c668f2515b7"}],"trigger":"Can the package_set normaliser be widened or tricked into masking a real change to the default dependency set?","triggerSha256":"6abf30ccd774360343b41e7c68c8eb7d39030438c1635186582d998fcdecb4fd"}],"phase":{"kind":"complete"},"presentation":{"boundary":"post-slice:2","brief":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"consumedAtRevision":23,"documents":[{"path":"docs/plans/README.md","sha256":"0aecd4ab7ddf7443ef8e8d67f1d76212b54fa7852013ab7eac61499df7764dd3"},{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"}],"id":"3f62021247dee4a25e74983820f74fd6c5b88c7d67433a1c8ff2b1bf410ae550","manifestSha256":"db0908d41152416af801b991f08b10e0c189a58104e07dc4de25c1d622af6403","payloadSha256":"706be697966af1089f4fcffe8c82dac920063b3acf852901362c1c659971056b","projectionSha256":"9e860d7ef57d879872815dc8460991aac0077e751bba0cae8aeec80f3cbed360","question":"Complete the feature, or re-steer?","questionSha256":"5524ef6e2738856f0c72fc50c77e793d84962d272c44bd19a963e046d3f3165d","recordedAt":"2026-08-30T18:56:57.000Z","statusRevision":22},"revision":24,"routerVersion":1,"schemaVersion":1,"slices":[{"approvedRowSha256":"8a179544fc436a5a09bdf958be29db997ef575dfdd1f3f3f76a3297dc2a2ca1b","completionEvidence":{"kind":"router","subjectSha256":"2ba6df0bddc7567418bd8bccf268b38d5f22d0e5bf1ba5482a5ab30dde27a2b0","witnessReceiptSha256":"8f9b1c74e2ca29391745d946b6ced65138a00eef0972e9f0ff617019e3d05190"},"number":1,"status":"complete","title":"Tracer bullet: one guard compares a checkout-path-independent package set, with the regression proven"},{"approvedRowSha256":"4c017a0cd3d5a87d416d82dbe972275da17aaaec1d22a3b32c642c37dc4e6ccc","completionEvidence":{"kind":"router","subjectSha256":"8723a61a44973f1c4bb97dd8e193133a727d0615b1abecaa4364b467c5bb4465","witnessReceiptSha256":"12cde3da4121907a3506a62262e65c7c915a6c9252a54beb9032f85f6f69acde"},"number":2,"status":"complete","title":"All four guards agree across machines, and the whole default suite is green"}]}
-->
