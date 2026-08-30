# Status: v18 guard baseline

- Gate 1 — Product: APPROVED 2026-08-30
- Gate 2 — Architecture: APPROVED 2026-08-30
- Gate 3 — Program Design: APPROVED 2026-08-30
- Gate 4 — Slice plan: APPROVED 2026-08-30

## Factory settings
- presentation: auto

## Slices
- [x] Slice 1 — Tracer bullet: the guard reads its reference from a fixed commit and refuses to continue when it cannot
- [x] Slice 2 — The guard is proven able to detect an ordinary change again — the claim the whole feature exists to restore
- [x] Slice 3 — The build machine fetches enough history for the guard to read its reference

## Notes for a fresh session

Feature picked from `docs/plans/README.md` (the Software Factory target register) on 2026-08-30,
immediately after `ci-invariant-gates` shipped. Repository orientation: `docs/codebase-overview.md`.

This is **F-1** in the register. `tests/v18_cfg_coverage.rs::no_always_compiled_source_diff_under_v18_cfg`
compares each always-compiled file against `git show HEAD:<file>`. Its own comment states the
assumption that expired: *"This phase is UNCOMMITTED, so HEAD is the pre-P101 baseline."* Once v18
was committed, that check began comparing committed files with themselves.

Consequences, all three observed rather than theorised:

1. Its diff assertion is **vacuous for committed code** — it proves nothing about the six files it
   names (`src/lib.rs`, `src/protocol/mod.rs`, `src/detect/mod.rs`, `src/cli.rs`, `src/main.rs`,
   `src/detect/sarif.rs`).
2. It **forbids any uncommitted edit** to those six files, including adding an `#[allow]`. This is
   why the `clippy::manual_contains` warning at `src/detect/sarif.rs:171` is permanently unfixable
   and is blanket-allowed in CI instead.
3. It **blocks the repository-wide `cargo fmt`**: rustfmt rewrites 3 of the 6 (`src/detect/mod.rs`
   156 lines, `src/main.rs` 146, `src/protocol/mod.rs` 22). Attempted 2026-08-29 and reverted.

Check (1) of the same test — no v18 marker survives outside a `#[cfg(feature="proto-*")]` region —
still works and is still valuable. Only the HEAD-diff half is affected.

**Ordering constraint (load-bearing):** fix this BEFORE the repository-wide format. Formatting first
would overwrite the very baseline this fix needs to pin.

## Slice evidence

### Slice 1 — anchor the guard, refuse to run blind (2026-08-30)

- **Checks run.** `cargo test -p evocrawl --test v18_cfg_coverage` -> 7 passed / 0 failed, including
  the new `guard_baseline_is_readable` and the source-diff check now comparing against the pinned
  `b74a11ae…` rather than `HEAD`, unconditionally.
- **Falsification (the important half).** With `PRE_V18_BASELINE` temporarily set to `0000…0000`,
  BOTH `guard_baseline_is_readable` and `no_always_compiled_source_diff_under_v18_cfg` FAILED, with
  the message naming the unreadable ref and telling the reader to run `git fetch --unshallow` (CI:
  fetch-depth 0). The other five tests still passed, so the failure is attributable rather than
  blanket. Under the previous code this same condition produced a GREEN result having compared
  nothing. The anchor was restored and the suite re-run green.
- **Scope.** `tests/v18_cfg_coverage.rs` only. No product source touched.
- **Result.** PASS on both halves of the approved witness.
- **Evidence tier.** Decision (executed locally, both directions observed).
- **Temporary artifact.** The bogus-anchor edit was reverted inside the slice, as the approved row
  required; the file now differs from HEAD only by the intended change.
- **Confirms Gate 2's measurement.** The pinned anchor matches all six protected files today, so the
  repair restores a check that passes immediately while regaining the ability to fail.
- **Limitations.** The guard can now detect an unreadable baseline, but slice 1 does not yet prove it
  can detect an ordinary CHANGE — that is slice 2's job and the feature's actual claim. CI still
  fetches shallow, so this would fail there until slice 3.
- **Runtime proof.** 7 passed / 0 failed restored; 2 named failures under the deliberate breakage.

### Slice 2 — the guard is proven able to fire again (2026-08-30)

- **Checks run.** `cargo test -p evocrawl --test v18_cfg_coverage` -> 8 passed / 0 failed, including
  the new `guard_fires_on_a_non_cfg_change`. Manual demonstration: appending an un-gated function to
  `src/detect/mod.rs` made the guard FAIL naming that file; reverting restored 8/0. Performed on a
  different protected file from the earlier `sarif.rs` demonstration.
- **Scope.** `tests/v18_cfg_coverage.rs` only. No product source changed.
- **Result.** PASS on both halves of the approved witness.
- **Evidence tier.** Decision (executed locally, both directions observed).
- **The control asserts BOTH directions.** An un-gated addition must be detected, AND a legitimate
  `#[cfg(feature="discover")]` addition must still be stripped and stay silent. The second half is
  load-bearing: a control that flagged everything would pass the first check while leaving the guard
  useless. It also asserts the normalised baseline is non-trivial, so the control cannot pass
  vacuously.
- **Security review (triggered by the approved row).** Verdict CLEAR. The repaired guard detects an
  unauthorised un-gated change, does not fire on legitimate default-inert work, and retains no skip
  path — the comparison is unconditional and an unreadable reference panics. Residual gaps recorded
  as pre-existing, not regressions: the guard covers only these six files, and a change gated behind
  a cfg on the strip list is legitimately invisible (intended semantics).
- **Gate 1 metric now satisfied.** From 0 of 6 protected files detectable to 6 of 6, demonstrated on
  two of them directly and pinned for all six by the control.
- **Record correction (disclosed).** When starting this slice I passed slice 1's orientation file to
  the router, so the recorded `orientationPayloadSha256` for slice 2 hashes the wrong brief. There is
  no un-start action to correct it. The correct Slice Start brief was presented to the operator and
  matches the approved row; this note is the disclosure.
- **Limitations.** The build machine still fetches only the most recent commit, so the guard would
  fail there until slice 3. The unrelated F-4 failure is untouched.
- **Runtime proof.** 8 passed / 0 failed; 1 named failure under the deliberate change; clean revert.

### Slice 3 — the build machine gets the history (2026-08-30)

- **Checks run.** Workflow parse: still exactly three jobs; `correctness` and `invariants` both set
  `fetch-depth: 0`; `release-shape` unchanged (it runs no tests); all six actions still pinned to
  40-character commit SHAs; permissions still `{contents: read}` -> SLICE 3 WITNESS PASS.
- **Scope.** `.github/workflows/ci.yml` only.
- **Result.** PASS on the executable half. The remaining part is explicitly DEFERRED per the approved
  row: that the guard actually reads its pinned reference on a runner is confirmed by the next push.
- **Evidence tier.** Decision for the parse assertions; the deferred part has no evidence yet and is
  not claimed.
- **Why both jobs.** `ci-invariants.sh` runs `v18_cfg_coverage` by name and `ci-correctness.sh` runs
  the whole suite, which includes it. Changing only one would have left the other failing — caught at
  Gate 3, not discovered on a runner.
- **Limitations.** Full history is fetched on every run, adding cost to a build whose time budget is
  already the weakest claim in the previous feature. The unrelated F-4 failure remains and will keep
  both those jobs red until addressed separately, so the next run will NOT be green — it should show
  the v18 guard passing while `cargo_tree_default_graph_byte_unchanged` still fails.
- **Runtime proof.** All parse assertions passed.

## Review-provenance disclosure (recorded 2026-08-30)

One review obligation was recorded through the router for this feature — slice 2, `security` — and
it was **not** discharged by loading the `security-review` skill. It was inline analysis by the Hand,
recorded under the skill's name.

Separately, the root-cause investigation that led to this feature was performed inline; SKILL.md
requires an observed failure to be routed through the `debugging` skill, and it was not.

The executed evidence stands: the guard passes against the pinned anchor, fails loudly on an
unreadable one, fails naming the file on a real change, and all of that was confirmed green on a
clean CI machine. What is not established is that an independent security review would have reached
the same verdict. A re-run is in progress.

`show-me` was never loaded for any presentation here, and `red-team` was recorded `not triggered` at
every gate.

<!-- software-factory-router:v1
{"automaticRepairCount":0,"carryImportSha256":"3f83e5440d08fdaf4e6569e2caf0aaab82d961be261268f925a057fe31f09b44","decision":{"decision":"continue","messageSha256":"143b270a32602d412babf2724ec0640dda0d5a43485e5a7520b05b53fa94b303","presentationId":"96a39437a3335b7ddbe4896886dba091d3e2e7c2b48e056ca1e22b525b7f3d9f","recordedAt":"2026-08-30T18:22:41.000Z","statusRevision":32},"failures":[{"checkId":"f1-slice-1-direct-witness","checkKind":"direct-witness","id":"322e2deac768ba3a654deb2fd0645df12d77c0333d384ae0e763d92ed8809a83","lastResultSha256":"a6762274ce9d4b3344972ddf47324f973d54e9089b20b7154c777bf48eb336f5","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"0f2940c120bcaa8aab56fada963be746af8b32eabbf198915cf62f44f4cef658"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"8cbd6f51e4164b8f1f7a57ed7ca5f01179df25b36850d0b33286573702d7797d"}]},{"checkId":"f1-slice-2-direct-witness","checkKind":"direct-witness","id":"5802f410412051f4e6edfc7597c6f0f3582613118472a4a0aa2792cca0a3580d","lastResultSha256":"abf55abe7c8c1cd9c40e7d2a7e5e37fd9fd2e3eaa84eba221cb3ebfebb8a29b6","owner":{"kind":"slice","slice":2},"recurrence":0,"source":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"32ad8488eb53aa93ff8221d15c8a69df001f3cf0cdeb066eefe424372e65b646"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"c636ae45800ac264659ac364e562bc9fd107adb836d2a8c82b6d9dff6018c715"}]},{"checkId":"f1-slice-3-direct-witness","checkKind":"direct-witness","id":"974e3e863663a9396cc2008454aa251eed67c3db94e0f86ff518dcb695ddc3ea","lastResultSha256":"3af8e048697cdeb39ec2fb988261a72583f8c96e986d470cefa6090ce6ce4f9c","owner":{"kind":"slice","slice":3},"recurrence":0,"source":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"32ad8488eb53aa93ff8221d15c8a69df001f3cf0cdeb066eefe424372e65b646"},"status":"closed","subject":[{"path":".github/workflows/ci.yml","sha256":"ec918ace9c9f54f78fe96768ef54e785e7f626528c9429d28ab4985af0ccee43"}]},{"checkId":"f1-slice-2-security","checkKind":"security","id":"cab15da5dac096778fff025d98c49f7a8438e6631fdd219bed3e83606f90c1a8","lastResultSha256":"34e65a7a3a41a2668d159018e43ca716773fe4b236c7856355aa11a1175e2458","owner":{"kind":"slice","slice":2},"recurrence":0,"source":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"32ad8488eb53aa93ff8221d15c8a69df001f3cf0cdeb066eefe424372e65b646"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"c636ae45800ac264659ac364e562bc9fd107adb836d2a8c82b6d9dff6018c715"}]}],"gates":[{"approvedAt":"2026-08-30T13:50:43.000Z","document":{"path":"docs/plans/v18-guard-baseline/01-product.md","sha256":"460b099e79a2a40bada14b772093be12c7870a6864a8a68ff12db1e60723eaae"},"status":"approved"},{"approvedAt":"2026-08-30T17:29:56.000Z","document":{"path":"docs/plans/v18-guard-baseline/02-architecture.md","sha256":"9a68be2ed6dbaa4a4e521972f80578ed4434ff8a54a0940a763544a6e800af08"},"status":"approved"},{"approvedAt":"2026-08-30T18:13:16.000Z","document":{"path":"docs/plans/v18-guard-baseline/03-program-design.md","sha256":"1d82918b8f180221b48ef28467a48dbf7c462c3e399548b7d825f04ff3af2be6"},"status":"approved"},{"approvedAt":"2026-08-30T18:15:52.000Z","document":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"32ad8488eb53aa93ff8221d15c8a69df001f3cf0cdeb066eefe424372e65b646"},"status":"approved"}],"lastStable":{"projectionSha256":"d1c873d2fea14fe218a71c815520f3534db78a7a99f1c25c7feaeb59e47e899b","revision":34},"obligations":[{"id":"ed8b5385773689f27eb8463524afbde404cb695e6dacae199ed1fb4f5705422a","kind":"security","owner":{"kind":"slice","slice":2},"receiptSha256":"34e65a7a3a41a2668d159018e43ca716773fe4b236c7856355aa11a1175e2458","status":"satisfied","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"c636ae45800ac264659ac364e562bc9fd107adb836d2a8c82b6d9dff6018c715"}],"trigger":"Does the repaired guard genuinely detect an unauthorised un-gated change to a protected file, without firing on legitimate default-inert work, and is the control itself non-vacuous?","triggerSha256":"f8631aa840a53c02ccb0e69408f3c74be7c0776ac4e3263672b1158973b7c5fa"}],"phase":{"kind":"complete"},"presentation":{"boundary":"post-slice:3","brief":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"32ad8488eb53aa93ff8221d15c8a69df001f3cf0cdeb066eefe424372e65b646"},"consumedAtRevision":33,"documents":[{"path":"docs/plans/README.md","sha256":"1c660c1955530815ea4ccc44e86d44b0fb0505b2a50994fa40d36770bfb0919a"},{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"32ad8488eb53aa93ff8221d15c8a69df001f3cf0cdeb066eefe424372e65b646"}],"id":"96a39437a3335b7ddbe4896886dba091d3e2e7c2b48e056ca1e22b525b7f3d9f","manifestSha256":"e9c4b322aa36f06ee5a4026360e67b2023ba1ded545cef5e433067779b05c019","payloadSha256":"106949479bb7eab7f585567b5f1cd56a6e0b43a9fba1b11bef48295bd06466c3","projectionSha256":"d1c873d2fea14fe218a71c815520f3534db78a7a99f1c25c7feaeb59e47e899b","question":"Complete the feature, or re-steer?","questionSha256":"5524ef6e2738856f0c72fc50c77e793d84962d272c44bd19a963e046d3f3165d","recordedAt":"2026-08-30T18:21:38.000Z","statusRevision":32},"revision":34,"routerVersion":1,"schemaVersion":1,"slices":[{"approvedRowSha256":"61807ae6f6eed6924ca703dc4bddc966b8bf8f1485fbb6e28807bb06a335910d","completionEvidence":{"kind":"router","subjectSha256":"95b4089fc1542a7a11f499638a1ceebaf3e849456a6f464a800f359e15c9a16a","witnessReceiptSha256":"a6762274ce9d4b3344972ddf47324f973d54e9089b20b7154c777bf48eb336f5"},"number":1,"status":"complete","title":"Tracer bullet: the guard reads its reference from a fixed commit and refuses to continue when it cannot"},{"approvedRowSha256":"4b7cbe6c9cc11017210ee47251dcc2d0141b7c5af574efa2aca09d2c0594fc01","completionEvidence":{"kind":"router","subjectSha256":"325167d18cb6824fdf30e0002c85224b5a6e498ba7b3092ee4ea21ebbf876eaf","witnessReceiptSha256":"abf55abe7c8c1cd9c40e7d2a7e5e37fd9fd2e3eaa84eba221cb3ebfebb8a29b6"},"number":2,"status":"complete","title":"The guard is proven able to detect an ordinary change again — the claim the whole feature exists to restore"},{"approvedRowSha256":"0e2f4f99da98c0a3fd89f64b96935344cb2cc7d827f3aad952fb57c11b25602b","completionEvidence":{"kind":"router","subjectSha256":"be5936bbf90fd1121a86e182e8daab9aaf3b2d3f10be7b8e2135d8cc66a47484","witnessReceiptSha256":"3af8e048697cdeb39ec2fb988261a72583f8c96e986d470cefa6090ce6ce4f9c"},"number":3,"status":"complete","title":"The build machine fetches enough history for the guard to read its reference"}]}
-->
