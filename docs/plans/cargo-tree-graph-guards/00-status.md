# Status: cargo tree graph guards

- Gate 1 — Product: APPROVED 2026-08-30
- Gate 2 — Architecture: APPROVED 2026-08-30
- Gate 3 — Program Design: APPROVED 2026-08-30
- Gate 4 — Slice plan: APPROVED 2026-08-30

## Factory settings
- presentation: auto

## Slices
- [x] Slice 1 — Tracer bullet: one guard compares a checkout-path-independent package set, with the regression proven
- [ ] Slice 2 — All four guards agree across machines, and the whole default suite is green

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

<!-- software-factory-router:v1
{"automaticRepairCount":0,"carryImportSha256":"3f83e5440d08fdaf4e6569e2caf0aaab82d961be261268f925a057fe31f09b44","decision":{"decision":"approve","messageSha256":"6007acbe30b2cd98703e83350ea665c06009fcd51f26dd73b309294235f45f21","presentationId":"c1ab9aedaa6a9eea9cb1f7f274627ff68fd0f90fcd59853769ead1539e01fe6f","recordedAt":"2026-08-30T18:40:53.000Z","statusRevision":8},"failures":[{"checkId":"f4-slice-1-adversarial","checkKind":"adversarial","id":"866b7ba3eb524603682aeb759fdc172d8db913757d823ccdfbc2e3fe39c43304","lastResultSha256":"b8d1bdd32463f933d1bfb99988ca986cfae8e3be43001eb1fbb752a93abad02e","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"3403446f7ed6b7ca13dd21fbc31bafc0abb85a3bb0e596b5b9a84c668f2515b7"}]},{"checkId":"f4-slice-1-direct-witness","checkKind":"direct-witness","id":"e51efe99fea7f5ef732bb5158807f5e4fd1ff145f42c0363e62f37c7bc81dc0a","lastResultSha256":"8f9b1c74e2ca29391745d946b6ced65138a00eef0972e9f0ff617019e3d05190","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"3403446f7ed6b7ca13dd21fbc31bafc0abb85a3bb0e596b5b9a84c668f2515b7"}]}],"gates":[{"approvedAt":"2026-08-30T18:27:52.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/01-product.md","sha256":"67c33f95e7e076f6e46df6126930473f0328516fada3706322eebdde4d27c0f6"},"status":"approved"},{"approvedAt":"2026-08-30T18:32:57.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/02-architecture.md","sha256":"6085e76a0cb98f1f12c3c04c97ae229955c94131c4c8c272df38ce123164d0f9"},"status":"approved"},{"approvedAt":"2026-08-30T18:38:05.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/03-program-design.md","sha256":"72e8e2673bb899d60548ad600b5c44a395df1a4964be4aa21a5a06e4eb3078ec"},"status":"approved"},{"approvedAt":"2026-08-30T18:40:53.000Z","document":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"status":"approved"}],"lastStable":{"projectionSha256":"781effc8e89a3fcc417e9584212746b017984d7d0400360d7b629f8b6a2b72e3","revision":15},"obligations":[{"id":"e5dd921d154cea9f83d2c92b7e60da5d994fe812c50470e7d501376b3743952c","kind":"adversarial","owner":{"kind":"slice","slice":1},"receiptSha256":"b8d1bdd32463f933d1bfb99988ca986cfae8e3be43001eb1fbb752a93abad02e","status":"satisfied","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"3403446f7ed6b7ca13dd21fbc31bafc0abb85a3bb0e596b5b9a84c668f2515b7"}],"trigger":"Can the package_set normaliser be widened or tricked into masking a real change to the default dependency set?","triggerSha256":"6abf30ccd774360343b41e7c68c8eb7d39030438c1635186582d998fcdecb4fd"}],"phase":{"activeSlice":null,"kind":"slice"},"presentation":{"boundary":"post-slice:1","brief":{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"},"documents":[{"path":"docs/plans/README.md","sha256":"0aecd4ab7ddf7443ef8e8d67f1d76212b54fa7852013ab7eac61499df7764dd3"},{"path":"docs/plans/cargo-tree-graph-guards/04-slices.md","sha256":"bc4bd8cc63c6e3be8fc7934fd6396677d47e6c66bd6232c7d4e6251eca9f9597"}],"id":"e7448c33775d201047add4b153597ea1dab202b21a6fec50b821143612409564","manifestSha256":"7822d251f8daca87102c8fa10787e8bb3f0fd0875deab145f165accce10a9647","payloadSha256":"6758857b8513486c2d60f24813e3067da061594e301c4af9eaac8787fe62acea","projectionSha256":"781effc8e89a3fcc417e9584212746b017984d7d0400360d7b629f8b6a2b72e3","question":"Continue to slice 2, or re-steer?","questionSha256":"22a7c0d3e17c7f33eba2f564fa75dc06a6bf0e6fffd8613ba5fbb7383d3543f3","recordedAt":"2026-08-30T18:43:40.000Z","statusRevision":15},"revision":15,"routerVersion":1,"schemaVersion":1,"slices":[{"approvedRowSha256":"8a179544fc436a5a09bdf958be29db997ef575dfdd1f3f3f76a3297dc2a2ca1b","completionEvidence":{"kind":"router","subjectSha256":"2ba6df0bddc7567418bd8bccf268b38d5f22d0e5bf1ba5482a5ab30dde27a2b0","witnessReceiptSha256":"8f9b1c74e2ca29391745d946b6ced65138a00eef0972e9f0ff617019e3d05190"},"number":1,"status":"complete","title":"Tracer bullet: one guard compares a checkout-path-independent package set, with the regression proven"},{"approvedRowSha256":"4c017a0cd3d5a87d416d82dbe972275da17aaaec1d22a3b32c642c37dc4e6ccc","number":2,"status":"pending","title":"All four guards agree across machines, and the whole default suite is green"}]}
-->
