# Status: v18 guard baseline

- Gate 1 — Product: APPROVED 2026-08-30
- Gate 2 — Architecture: APPROVED 2026-08-30
- Gate 3 — Program Design: APPROVED 2026-08-30
- Gate 4 — Slice plan: APPROVED 2026-08-30

## Factory settings
- presentation: auto

## Slices
- [x] Slice 1 — Tracer bullet: the guard reads its reference from a fixed commit and refuses to continue when it cannot
- [ ] Slice 2 — The guard is proven able to detect an ordinary change again — the claim the whole feature exists to restore
- [ ] Slice 3 — The build machine fetches enough history for the guard to read its reference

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

<!-- software-factory-router:v1
{"automaticRepairCount":0,"carryImportSha256":"3f83e5440d08fdaf4e6569e2caf0aaab82d961be261268f925a057fe31f09b44","decision":{"decision":"approve","messageSha256":"6007acbe30b2cd98703e83350ea665c06009fcd51f26dd73b309294235f45f21","presentationId":"068db463590055a3828cc6b84f0ef1e5104c712d250a4382a169169bcd810e20","recordedAt":"2026-08-30T15:47:37.000Z","statusRevision":8},"failures":[{"checkId":"f1-slice-1-direct-witness","checkKind":"direct-witness","id":"322e2deac768ba3a654deb2fd0645df12d77c0333d384ae0e763d92ed8809a83","lastResultSha256":"a6762274ce9d4b3344972ddf47324f973d54e9089b20b7154c777bf48eb336f5","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"0f2940c120bcaa8aab56fada963be746af8b32eabbf198915cf62f44f4cef658"},"status":"closed","subject":[{"path":"tests/v18_cfg_coverage.rs","sha256":"8cbd6f51e4164b8f1f7a57ed7ca5f01179df25b36850d0b33286573702d7797d"}]}],"gates":[{"approvedAt":"2026-08-30T13:50:43.000Z","document":{"path":"docs/plans/v18-guard-baseline/01-product.md","sha256":"460b099e79a2a40bada14b772093be12c7870a6864a8a68ff12db1e60723eaae"},"status":"approved"},{"approvedAt":"2026-08-30T14:01:10.000Z","document":{"path":"docs/plans/v18-guard-baseline/02-architecture.md","sha256":"93b250f0b848bef4b59ab6443275ae97bc2178cb885c8f2e6e6efb8368b70421"},"status":"approved"},{"approvedAt":"2026-08-30T15:45:43.000Z","document":{"path":"docs/plans/v18-guard-baseline/03-program-design.md","sha256":"1d82918b8f180221b48ef28467a48dbf7c462c3e399548b7d825f04ff3af2be6"},"status":"approved"},{"approvedAt":"2026-08-30T15:47:37.000Z","document":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"0f2940c120bcaa8aab56fada963be746af8b32eabbf198915cf62f44f4cef658"},"status":"approved"}],"lastStable":{"projectionSha256":"e806edce8ac0108c73fe8f1a0d68709bee1989db9d52f07b0fad21ada93a92af","revision":13},"obligations":[],"phase":{"activeSlice":null,"kind":"slice"},"presentation":{"boundary":"post-slice:1","brief":{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"0f2940c120bcaa8aab56fada963be746af8b32eabbf198915cf62f44f4cef658"},"documents":[{"path":"docs/plans/README.md","sha256":"1c660c1955530815ea4ccc44e86d44b0fb0505b2a50994fa40d36770bfb0919a"},{"path":"docs/plans/v18-guard-baseline/04-slices.md","sha256":"0f2940c120bcaa8aab56fada963be746af8b32eabbf198915cf62f44f4cef658"}],"id":"be5a79cb81d12047cd9685dd3d54eec06ebec33bc505e792a3c011f2fdc1c216","manifestSha256":"70a053dad74418dd400b3d170f146a8795dcb0f225225ee35d1c88e2cb43f74e","payloadSha256":"f72dcca473b7cf3ec9b2e59620404dc6cb067f659c4b122eb341d36f03888c54","projectionSha256":"e806edce8ac0108c73fe8f1a0d68709bee1989db9d52f07b0fad21ada93a92af","question":"Continue to slice 2, or re-steer?","questionSha256":"22a7c0d3e17c7f33eba2f564fa75dc06a6bf0e6fffd8613ba5fbb7383d3543f3","recordedAt":"2026-08-30T15:49:49.000Z","statusRevision":13},"revision":13,"routerVersion":1,"schemaVersion":1,"slices":[{"approvedRowSha256":"61807ae6f6eed6924ca703dc4bddc966b8bf8f1485fbb6e28807bb06a335910d","completionEvidence":{"kind":"router","subjectSha256":"95b4089fc1542a7a11f499638a1ceebaf3e849456a6f464a800f359e15c9a16a","witnessReceiptSha256":"a6762274ce9d4b3344972ddf47324f973d54e9089b20b7154c777bf48eb336f5"},"number":1,"status":"complete","title":"Tracer bullet: the guard reads its reference from a fixed commit and refuses to continue when it cannot"},{"approvedRowSha256":"4b7cbe6c9cc11017210ee47251dcc2d0141b7c5af574efa2aca09d2c0594fc01","number":2,"status":"pending","title":"The guard is proven able to detect an ordinary change again — the claim the whole feature exists to restore"},{"approvedRowSha256":"0e2f4f99da98c0a3fd89f64b96935344cb2cc7d827f3aad952fb57c11b25602b","number":3,"status":"pending","title":"The build machine fetches enough history for the guard to read its reference"}]}
-->
