# Status: CI invariant gates

- Gate 1 — Product: APPROVED 2026-08-30
- Gate 2 — Architecture: APPROVED 2026-08-30
- Gate 3 — Program Design: APPROVED 2026-08-30
- Gate 4 — Slice plan: APPROVED 2026-08-30

## Factory settings
- presentation: auto

## Slices
- [x] Slice 1 — Tracer bullet: the shared reporting vocabulary and one real safety check run end to end and print a verdict
- [x] Slice 2 — The invariants group runs every existing safety gate and proves it can still fire
- [x] Slice 3 — The correctness group runs both linters and the deterministic suite, printing the two skipped guarantees out loud
- [x] Slice 4 — A broken safety tool reports itself unavailable instead of impersonating a send-monopoly violation
- [x] Slice 5 — The release-shape group proves the shipped binary is still a static musl artifact and the sidecar still builds
- [ ] Slice 6 — All three groups are wired into the build service and the project documentation points at them

## Notes for a fresh session

Feature picked from `docs/plans/README.md` (the Software Factory target register) on 2026-08-30.
Repository orientation lives in `docs/codebase-overview.md`.

Why this feature: evocrawl has **no CI at all** (`.github/` does not exist). Every release invariant
gate — `scripts/isolation-gate.sh`, `scripts/banned-dep-gate.sh`, the musl static-link + `ldd` leg,
the reproducible-hash leg, both clippy gates, and the deterministic test suite — runs only when a
human remembers to run it. `docs/BUILD.md` documents them under "Invariant checks (run at release)".

Finding F-2 (in the target register) gives this feature a concrete, already-reproduced failure mode:
the default `cargo test` gate shells out to a live SMTC daemon and, on a cold index, fails after
~600 s with `error.code: "timeout"` — indistinguishable at the exit code from a real send-monopoly
violation. Verified 2026-08-29: with `SMTC_CLIENT_TIMEOUT_MS=0` the suite is 414 passed / 0 failed.

Finding F-1 is NOT in scope here (it is its own target): the v18 source guard's baseline is `HEAD`,
so its diff check is vacuous for committed code and it blocks any working-tree edit to
`src/lib.rs`, `src/protocol/mod.rs`, `src/detect/mod.rs`, `src/cli.rs`, `src/main.rs`,
`src/detect/sarif.rs`. Repo-wide `cargo fmt` is blocked behind F-1 for the same reason.

## Slice evidence

### Slice 1 — tracer bullet (2026-08-30)

- **Checks run.** `bash scripts/ci-invariants.sh` -> PASS for binary isolation, five SKIPPED lines
  each naming its reason, exit 0. `CI_FORCE_FAIL=1 bash scripts/ci-invariants.sh` -> FAIL naming the
  guarantee, exit 1, and every other guarantee still reported rather than aborted at the failure.
  Workflow syntax parsed with pyyaml: one job, `permissions: contents: read`, action pinned to a
  40-character commit SHA.
- **Scope.** New: `scripts/ci-lib.sh`, `scripts/ci-invariants.sh`, `.github/workflows/ci.yml`.
  Nothing under `src/` changed, so the default dependency graph and shipped binary are untouched.
- **Result.** PASS. Both halves of the approved direct witness produced exactly the specified output.
- **Evidence tier.** Decision (executed locally, exit codes observed).
- **Limitations.** Whether the hosted service accepts and schedules the workflow is still unproven;
  only its first real run settles that. Five of this group's six guarantees are SKIPPED placeholders
  until slice 2. The `CI_FORCE_FAIL` probe hook is still present and must be removed in slice 2.
- **Runtime proof.** Clean run exit 0; forced-failure run exit 1 naming `probe: forced failure`.

### Slice 2 — full invariants group (2026-08-30)

- **Checks run.** `bash scripts/ci-invariants.sh` -> PASS for all six guarantees (binary isolation,
  banned dependency class, banned-dep negative control, send monopoly, banned-dep gate test, v18 cfg
  coverage), `passed 6, failed 0, skipped 0`, exit 0. `scripts/banned-dep-gate.sh --negative-control`
  -> "gate FIRES — banned class detected in the persist graph: redb", exit 0.
- **Scope.** `scripts/ci-invariants.sh` only. No product source touched.
- **Result.** PASS. Both halves of the approved direct witness produced the specified output.
- **Evidence tier.** Decision (executed locally, exit codes observed).
- **Security review (triggered by the approved row).** Verdict CLEAR. Question: can the `ci_run`
  wrapper mask a genuinely failing safety gate? Answer: no. A real non-zero exit mid-group is named
  and turns the group red while later checks still run; a missing gate script fails closed with 127;
  every FAIL path in both wrapped gates is followed by `exit 1`. Recorded assumption, not a defect:
  `ci_run` trusts exit codes, so a gate printing failure text while exiting 0 would report PASS — no
  wrapped gate does this, but it is not mechanically enforced. Limitation: SMTC indexes no shell
  declarations, so no structural tier was available.
- **Limitations.** The `v18 cfg coverage` PASS must not be read as re-proving that always-compiled
  sources are unchanged since v18; its source-diff assertion is vacuous on a clean checkout (F-1),
  and the script says so inline. Hosted-service acceptance of the workflow remains unproven.
- **Runtime proof.** Group exit 0 with six PASS; negative control exit 0 reporting the gate firing.

### Slice 3 — correctness group (2026-08-30)

- **Checks run.** `SMTC_CLIENT_TIMEOUT_MS=0 bash scripts/ci-correctness.sh` -> PASS for clippy
  (default), PASS for clippy (jstier4_qjs,jstier2_ts,perf-alloc), SKIPPED rustfmt naming F-1,
  SKIPPED clippy::manual_contains naming sarif.rs, PASS deterministic suite;
  `passed 3, failed 0, skipped 2`, exit 0.
- **Scope.** `scripts/ci-correctness.sh` only. No product source touched.
- **Result.** PASS, matching the approved witness line for line.
- **Evidence tier.** Decision (executed locally, exit code observed).
- **Code review (triggered by the approved row).** Verdict PASS, no defect. The measured population
  of the allowed lint is exactly one instance (`src/detect/sarif.rs:171`); the implementation matches
  the Gate 3 decision and documents the trade-off in the script header; narrower options are
  genuinely unavailable (a per-file `#[allow]` is blocked by the v18 guard for that exact file).
- **Follow-up recorded (enhancement, not a defect, deliberately out of slice 3 scope).** Keep the
  blanket allow for the deny-gate AND add a pinned-inventory check asserting the exception remains
  exactly one instance at the known location, so a new instance elsewhere still fails. Adding a
  guarantee would deviate from slice 3's approved witness, so it is carried to the register at
  slice 6.
- **Measurement trap found.** Clippy caches warnings and re-emits them only on recompile: a naive
  re-run reported ZERO `manual_contains` hits. Any future inventory check must defeat that cache or
  it will silently report clean. This is exactly the silent-pass failure mode this feature exists to
  prevent, so it is recorded rather than left as folklore.
- **Limitations.** The witness needed `SMTC_CLIENT_TIMEOUT_MS=0` because this machine has a cold
  SMTC daemon; slice 4 removes that need. On a CI runner SMTC is absent and the affected tests take
  their graceful path instead. Hosted-service acceptance of the workflow remains unproven.
- **Runtime proof.** Group exit 0 with three PASS and two printed SKIPPED lines.

### Slice 4 — broken tool reports unavailable, not violation (2026-08-30)

- **Checks run.** `cargo test -p evocrawl --test idor_integration --test xss_integration` with **no**
  `SMTC_CLIENT_TIMEOUT_MS` override -> 15 passed / 0 failed in each binary, exit 0, and
  `send_monopoly_still_holds` passed without the workaround slice 3 required. Seven classifier unit
  tests pass, including the F-2 regression replaying the exact 2026-08-29 timeout body.
- **Falsification.** The recorded timeout body does not contain `0 finding(s)`, so the old assert
  would have panicked on it — precisely the failure observed that day.
- **Scope.** `tests/common/mod.rs`, `tests/idor_integration.rs`, `tests/xss_integration.rs`.
  No file under `src/` changed.
- **Result.** PASS.
- **Evidence tier.** Decision (executed locally).
- **Adversarial testing (triggered by the approved row).** Two defects reproduced, both fixed:
  **AT-1**, in the code being replaced — `contains("0 finding(s)")` is true for `"10 finding(s)"`, so
  the pre-change check read ten reported violations as clean (same trap for 20, 100, 1230). Fixed by
  parsing the integer; pinned by `spec_ten_findings_is_not_clean`. **AT-2**, introduced by the new
  code and caught before completion — a count too large for `u64` fell through to `Unavailable`, the
  masking direction the security decision forbids. Fixed to classify as `Findings`; pinned by
  `spec_unparseable_count_is_findings_not_unavailable`.
- **Security review (triggered by the approved row).** Verdict CLEAR. Findings are detected first, so
  unavailability cannot mask a violation; the unconditional text-scan leg and review03 are untouched
  (confirmed by diff — no change to the scan loop); and because AT-1 was a pre-existing miss, the
  control now detects strictly more than before this change.
- **Design-document correction.** Gate 3's prose ordering ("`ok:false` -> Unavailable, then check
  findings") contradicted its own decision and its `spec_findings_beat_error_text` test. The decision
  and test are authoritative and were implemented; the prose was imprecise.
- **Limitations.** The live run took the Clean path because this machine's SMTC index had warmed, so
  the cold-daemon path was exercised deterministically by unit test rather than end to end. Two tests
  beyond the approved five were added to pin the adversarial findings.
- **Runtime proof.** 15 passed / 0 failed per binary, exit 0, no environment override.

### Slice 5 — release-shape group (2026-08-30)

- **Checks run.** `bash scripts/ci-release-shape.sh` -> PASS musl release build, PASS static linkage
  with `ldd: statically linked` and "artifact is self-contained", PASS sidecar builds separately;
  `passed 3, failed 0, skipped 0`, exit 0.
- **Scope.** `scripts/ci-release-shape.sh` only. No product source touched.
- **Result.** PASS, matching the approved witness.
- **Evidence tier.** Decision (executed locally, real release artifact inspected).
- **Note on the run.** A first attempt was stopped externally partway through the sidecar build; its
  first two guarantees had already passed identically. The recorded witness is a complete,
  uninterrupted re-run, not a stitched-together partial.
- **Why this group matters.** The dependency gates in the invariants group prove the graph is clean;
  only this group proves the LINKED ARTIFACT is actually self-contained, which cannot be established
  from `Cargo.lock` alone.
- **Limitations.** This is the slowest group in the plan (fat LTO, one codegen unit), so it is the
  main risk to the fifteen-minute budget, and that budget is still unmeasured on a build runner. The
  reproducible-hash leg described in `docs/BUILD.md` is not covered here. Hosted-service acceptance
  of the workflow remains unproven.
- **Runtime proof.** Group exit 0 with three PASS and a real `ldd` reading of the built binary.

<!-- software-factory-router:v1
{"automaticRepairCount":0,"carryImportSha256":"3f83e5440d08fdaf4e6569e2caf0aaab82d961be261268f925a057fe31f09b44","decision":{"decision":"continue","messageSha256":"31fbef162594de01bab0cd525c51f74de7bcb15063029fa1a54b2cf5944c80d8","presentationId":"240a028517189ec987ed96ad23f8304967f12cfaf46c7b8d20272ba96253345c","recordedAt":"2026-08-30T13:09:46.000Z","statusRevision":38},"failures":[{"checkId":"slice-5-direct-witness","checkKind":"direct-witness","id":"08f6e92e364104f4cd14c6272d89078165660d9458e7de21d09ed9bb691f9138","lastResultSha256":"9e0aad3869a428a49e9a7a8f67ee6de6a4ca0d29f56cee0a90ff11d3f7a898e5","owner":{"kind":"slice","slice":5},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"scripts/ci-release-shape.sh","sha256":"208f2784ffc18a92f9e660a12ec21510ca397987b7e58d12a55ff521ba0e6ee2"}]},{"checkId":"slice-2-direct-witness","checkKind":"direct-witness","id":"2818e17ea49d52995bab73d4faa8a7054cd9c392f531887f0f1625cb006aa622","lastResultSha256":"d67821a489bade74ada1b9dfaa7af8aab335c35aa66e0a284dc5fc548caf1230","owner":{"kind":"slice","slice":2},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"scripts/ci-invariants.sh","sha256":"6087326e92a296a063cbb424576b484b201e9953d55371aab1c60e237e6c6e1f"}]},{"checkId":"slice-2-security","checkKind":"security","id":"48ebf972905b328c77b206e1ac292cb06059e25e88a8e87c0a40eb72dfbee831","lastResultSha256":"4af286f3b54c79adb561760ef6ca22a52256e19ddb91d6a1ca52f3392322c720","owner":{"kind":"slice","slice":2},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"scripts/ci-invariants.sh","sha256":"6087326e92a296a063cbb424576b484b201e9953d55371aab1c60e237e6c6e1f"},{"path":"scripts/ci-lib.sh","sha256":"96fe88cabcd8e4f7ebbcb3bae3c165468b9c0bce1c838633d20dfc3fc0d03081"}]},{"checkId":"slice-3-direct-witness","checkKind":"direct-witness","id":"5e4586e36f93408e17475dd513fa0c1dda746039a467e27bf449bb9b86e2d7e5","lastResultSha256":"f5003a36e8ef9824774237c1b40603bf427cb88dbe610befd7e961bf60af2d07","owner":{"kind":"slice","slice":3},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"scripts/ci-correctness.sh","sha256":"b92c4837f336af1ce2cf7eea44f7d66def8f87192d1a5bea4e9e48dc9a03d9dd"}]},{"checkId":"slice-3-code-review","checkKind":"code-review","id":"75b00526b68a452867bcfc3397759d4ac991741074397927368e774f6b60af51","lastResultSha256":"ea6b9cb459bdef36a631db7ea05ebfac6bf3665b8fce4ce73e36526ccae98bc6","owner":{"kind":"slice","slice":3},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"scripts/ci-correctness.sh","sha256":"b92c4837f336af1ce2cf7eea44f7d66def8f87192d1a5bea4e9e48dc9a03d9dd"}]},{"checkId":"slice-4-security","checkKind":"security","id":"8307ba3f69320814a797e0de4be94779a58d2dc828ee83f8e0d0abf46a231645","lastResultSha256":"066bf5c5b082e5b45379ba62f97b713196a863c84c2c8eb3e28456edbc98e589","owner":{"kind":"slice","slice":4},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"tests/common/mod.rs","sha256":"7e806dc8e1eb5b5e2d1038c539a4b8284153b1fc1671f291443a4ba5bde7a478"},{"path":"tests/idor_integration.rs","sha256":"22c00ce5a48a3231fd2ad6b9200ac7f760f5df4cc806302274a73519ba733d00"},{"path":"tests/xss_integration.rs","sha256":"735c42a3110f9cbb21b81aebe3f0a3c3ba861a81d2cab17d378de4776a0dd616"}]},{"checkId":"slice-4-direct-witness","checkKind":"direct-witness","id":"ade76259c50775602ede7a0c478f6aca6dce38ad1ba7bb15daa137462ded7d1f","lastResultSha256":"88d9e15f4cf4b8acf92fb40e62b884c688809e5e49d6b7a5c3b0641b764486c2","owner":{"kind":"slice","slice":4},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"tests/common/mod.rs","sha256":"7e806dc8e1eb5b5e2d1038c539a4b8284153b1fc1671f291443a4ba5bde7a478"},{"path":"tests/idor_integration.rs","sha256":"22c00ce5a48a3231fd2ad6b9200ac7f760f5df4cc806302274a73519ba733d00"},{"path":"tests/xss_integration.rs","sha256":"735c42a3110f9cbb21b81aebe3f0a3c3ba861a81d2cab17d378de4776a0dd616"}]},{"checkId":"slice-4-adversarial","checkKind":"adversarial","id":"d9a8b421b695d2551e30352808c19902a92966ddfc3983c397b4c6e728954a6f","lastResultSha256":"ae92b0e57ae9aad66a4ed06460fcc1cd5822eaad855dc3646b8b39d2679a4be1","owner":{"kind":"slice","slice":4},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":"tests/common/mod.rs","sha256":"7e806dc8e1eb5b5e2d1038c539a4b8284153b1fc1671f291443a4ba5bde7a478"},{"path":"tests/idor_integration.rs","sha256":"22c00ce5a48a3231fd2ad6b9200ac7f760f5df4cc806302274a73519ba733d00"},{"path":"tests/xss_integration.rs","sha256":"735c42a3110f9cbb21b81aebe3f0a3c3ba861a81d2cab17d378de4776a0dd616"}]},{"checkId":"slice-1-direct-witness","checkKind":"direct-witness","id":"f9e7f01f52c43edf64229fd01ca5aeac379ed5cd82f1c7a4401dcdd1082ca8b9","lastResultSha256":"744556083ef041de4f8216a678fb5cf18f20ccdc39282313c05c65ea054b1c22","owner":{"kind":"slice","slice":1},"recurrence":0,"source":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"closed","subject":[{"path":".github/workflows/ci.yml","sha256":"6cadc610c43e529c0534d8fc87ebe954ad9d8770e1080c2e34d5679bef9f65ca"},{"path":"scripts/ci-invariants.sh","sha256":"2053b6bb7707e69ca843d3648a538602466622d2fef1932e282f2302d29e8c35"},{"path":"scripts/ci-lib.sh","sha256":"96fe88cabcd8e4f7ebbcb3bae3c165468b9c0bce1c838633d20dfc3fc0d03081"}]}],"gates":[{"approvedAt":"2026-08-30T11:40:49.000Z","document":{"path":"docs/plans/ci-invariant-gates/01-product.md","sha256":"0e192716df9c98af810b097fdb1ce1892eaa988ee29df755a4afaacd35ed2ba9"},"status":"approved"},{"approvedAt":"2026-08-30T11:44:17.000Z","document":{"path":"docs/plans/ci-invariant-gates/02-architecture.md","sha256":"d03430eb47131804cf34e0e361ddcda2d3e1a1b31e56c7305d1f5934ae70df9a"},"status":"approved"},{"approvedAt":"2026-08-30T11:49:01.000Z","document":{"path":"docs/plans/ci-invariant-gates/03-program-design.md","sha256":"4d0e54efd55a97dc83bba664d542ad3cc3384ff0a42237eb3d23967b1ea7d48e"},"status":"approved"},{"approvedAt":"2026-08-30T11:54:39.000Z","document":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"status":"approved"}],"lastStable":{"projectionSha256":"c0b0add643777b69a87969fc27e3fe5b2f0f228acbf3b79cacb1d3f8092d325f","revision":43},"obligations":[{"id":"1c4993d72199344d510454e78f38889b32f5ddb224266dd86a45338751aebac8","kind":"code-review","owner":{"kind":"slice","slice":3},"receiptSha256":"ea6b9cb459bdef36a631db7ea05ebfac6bf3665b8fce4ce73e36526ccae98bc6","status":"satisfied","subject":[{"path":"scripts/ci-correctness.sh","sha256":"b92c4837f336af1ce2cf7eea44f7d66def8f87192d1a5bea4e9e48dc9a03d9dd"}],"trigger":"How wide is the blast radius of blanket-allowing clippy::manual_contains, and is a narrower option available that keeps -D warnings usable?","triggerSha256":"9c3a3abb092aa4ef7a57acc615c2c8e6d5745e326203e1af4558f90c3eb0f1be"},{"id":"abe82ddb76511757b61125dff5e5f3c2dc5ef24a462e701f1296cd2ff1740f65","kind":"adversarial","owner":{"kind":"slice","slice":4},"receiptSha256":"ae92b0e57ae9aad66a4ed06460fcc1cd5822eaad855dc3646b8b39d2679a4be1","status":"satisfied","subject":[{"path":"tests/common/mod.rs","sha256":"7e806dc8e1eb5b5e2d1038c539a4b8284153b1fc1671f291443a4ba5bde7a478"},{"path":"tests/idor_integration.rs","sha256":"22c00ce5a48a3231fd2ad6b9200ac7f760f5df4cc806302274a73519ba733d00"},{"path":"tests/xss_integration.rs","sha256":"735c42a3110f9cbb21b81aebe3f0a3c3ba861a81d2cab17d378de4776a0dd616"}],"trigger":"Can the classifier be driven to report Clean or Unavailable when the tool actually reported findings?","triggerSha256":"5a9a0c2d0588757090dcbbfaf9a7008b6df93a616740a785ace8abf65cc44c2f"},{"id":"b88ab1d97a3a697760cb4995a9489f78c85a2f34d9dcac4d18cd799bcdb4b054","kind":"security","owner":{"kind":"slice","slice":2},"receiptSha256":"4af286f3b54c79adb561760ef6ca22a52256e19ddb91d6a1ca52f3392322c720","status":"satisfied","subject":[{"path":"scripts/ci-invariants.sh","sha256":"6087326e92a296a063cbb424576b484b201e9953d55371aab1c60e237e6c6e1f"},{"path":"scripts/ci-lib.sh","sha256":"96fe88cabcd8e4f7ebbcb3bae3c165468b9c0bce1c838633d20dfc3fc0d03081"}],"trigger":"Can the ci_run wrapper mask a genuinely failing safety gate, so a send-monopoly or banned-dependency violation is reported as passing?","triggerSha256":"62cf70dbcecb3205b63cae6bdd4be2983da3ceecf8fadc833c7b2f850e8c4bc5"},{"id":"e128e050e1ee1083f112217a4aaf1a13a420b6986e01968a3224418d30fbb915","kind":"security","owner":{"kind":"slice","slice":4},"receiptSha256":"066bf5c5b082e5b45379ba62f97b713196a863c84c2c8eb3e28456edbc98e589","status":"satisfied","subject":[{"path":"tests/common/mod.rs","sha256":"7e806dc8e1eb5b5e2d1038c539a4b8284153b1fc1671f291443a4ba5bde7a478"},{"path":"tests/idor_integration.rs","sha256":"22c00ce5a48a3231fd2ad6b9200ac7f760f5df4cc806302274a73519ba733d00"},{"path":"tests/xss_integration.rs","sha256":"735c42a3110f9cbb21b81aebe3f0a3c3ba861a81d2cab17d378de4776a0dd616"}],"trigger":"Does violation still outrank unavailable after relaxing this failure path, and is the text-scan backstop intact?","triggerSha256":"a981dccab2fa69b77f1099bfceb501b00e5186ae8c18155fc4e1ca031a7d6aae"}],"phase":{"activeSlice":null,"kind":"slice"},"presentation":{"boundary":"post-slice:5","brief":{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"},"documents":[{"path":"docs/plans/README.md","sha256":"c35de81b166809421855c3a324200a8ea8fefe22542c62a97e32ba5763b3a158"},{"path":"docs/plans/ci-invariant-gates/04-slices.md","sha256":"5ee2cbe379d904fe238d86503d8382aef7a4266bdfac79780a7285c35cb8c86e"}],"id":"700b5f0a82f5c6900ce0aef6f8c5dd1d96c47fd7ddad461cf15999f1aee56903","manifestSha256":"4ae8c1e2fb6cf9b6f37da8280c451dd2e441a597f305cd6b27da73c7418e44fe","payloadSha256":"6147de537f25bf2bd1ec3b181de1b15fcae02172336366f2d3aad1e469abf7e1","projectionSha256":"c0b0add643777b69a87969fc27e3fe5b2f0f228acbf3b79cacb1d3f8092d325f","question":"Continue to slice 6, or re-steer?","questionSha256":"41facd26e2e38d0ba62a5b1dd0f976f57283cdf2e737d41fbb8ac6b4410e1494","recordedAt":"2026-08-30T13:13:00.000Z","statusRevision":43},"revision":43,"routerVersion":1,"schemaVersion":1,"slices":[{"approvedRowSha256":"125aee0754a77055baa97f566324169c62e283419465b5d60dfe06bc5da78562","completionEvidence":{"kind":"router","subjectSha256":"8cadd531deb131d430d89855bd29b114e8b996f8055f4e9a5ec603556398c10e","witnessReceiptSha256":"744556083ef041de4f8216a678fb5cf18f20ccdc39282313c05c65ea054b1c22"},"number":1,"status":"complete","title":"Tracer bullet: the shared reporting vocabulary and one real safety check run end to end and print a verdict"},{"approvedRowSha256":"5df1194d7fc358868816cf2b988b882e55325ec336546c1dca40c26be7f1f0db","completionEvidence":{"kind":"router","subjectSha256":"8cf5cfe7fd26c37a8d44f96bbe69dd784e55663047e66962a63a63ff2aec96be","witnessReceiptSha256":"d67821a489bade74ada1b9dfaa7af8aab335c35aa66e0a284dc5fc548caf1230"},"number":2,"status":"complete","title":"The invariants group runs every existing safety gate and proves it can still fire"},{"approvedRowSha256":"fd5ec93915aa91d647c40dd0d9674c8283a928556b7b4896c9d1067363737451","completionEvidence":{"kind":"router","subjectSha256":"449a260f731bdc0aec4644bf0c59f5b23d550e01d95fbb0148823b29d3266f26","witnessReceiptSha256":"f5003a36e8ef9824774237c1b40603bf427cb88dbe610befd7e961bf60af2d07"},"number":3,"status":"complete","title":"The correctness group runs both linters and the deterministic suite, printing the two skipped guarantees out loud"},{"approvedRowSha256":"7384af8f75a4c71e0defb418ace6c3924b7811f565c00be5d68f5bc91d76423a","completionEvidence":{"kind":"router","subjectSha256":"700911ea41b17ae5e73536d86e088b58ea37a08572cd61de2b7a7ea9a8b86a5f","witnessReceiptSha256":"88d9e15f4cf4b8acf92fb40e62b884c688809e5e49d6b7a5c3b0641b764486c2"},"number":4,"status":"complete","title":"A broken safety tool reports itself unavailable instead of impersonating a send-monopoly violation"},{"approvedRowSha256":"7f497eccfc5c88899e1c2f67d07e0b76a00e88d7bd8eab7c3e722d5b41574bae","completionEvidence":{"kind":"router","subjectSha256":"c539b7cd7ae8b6ec688675729cbbbfbe83cc4b37fe9d1dcbb527b80041705ec0","witnessReceiptSha256":"9e0aad3869a428a49e9a7a8f67ee6de6a4ca0d29f56cee0a90ff11d3f7a898e5"},"number":5,"status":"complete","title":"The release-shape group proves the shipped binary is still a static musl artifact and the sidecar still builds"},{"approvedRowSha256":"9adda653f8f7851cf71553f529d0d506acd9af97d7351696374516afbb270362","number":6,"status":"pending","title":"All three groups are wired into the build service and the project documentation points at them"}]}
-->
