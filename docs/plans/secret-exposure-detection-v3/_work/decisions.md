# Decisions

## 2026-12-24: fast mode for the remaining work (user)

The user chose option 1 ("1") after asking why the secret work was still running. The options offered were 1 fast mode, 2 stop and drop location and entropy, 3 keep the current process.

Binding for the rest of this plan:
- `location` and `entropy-release` become one phase, `location-entropy`, with the union of their commitments and acceptance checks.
- One discovery review round by fresh code-review and security reviewers.
- Only Blocker and Major findings are fixed. Nits are listed at delivery, and they are not chased through further cycles.
- The full default suite runs at the end, not after every change. The runner still requires passed checks at the reviewed revision, and again after a repair, so a repair costs one more full run.
- The nine open Nits of the body-coverage verification (triage-2.md) are listed at delivery. They are fixed only where the new phase touches the same code anyway.

## 2026-12-24: entropy heuristic tightened and measured (user)

The user is concerned that UIDs and blobs would flood the entropy check with false positives. Of the options offered (1 tighten and measure, 2 off by default, 3 drop), the user chose 1.

Binding, in addition to SECRET-05's assignment-context gate, allowlist and placeholder corpus:
- Key names matching `(?i)(csrf|xsrf|nonce|integrity|hash|etag|uuid|request)` or ending in `id` are never examined.
- Benign shapes dropped as well:
  - UUIDs of any version;
  - 24-hex Mongo ObjectIds;
  - ULIDs;
  - plain lowercase or uppercase hex of exactly 32 or 40 characters.
- Acceptance check ENTROPY-FP is an out-of-gate manual end-to-end run, kept out of `cargo test` per CLAUDE.md. It crawls the local podman OWASP Juice Shop and google/security-crawl-maze with `--features secretscan`, then scans. It is acceptable only if there are zero entropy findings on known-benign values. Each entropy hit is either a planted secret, named in the evidence, or a defect to fix.

## 2026-12-24: Cross-URL admission uses a per-crawl cut (location-entropy, sec-1 / cr-v-1)

- **Decision:** `admit_findings` sorts by `(record cost, location order)`, admits equal-key groups whole, and keeps a per-crawl `AdmissionCut`. The cut rejects every occurrence at or after the first group that failed. It replaces the design's per-call "longest prefix of (record cost, provider, value, location order)".
- **Why:** the security review (sec-1) disproved order independence for the per-call prefix. The contract's own rule, "Admission is the same in any worker order", and SECURITY-LE require it. The key holds no credential value, unlike a value-fingerprint key, and it keeps the tie-break the same across crawls.
- **Effect:** only when the aggregate budget overflows can one group of credentials served at the same location with equal record cost be dropped together, at most one body's 32 KiB budget. Partial coverage is set as before. Decided by the coordinator under decide-from-record: the contract rule and the fast-mode "fix Majors" decision settle it. No feature is removed.

## 2026-12-28: drift report divergences that the record settles (integration, coordinator)

Decided by the coordinator under decide-from-record. The user has not been asked about these. Divergence texts are in `_work/drift-report.md`.

- **D1, D10: fix the code.** SEC-22 and SECRET-05 are approved commitments and no user decision narrows them. The user's rule of 2026-12-19 says approved commitments hold until the user changes them, and confirmed defects are fixed when found.
- **D14, D15, D19: fix the code.** Each one hides a custom secret or can print a dropped one. The fixes touch the code that D1 and D10 open. The user's fast-mode decision allows fixing a listed Nit where the work touches the same code anyway.
- **D13, D16: fix the code**, on the same basis (same functions as D15 and D14).
- **D17, D22: no code change.** Fast mode lists Nits at delivery.
- **SECRET-08, confidence part of D3: ordering only.** SECRET-03 allows Firm only after a structural validator passes and SECRET-04 caps prefix-only providers at Tentative, so the string context cannot change `confidence`.

Open for the user: the severity part of D3, then D4, D6 and the wording of `01-spec.md` (D2, D5, D7, D8, D9, D11). The design-text corrections (D12, D18, D20, D21) follow the code fixes.

## 2026-12-28: defects found outside this plan's scope (coordinator)

The README refresh found defects in other features. They are listed in `_work/tasks/readme-refresh/terminal.md`, "Open". The user's rule of 2026-12-19 says to fix confirmed defects, in a separate patch when they are outside the phase's files. They are fixed in separate work after this plan is delivered, so that this plan's final checks run once. They are listed at delivery as open. Checked by the coordinator so far: `stored_pass` has no caller in `src` (item 2). The others still need confirmation before a fix.

## 2026-12-28: result of the drift fixes (coordinator)

D1, D10, D13, D14, D15, D16 and D19 are fixed and applied (`_work/tasks/drift-fixes/`). Remaining work and limits:

- `src/secretscan/README.md` must name class fields, constant bracket keys and private members as targets that name a literal, and the wider random-run rule. Do it together with the design-text corrections.
- In `jstier2_ts` builds, `tokens[i] = "..."` no longer takes a name from `tokens`. It now matches the main script walk. The integration review must look at this narrowing.
- New Nit, not fixed: in `jstier2_ts` builds, a literal with a malformed `\u` or `\x` escape is read by the raw pass only, and `secret_literal_incomplete` is not set.

## 2026-12-28: severity by location, D3 (user)

- **Question asked:** "EvoCrawl already works this way, so I'd only correct the spec; no code would change. Is A OK?" A keeps two severity levels: a credential in the page and one in the site's own JavaScript file get the same severity, and one served only by third-party JavaScript files is one level lower.
- **User's answer:** "OK".
- **Effect:** SECRET-08's three-level severity order becomes these two levels. The code stays as it is. `01-spec.md` still needs the matching text.

## 2026-12-28: spec correction approved (user, decision spec-correction-1)

- **User's answer:** "approved !", to the question that named three behaviour differences and the wording updates.
- **Accepted by name:** findings carry CWE-798 only (D4); a body over 10 MB is refused whole (D8); a `scan` of a saved crawl reports its own scanning as unavailable and keeps the rows of what the crawl checked (D6).
- **Wording:** D2, D3, D5, D7, D9 and D11.
- `01-spec.md` now holds the approved text (SHA-256 c313fa44...). No code changes follow from it.

## 2026-12-28: drift report closed (coordinator)

Every divergence in `_work/drift-report.md` has its `Reconcile` answer. D12, D18, D20 and D21 are corrected in `02-design.md` to describe the built code. D17 and D22 stay as listed Nits. The coordinator wrote the answers into the report.

## 2026-12-28: new Nits from the integration security checks (coordinator)

Report: `_work/reviews/integration/security-checks.md`. Not fixed, listed at delivery under the fast-mode decision of 2026-12-24:

- security-1-1: on a partial surface, very long separator-only addresses can make the location check slow (estimated at seconds, not measured).
- security-1-2: a dropped random value joined to low-entropy text by `+` can still appear in a finding's address on a partial surface. This gap existed before the drift fixes.

## 2026-12-28: timing-based test in src/extract.rs (coordinator)

The full default suite failed once, only in `extract::tests::the_inputs_of_a_form_cost_no_more_for_being_deep` (843 ms against 119 ms, load average about 150). The test compares wall-clock times. It passed twice in LIB-UNIT of the same run, and this plan's last phase did not change `src/extract.rs`. The user's standing rule says to make such a test deterministic, so task `extract-test-steps` replaces the times with a count of steps. The final checks run again after it.

## 2026-12-29: fix contract for the integration Majors (coordinator)

The contract is section 4 of `_work/reviews/integration/triage-1.md`. It replaces `fix-plan-draft.md`.

- **Resume:** the checkpoint stores three flags and the first-party list, never a credential. When an earlier run found a credential, or its secret scan was partial or not recorded, the resumed report withholds its page addresses. The record settles this: the design forbids writing raw values, and the spec's "zero additional egress" rules out fetching the earlier pages again. Tell the user this effect at delivery.
- **Encoded bodies:** decoding is not added, because BUILD-39 allows no new crate. Such a body is marked as not scanned.
