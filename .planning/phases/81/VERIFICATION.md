# Phase 81 — VERIFICATION

Independent QA gate (verifier ≠ build agent). Every claim below is grounded in a real command
run at HEAD `70c4f8f` with the uncommitted P81 edits on disk (`TMPDIR` on disk). The build
agent's self-reported `passed` was NOT trusted — all gates were re-run and all cited source
was re-read.

## Gate runs (re-executed by QA)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean (exit 0) |
| default tests | `cargo test` | ✅ **375 passed / 0 failed** (QA-summed across all bins, 0 ignored) |
| race build | `cargo build --features race` | ✅ clean (1 pre-existing warn: `inject/budget.rs:56`) |
| race tests | `cargo test --features race` | ✅ **502 passed / 0 failed** (QA-summed) |
| race_limit_overrun oracle | `cargo test --features race --test race_limit_overrun` | ✅ **9/9** |
| nm cfg-coverage + byte-proofs | `cargo test --test race_cfg_coverage` | ✅ **4/4** |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ **9/9** (controls dead, not FP) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ **4 FAILED** (race_burst_body + review03 + evo + protocol) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (re-derived, MATCH) |
| Cargo.lock diff vs HEAD | `git diff HEAD -- Cargo.lock` | ✅ **empty (0 lines)** → zero new crates |
| clippy | `cargo clippy --features race` | ✅ **0 new** (2 pre-existing: `inject/budget.rs:56`, `sarif.rs:171`) |

## Per-criterion verdict

### SC1 — RACE-03 limit-overrun Firm + discriminating controls — ✅ PASS

`src/detect/race/limit_overrun.rs` `RaceLimitOverrunDetector` (name `"race-limit-overrun"`, CWE-367)
is a REAL differential oracle — no stub/TODO/unimplemented anywhere under `src/detect/race/`.

- **Rides the P80 chokepoint, no second egress.** `run()` issues every send through
  `harness.race_burst(...)` → the private `inject_as_gated` 7-gate chain. No `reqwest::Client` /
  `TcpStream` / `.connect(` / `.send(` token appears in the file (SEC-16 body-scan + race/** path
  scan confirm — see test-bypass fire below).
- **Pipeline** (verified lines 248–299): connection **warming** (`warm=2` GETs, reserved-budget
  metered, PRECEDING the burst) → **spaced baseline** (`k` sequential width-1 sends → the enforced
  `limit`) → **N burst rounds** (`k` concurrent sends over a fresh coupon each) → the **pure**
  `RaceContract{margin, min_rounds:2}.verdict`. Firm ⇒ `Finding{High, Firm, cwe:Some(367)}`;
  Tentative ⇒ Medium; NotObserved ⇒ no finding.
- **FormField is a genuine state-changing POST (load-bearing decision — VERIFIED against code).**
  `phase_candidate` / `candidates()` emit `Locus::FormField{field:"coupon"}`. In
  `harness.rs::build_request`, `Locus::QueryParam` → `identity.client.get(url)` (a GET, line 1326)
  whereas `Locus::FormField` → `identity.client.post(url).form(pairs)` (a genuine POST body,
  line 1362). The build agent's reasoning is SOUND: a query-param coupon would be sent as GET and
  never exercise the destructive/state-changing path; FormField produces a real POST on the wire.
- **Deterministic net-free fixture (no wall-clock).** `tests/race_limit_overrun.rs`
  `spawn_redeem_once` is an in-process `127.0.0.1:0` two-phase **logical** rendezvous: ARRIVE parks
  until `w` peers arrive (`AtomicUsize` + `watch`), CHECK reads the stale `redeemed`, CHECKED parks
  until all `w` read, then USE. Unlocked = non-atomic check-then-use on the stale `seen` ⇒ TOCTOU
  over-run; locked = atomic CAS ⇒ exactly 1. Release conditions are logical counts, never `Instant`.
- **Discriminating controls asserted:** `firm_on_reproducible_over_limit_rendezvous` (Firm, cwe 367,
  Supported); `locked_endpoint_does_not_fire` (atomic-CAS control ⇒ NO finding, `NotObserved` ≠
  clean); `spaced_control_reproduces_baseline_on_same_fixture` (width-1 spaced ⇒ exactly `LIMIT=1`;
  width-K burst ⇒ over-run `=k` — SAME fixture instance).

Evidence: race_limit_overrun 9/9.

### SC2 — RACE-06 destructive gate + `--race-*` knobs + rate-limit Degraded + warming — ✅ PASS

- **Knobs** (`src/detect/race/knobs.rs` + `src/cli.rs:664–674` + `src/main.rs:774–777, 1015–1025`):
  `RaceKnobs::clamped` caps `k` at 30, floors `rounds` at 2, floors `margin` at 1 (defaults 8/3/1,
  warm fixed 2). `--race-k`/`--race-rounds`/`--race-margin` are race-gated CLI args, destructured
  race-gated and fed to the detector; identities = owner + IDOR-second + userC (FORK 2 Option A),
  all `#[cfg(feature="race")]`-gated.
- **Destructive gate:** `run()` line 238 — without `allow_destructive` → coverage `PolicyBlocked`
  and NO burst leaves (`destructive_post_blocked_without_allow_destructive` asserts empty findings +
  `PolicyBlocked`). Never a false clean.
- **Rate-limit + MI-1 no-stall (+ MI-4):** `rate_limit_degraded_and_no_stall` runs under a live
  `HostRateLimiter(200)`, asserts `Degraded`, completes under a 30 s timeout (no outer-loop stall),
  AND asserts `harness.config.budget` (the SHARED detect budget) is byte-for-byte untouched
  (`detect_budget_before == after`) — only the reserved race budget metered.
- **Warming precedes burst:** `connection_warming_precedes_burst` snapshots `warm_at_first_post ≥ 2`.
- **Single identity ⇒ Degraded:** `single_identity_reports_degraded` (empty identity slice) asserts
  `Degraded` with a note citing the shared-identity proxy.

Evidence: race_limit_overrun 9/9 (incl. `knob_clamps`).

### SC3 — SEC-16 redaction FIRING test — ✅ PASS

`src/detect/race/redact.rs` `redact_evidence` scrubs (case-insensitive) `Set-Cookie` values,
sensitive `key=value`/`"key":"value"` (session/token/csrf/auth/password/secret/api-key/cookie),
`Bearer <tok>`, and email-shaped PII → `REDACTED`; bounded ≤200 chars. Applied to the sample
response body before it enters `Finding.evidence` (`run()` line 319–322).

`redaction_firing_test`: the fixture accept-body plants `Set-Cookie":"session=S3cr3tSess10nV4lue`
+ `"user":"alice@example.com"`. The emitted Firm finding's `evidence` (1) does NOT contain the raw
secret, (2) does NOT contain the email, (3) DOES contain `REDACTED`. This is a genuine FIRING test
(secret is redacted, not merely absent-because-ignored) — the body is <200 chars so the secret is
reached and scrubbed, not truncated away.

Evidence: race_limit_overrun 9/9 (`redaction_firing_test ... ok`).

## Byte-unchanged default (BUILD-27, re-verified independently)

- **nm cfg-coverage** (`tests/race_cfg_coverage.rs`, UNGATED, 4/4): `RACE_MARKERS` now includes
  `RaceLimitOverrunDetector` (line 30) alongside the P80 markers — the negative-control test proves
  the `--features race` rlib carries ALL 6 markers (non-vacuous), while the default rlib carries
  NONE. `ALWAYS_COMPILED_EDITED` extended with `src/cli.rs` (line 45); the source-diff guard strips
  every `#[cfg(feature="race")]` region from mod/harness/main/cli and proves nothing else changed.
- **cargo-tree sha** re-derived == `a7753795…c6f34` (MATCH).
- **Cargo.lock diff vs HEAD is empty** (0 lines) → zero new crates.
- **default `cargo test` 375** unchanged vs P80 → no race logic in the default build.

## Send-monopoly (SEC-16, fires under test-bypass)

`cargo test --features race,test-bypass --test sec_regression` → **4 FAILED** (exit 101):
`race_burst_body_no_direct_egress`, `review03_send_monopoly…`, `evo_send_monopoly…`,
`protocol_send_monopoly…`. review03's required-files tripwire (`tests/sec_regression.rs:320–328`)
explicitly lists `race/knobs.rs`, `race/limit_overrun.rs`, `race/redact.rs` (+ P80 files), proving
the recursive path-aware scan genuinely covers the NEW race files. Green (dead controls) under
`--features race` (9/9).

## Reserved-detector honesty (P70→P71 precedent check)

`src/detect/race/reserved.rs`: `RESERVED_RACE_FAMILIES = ["race-duplicate-resource"]` — the
limit-overrun name was correctly dropped (now a REAL oracle), leaving only `race-duplicate-resource`
(CWE-362, P82) as the honest-`Unavailable` reserved detector. This is the legitimate P70→P71
multistep progression, NOT a fake pass: the family stays `--scan`-selectable and renders
`Unavailable`, never a silent clean. No `TODO`/`unimplemented!`/`todo!`/`placeholder`/`FIXME`
anywhere under `src/detect/race/`.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| RACE-03 | ✅ pass | `race-limit-overrun` firing oracle: warm→spaced-baseline→N-burst→pure verdict; Firm on reproducible over-limit; locked-CAS control no-fire (NotObserved); spaced width-1 == baseline on the same fixture; FormField = real POST (build_request verified). 9/9. |
| RACE-06 | ✅ pass | `--race-k` cap 30 / `--race-rounds` floor 2 / `--race-margin` floor 1; PolicyBlocked without `--allow-destructive`; `--rate-limit` ⇒ Degraded + MI-1 no-stall + MI-4 shared-budget-untouched; warming precedes burst; single identity ⇒ Degraded. 9/9. |
| SEC-16 | ✅ pass (redaction leg) | `redact_evidence` scrubs Set-Cookie/token/Bearer/PII; firing test asserts planted secret + email redacted, `REDACTED` present. Body-scan + race/** path-scan (P80) fire under test-bypass. Final at P83. |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; race off-by-default; zero new crates | ✅ | cargo-tree sha `a7753795…` re-derived; Cargo.lock diff empty; nm 2/2 (incl. RaceLimitOverrunDetector); source-diff guard (mod/harness/main/cli); default 375 unchanged |
| ONE gated egress; no new reqwest::Client/TcpStream; send-monopoly fires under test-bypass | ✅ | detector rides `race_burst`→`inject_as_gated` only; body-scan + review03 race/** scan (lists knobs/limit_overrun/redact) FIRE under test-bypass (4 failed) |
| No burst without `--allow-destructive` (PolicyBlocked); knob clamps | ✅ | `destructive_post_blocked…` PolicyBlocked; `knob_clamps` k=30/rounds=2/margin=1 |
| `--rate-limit` ⇒ Degraded + MI-1 no-stall (shared detect budget untouched) | ✅ | `rate_limit_degraded_and_no_stall`: Degraded + 30 s timeout ok + `budget_before == after` |
| Firm on reproducible over-limit (deterministic logical rendezvous, no wall-clock); locked control no-fire; spaced==baseline | ✅ | logical arrive/check counts (AtomicUsize+watch, no Instant); locked-CAS ⇒ NotObserved; width-1 spaced == LIMIT vs width-K over-run, same fixture |
| Redaction FIRING (planted secret/cookie/PII redacted in diff) | ✅ | `redaction_firing_test`: raw secret + email absent, `REDACTED` present |

## gate_result

```yaml
gate_result:
  phase: 81
  verdict: passed
  criteria:
    SC1_RACE03_limit_overrun_firm_and_discriminating_control: pass
    SC2_RACE06_destructive_gate_knobs_rate_limit_warming: pass
    SC3_SEC16_redaction_firing_test: pass
  requirements_status:
    RACE-03: pass
    RACE-06: pass
    SEC-16: pass    # redaction leg (P81); body-scan + path-scan (P80); final at P83
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_spine: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status: pass
  evidence:
    default_tests: 375              # QA-summed, 0 failed, unchanged vs P80
    race_tests: 502                 # QA-summed, 0 failed
    race_limit_overrun_tests: "9/9"
    race_cfg_coverage: "4/4"        # nm 2/2 incl RaceLimitOverrunDetector + cargo-tree sha + source-diff guard (mod/harness/main/cli)
    sec_regression_green: "9/9 (--features race)"
    sec_regression_fires: "4 FAILED under race,test-bypass (race_burst_body + review03 lists race/{knobs,limit_overrun,redact}.rs + evo + protocol)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty  # zero new crates
    clippy_new: 0                   # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    formfield_is_post: verified     # build_request: QueryParam->.get(), FormField->.post().form()
    determinism: two-phase-logical-rendezvous  # AtomicUsize+watch, no wall-clock
  block_triggered: false
  independent_verifier: Phase81Verifier
  notes: >
    Independent QA re-ran every gate (did NOT trust the build agent's self-report). Default 375 /
    race 502 / 0 fail confirmed by summing real cargo output. Byte-unchanged proven three ways:
    cargo-tree sha256 re-derived == a7753795…, Cargo.lock diff empty (zero new crates), nm
    cfg-coverage 2/2 (now including the new RaceLimitOverrunDetector marker) + source-diff guard
    over mod/harness/main/cli. The race-limit-overrun oracle rides the P80 Harness::race_burst
    (K concurrent sends through the single inject_as_gated chokepoint, reserved-budget metered) —
    warm -> spaced baseline -> N burst rounds -> pure RaceContract::verdict. Firm on a reproducible
    accepted_count > limit against a deterministic two-phase-logical rendezvous redeem-once fixture
    (no wall-clock); a locked (atomic-CAS) endpoint does NOT fire (NotObserved != clean); the
    spaced-out width-1 control reproduces the baseline on the SAME fixture instance. The redeem uses
    Locus::FormField — VERIFIED against harness.rs build_request that FormField emits .post().form()
    (a real state-changing POST) while QueryParam emits .get() (would downgrade to GET) — the build
    agent's reasoning is sound. RACE-06: --race-k cap 30 / --race-rounds floor 2 / --race-margin
    floor 1; no burst without --allow-destructive (PolicyBlocked); non-trivial --rate-limit ⇒
    Degraded + burst does not stall the outer loop (MI-1) with the shared detect budget untouched
    (MI-4); warming precedes burst; single identity ⇒ Degraded. SEC-16 redaction: redact_evidence
    scrubs Set-Cookie/token/Bearer/PII (firing test asserts a planted secret + email are REDACTED).
    race-duplicate-resource stays a legitimate honest-Unavailable RESERVED detector (P82), not a
    fake pass. No stubs/TODOs. clippy 0 new. NO GAPS.
```
