# Phase 82 — VERIFICATION

Independent QA gate (verifier ≠ build agent). Every claim below is grounded in a real command
run at HEAD `c1e2d75` (P81 commit) with the uncommitted P82 edits on disk (`TMPDIR` on disk at
`/var/tmp/evocrawl_qa82`). The build agent's self-reported `passed` was NOT trusted — all gates
were re-run and all cited source was re-read.

## Gate runs (re-executed by QA)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean (exit 0) |
| default tests | `cargo test` | ✅ **375 passed / 0 failed** (QA-summed across all bins, awk over `test result:` lines) |
| race build | `cargo build --features race` | ✅ clean (1 pre-existing `unused_mut` warn) |
| race tests | `cargo test --features race` | ✅ **517 passed / 0 failed** (QA-summed) |
| duplicate-resource + balance (race,proto) | `cargo test --features race,proto --test race_duplicate_resource` | ✅ **6/6** (4 race + 2 proto balance) |
| nm cfg-coverage + byte-proofs | `cargo test --test race_cfg_coverage` | ✅ **4/4** |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ **9/9** (controls dead, not FP) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ **4 FAILED** (exit 101): `race_burst_body_no_direct_egress` + `review03…` + `evo…` + `protocol…` |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (re-derived, MATCH) |
| Cargo.lock diff vs HEAD | `git diff HEAD -- Cargo.lock` | ✅ **0 lines** → zero new crates |
| clippy | `cargo clippy --features race` | ✅ **0 new** — the only 2 warnings are at `src/detect/inject/budget.rs:56:13` + `src/detect/sarif.rs:171:12` (both pre-existing; neither a race/P82 file) |

## Per-criterion verdict

### SC1 — RACE-04 duplicate-resource Firm + unique-per-request control does NOT fire — ✅ PASS

`src/detect/race/duplicate_resource.rs` `RaceDuplicateResourceDetector` (`name()` =
`"race-duplicate-resource"`, CWE-362) is a REAL uniqueness oracle — no stub/TODO/`unimplemented!`/
`todo!`/`panic!` anywhere under `src/detect/race/` (the sole `placeholder` hit is the `REDACTED`
string doc, not a stub).

- **Rides the P80 chokepoint, no second egress.** `run()` issues every send through
  `harness.race_burst(...)` → the private `inject_as_gated` 7-gate chain. No `reqwest::Client` /
  `TcpStream` / `.connect(` / `.send(` token appears in the file (verified by SEC-16 body-scan +
  race/** path-scan firing under test-bypass, and by read).
- **Pipeline mirrors P81's proven wiring** (read lines 297–387): connection **warming** (`k`-wide,
  reserved-budget metered, PRECEDING the burst) → **spaced baseline** (`k` sequential width-1
  creates → collect the fresh id each yields) → **N burst rounds** (`k` CONCURRENT creates →
  collect per-round ids AND accepted count from the SAME burst) → the **pure** `duplicate_verdict`.
  Firm ⇒ `Finding{High, Firm, cwe:Some(362)}`; Tentative ⇒ Medium; NotObserved ⇒ no finding.
  Response bodies REDACTED (`redact_evidence`) before entering evidence.
- **Genuine POST, not a downgraded GET.** `phase_candidate` emits `Locus::FormField{field:"resource"}`
  (`build_request` maps FormField → `.post().form()`, verified in P81) — the create token rides a
  real state-changing POST body.
- **Pure verdict is honest** (`contract.rs` `duplicate_verdict`, read lines 113–132): baseline MUST
  be collision-free (else `NotObserved` — inherently non-unique ≠ race); Firm iff a duplicate recurs
  in `≥ min_rounds.max(2)` rounds (≥2 floor); one round ⇒ Tentative; else NotObserved. Deterministic
  over the recorded id vectors — no wall-clock.
- **Deterministic net-free fixture (no `Instant`).** `tests/race_duplicate_resource.rs`
  `spawn_create` is an in-process two-phase **logical** rendezvous: each request ARRIVES + parks
  until `w` (`_evo_rv` cohort width) peers arrive, CHECKs the id counter, parks until all `w` check,
  then USEs. `unique=false` ⇒ non-atomic check-then-use ⇒ all `w` return the SAME stale id (DUPLICATE
  / CWE-362); `unique=true` ⇒ atomic `fetch_add` ⇒ distinct ids (the firing negative control). The
  spaced baseline issues width-1 (a cohort of 1 releases immediately). Release conditions are LOGICAL
  counts (`AtomicUsize` + `watch`), never wall-clock.
- **Discriminating controls asserted (4/4 under `race`):** `firm_on_duplicate_ids_rendezvous` (Firm,
  cwe 362, cov Supported); `unique_per_request_does_not_fire` (atomic-id control ⇒ NO finding,
  cov `NotObserved` ≠ clean); `destructive_blocked_without_allow_destructive` (PolicyBlocked, empty
  findings, no request leaves).

Evidence: `race_duplicate_resource` 4/4 under `--features race`; race-lib unit + contract dup unit
folded into the 517 total.

### SC2 — RACE-04 Declared-only balance-TOCTOU Tentative + anti-inference guard — ✅ PASS

The balance leg emits a **Tentative** CWE-362 finding **only** on a Declared over-draw, and is
**never emitted without a Declared source** — verified TRUE in **both** compositions:

- **`matching_balance`** (read lines 194–201) returns the declared ceiling ONLY if a captured
  `BalanceDecl` matches the endpoint; `balance_decls` is populated ONLY in the `candidates()`
  `#[cfg(feature="proto")]` block (lines 228–256), and that block captures ONLY
  `InvariantSource::Declared` numeric-bounds records with a `max` (SpecDerived / inferred sources are
  explicitly skipped, line 233). So over-draw alone is NEVER inferred into a balance claim.
- **Under `race` alone** the reading block is `#[cfg]`-elided ⇒ `balance_decls` is always empty ⇒
  `matching_balance` always `None` ⇒ no balance emission ever. Test
  `over_draw_without_declared_invariant_emits_no_balance_finding` (runs under bare `race`) asserts a
  burst that DOES over-run produces the Firm duplicate-id finding but NO `declared-balance` finding.
- **Under `race,proto`** the leg compiles and is exercised:
  - `balance_toctou_tentative_with_declared_invariant`: a unique-id endpoint (no dup-fire) + a
    Declared `max=1` numeric-bounds invariant (allowed=1) + a `k=3` burst all-accepted ⇒ exactly
    **one** Tentative CWE-362 `declared-balance` finding, and **no** Firm finding. Proves the leg is
    real + reachable (NOT dead code) and emits Tentative only on a Declared over-draw.
  - `balance_leg_not_emitted_without_declared_invariant` (the **strong** guard): the leg is COMPILED
    but the `--invariants` carrier is EMPTY ⇒ NO balance finding and `findings.is_empty()`.

Evidence: `race_duplicate_resource` 6/6 under `--features race,proto` (the 2 extra are the balance
positive + strong empty-carrier guard).

## Proto-gating decision — explicit judgment: **forced-and-honest**

**The decision to gate the balance leg reading behind `#[cfg(feature="proto")]` is GENUINELY FORCED
by the existing code structure + locked constraints, not an avoidable shortcut.** Evidence:

1. **The carrier field literally does not exist without `proto`.** `AttackSurface.declared_invariants`
   is `#[cfg(feature="proto")]`-gated (`src/report.rs:326, 425–426`). Under bare `--features race`
   (`race = ["inject"]`, `inject = []`, verified `Cargo.toml:179,243`) the field is absent from the
   struct — any code touching `surface.declared_invariants` cannot compile. The `#[cfg(feature=
   "proto")]` on the reading is therefore a type-level necessity, not a preference.
2. **`proto` is the correct MINIMAL gate — identical to the shipped v11 precedent.** All four shipped
   v11 bizlogic detectors read the SAME carrier inside `#[cfg(feature="proto")]`
   (`numeric_bounds.rs:92`, `non_negative.rs:126`, `enum_role.rs:118`, `cross_field.rs:570`). The
   P82 balance leg reuses that exact pattern. Gating on `bizlogic` instead would be *over*-gating.
3. **Delivering balance under bare `race` would break a higher-priority locked invariant.** It would
   require either (a) un-gating `declared_invariants` to always-compiled — which adds a field to the
   DEFAULT `AttackSurface` and breaks byte-unchanged-default (locked constraint 1), or (b) a NEW
   parallel balance flag/carrier — explicitly forbidden ("reusing v11 `--invariants` … NO parallel
   flag"; REQUIREMENTS RACE-04 + the OUT list). Both are prohibited.
4. **`race,proto` is a legitimately documented composition** (ROADMAP P83 SC2 / BUILD-27 name exactly
   `race` and `race,proto` for the banned-dep gate).
5. **Anti-inference is airtight at source.** `parse_declarations` STAMPS `source: Declared` at the
   parser boundary (`bizlogic/invariants.rs:137`; its test proves a user claiming `SpecDerived` is
   still stamped `Declared`), and the balance leg reads ONLY `Declared` records — so an inferred /
   spec-derived value can never drive a balance emission.

**Honest nuance recorded (NOT a P82 gap):** the `--invariants` CLI flag and `parse_declarations` are
`bizlogic`-gated (`cli.rs:360`, `main.rs:507`; `bizlogic ⊇ proto`, `Cargo.toml:213`). So under the
exact `race,proto` build the balance-leg CODE compiles and reads the carrier, but there is no CLI path
to POPULATE it — end-to-end operator reachability via `--invariants` needs `race,bizlogic`. The
`race,proto` tests correctly exercise the detector by constructing the Declared surface directly,
which validates the SC2 *detector contract* (emit Tentative iff a Declared record is present; never
otherwise). The population pipe (`--invariants` → `parse_declarations` → `declared_invariants`) is
v11-shipped and unchanged, and the leg is agnostic to how the carrier is filled. The SUMMARY is honest
about this ("the full `--invariants` CLI flag lives under `bizlogic (⊇ proto)`"), so the phase does
**not** overclaim SC2. This composition/operator-story detail belongs to P83 (OUT-17 output + docs)
and should be stated plainly there.

## Byte-unchanged default (BUILD-27, re-verified independently)

- **nm cfg-coverage** (`tests/race_cfg_coverage.rs`, UNGATED, 4/4): `RACE_MARKERS` now includes
  `RaceDuplicateResourceDetector` (line 31) alongside the P80/P81 markers. The gate proves the
  `--features race` rlib carries ALL 7 markers (non-vacuous) while the DEFAULT rlib carries NONE;
  `ALWAYS_COMPILED_EDITED` (mod/harness/main.rs) source-diff guard strips every
  `#[cfg(feature="race")]` region and proves nothing else changed.
- **cargo-tree sha** re-derived == `a7753795…c6f34` (MATCH).
- **Cargo.lock diff vs HEAD is empty** (0 lines) → zero new crates.
- **default `cargo test` 375** unchanged vs P81 → no race logic in the default build.

## Send-monopoly (SEC-16, fires under test-bypass)

`cargo test --features race,test-bypass --test sec_regression` → **4 FAILED** (exit 101):
`race_burst_body_no_direct_egress`, `review03_send_monopoly…`, `evo_send_monopoly…`,
`protocol_send_monopoly…`. review03's required-files tripwire (`tests/sec_regression.rs:320–329`)
explicitly lists `race/duplicate_resource.rs` (+ the P80/P81 race files), proving the recursive
path-aware scan genuinely covers the NEW file. Green (dead controls) under `--features race` (9/9).

## Reserved-detector honesty (P70→P71 precedent check)

`src/detect/race/reserved.rs`: `RESERVED_RACE_FAMILIES = &[]` — BOTH v14 families are now real
oracles (`race-limit-overrun` → `RaceLimitOverrunDetector`, `race-duplicate-resource` →
`RaceDuplicateResourceDetector`); `reserved_detectors()` yields an empty vec. `main.rs:1021–1035`
registers both real detectors under `#[cfg(feature="race")]` then iterates the (empty)
`reserved_detectors()`. This is the honest, complete P70→P71 progression (no family left as a no-op
`Unavailable` because none remain), NOT a hidden regression — the `RaceDetector` honest-`Unavailable`
primitive is retained for any FUTURE reserved family. No stubs/TODOs.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| RACE-04 | ✅ pass | `race-duplicate-resource` firing oracle: warm → spaced baseline → N burst → pure `duplicate_verdict`; Firm on reproducible DUPLICATE ids from a deterministic two-phase logical rendezvous; unique-per-request (atomic-id) control does NOT fire (NotObserved); PolicyBlocked without `--allow-destructive`. Declared-only balance leg emits Tentative on a Declared over-draw, never without a Declared source (anti-inference proven under `race` AND `race,proto`; SpecDerived skipped at source). 4/4 (race) + 6/6 (race,proto). |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; race off-by-default; zero new crates | ✅ | cargo-tree sha `a7753795…` re-derived; Cargo.lock diff empty; nm 2/2 (incl. `RaceDuplicateResourceDetector`); source-diff guard (mod/harness/main); default 375 unchanged |
| ONE gated egress; no new `reqwest::Client`/`TcpStream`; send-monopoly fires under test-bypass | ✅ | detector rides `race_burst`→`inject_as_gated` only; body-scan + review03 race/** scan (lists `duplicate_resource.rs`) FIRE under test-bypass (4 failed, exit 101) |
| Black-box; destructive opt-in (PolicyBlocked without `--allow-destructive`) | ✅ | `destructive_blocked_without_allow_destructive`: PolicyBlocked, empty findings, no request leaves |
| Firm needs reproducible ≥2-of-N uniqueness violation (deterministic logical rendezvous); discriminating control | ✅ | `duplicate_verdict` min_rounds floor 2 + baseline-collision-free required; unique-per-request (atomic-CAS) ⇒ NO fire; logical arrive/check counts, no `Instant` |
| Anti-inference — balance emitted only behind a Declared source, in BOTH compositions | ✅ | `race`: reading `#[cfg]`-elided ⇒ never emits (`over_draw_without_declared_invariant…`); `race,proto`: empty carrier ⇒ silent (`balance_leg_not_emitted…`), Declared over-draw ⇒ Tentative (`balance_toctou_tentative…`); SpecDerived skipped at source (line 233) |
| Coverage lattice reuse (no new status) | ✅ | `family_coverage` → Supported/PolicyBlocked/Degraded/NotObserved/Unavailable/Unassessed; no family reserved after P82 |
| clippy zero-new | ✅ | 2 warnings, both pre-existing (`inject/budget.rs:56`, `sarif.rs:171`), neither a P82 file |

## gate_result

```yaml
gate_result:
  phase: 82
  verdict: passed
  criteria:
    SC1_RACE04_duplicate_resource_firm_and_unique_control: pass
    SC2_RACE04_declared_only_balance_toctou_tentative_anti_inference: pass
  requirements_status:
    RACE-04: pass
  proto_gating_judgment: forced-and-honest
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_spine: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status: pass
    anti_inference_balance_declared_only: pass
  evidence:
    default_tests: 375              # QA-summed, 0 failed, unchanged vs P81
    race_tests: 517                 # QA-summed, 0 failed
    race_duplicate_resource_race: "4/4"        # cargo test --features race
    race_duplicate_resource_race_proto: "6/6"  # cargo test --features race,proto (+2 balance)
    race_cfg_coverage: "4/4"        # nm 2/2 incl RaceDuplicateResourceDetector + cargo-tree sha + source-diff guard (mod/harness/main)
    sec_regression_green: "9/9 (--features race)"
    sec_regression_fires: "4 FAILED under race,test-bypass (race_burst_body + review03 lists race/duplicate_resource.rs + evo + protocol)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty  # zero new crates
    clippy_new: 0                   # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    reserved_race_families: "[] (both v14 oracles real — honest, not a regression)"
    determinism: two-phase-logical-rendezvous  # AtomicUsize+watch, no wall-clock; pure duplicate_verdict byte-identical
  block_triggered: false
  independent_verifier: Phase82Verifier
  notes: >
    Independent QA re-ran every gate (did NOT trust the build agent's self-report). Default 375 /
    race 517 / 0 fail confirmed by awk-summing real cargo output; race,proto duplicate_resource 6/6.
    Byte-unchanged proven three ways: cargo-tree sha256 re-derived == a7753795…, Cargo.lock diff
    empty, nm cfg-coverage 2/2 (now including RaceDuplicateResourceDetector) + source-diff guard.
    The race-duplicate-resource oracle rides Harness::race_burst (warm -> spaced baseline -> N burst
    -> pure duplicate_verdict); Firm on reproducible DUPLICATE ids from a deterministic two-phase
    logical rendezvous create fixture (no wall-clock); a unique-per-request atomic-id endpoint does
    NOT fire (NotObserved != clean). PROTO-GATING JUDGMENT = forced-and-honest: declared_invariants
    is proto-gated at the type level (byte-unchanged default forbids un-gating it), RACE-04 mandates
    reusing the v11 --invariants carrier and forbids a parallel flag, and the #[cfg(feature="proto")]
    reading is the identical pattern all four shipped v11 detectors use — so the balance leg could
    NOT have been delivered under bare race without breaking a higher-priority locked invariant.
    Anti-inference holds in BOTH compositions (dormant under race; empty-carrier silent + Declared
    over-draw -> Tentative under race,proto; SpecDerived skipped at source; parse_declarations stamps
    Declared at the parser boundary). Honest nuance (not a gap, belongs to P83 docs): CLI population
    of the carrier needs race,bizlogic (--invariants is bizlogic-gated); the race,proto tests exercise
    the detector via a constructed Declared surface, correctly validating the SC2 detector contract.
    RESERVED_RACE_FAMILIES now empty (both real oracles) — honest P70->P71 progression, not a
    regression. No stubs/TODOs under src/detect/race/. clippy 0 new (2 pre-existing). NO GAPS.
```
