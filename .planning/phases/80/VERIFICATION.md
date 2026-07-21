# Phase 80 — VERIFICATION

Independent QA gate (verifier ≠ build agent). Every claim below is grounded in a real command
run at HEAD `d42f197` with the uncommitted P80 edits on disk. The build agent's self-reported
`passed` was NOT trusted — all gates were re-run and all cited source was re-read.

## Gate runs (re-executed by QA)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean (exit 0) |
| default tests | `cargo test` | ✅ **375 passed / 0 failed** (summed across all bins) |
| race tests | `cargo test --features race` | ✅ **479 passed / 0 failed** |
| race_burst substrate | `cargo test --features race --test race_burst` | ✅ **5/5** |
| race lib+cfg (via race run) | included in 479 | ✅ |
| nm cfg-coverage + byte-proofs | `cargo test --test race_cfg_coverage` | ✅ **4/4** |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ **9/9** (controls dead, not FP) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ **4 FAILED** (control fires) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| Cargo.lock diff vs HEAD | `git diff HEAD -- Cargo.lock` | ✅ **empty** → zero new crates |
| clippy | `cargo clippy --features race` | ✅ **0 new** (2 pre-existing: `inject/budget.rs:56`, `sarif.rs:171`) |

## Per-criterion verdict

### SC1 — Concurrency spike (rendezvous fixture, net-free, logical, deterministic) — ✅ PASS

`tests/race_burst.rs` `spawn_rendezvous(threshold)` is a **net-free in-process loopback TCP fixture**
(`127.0.0.1:0`, no external network). Each accepted connection increments an `AtomicUsize` arrival
counter and parks on a `tokio::sync::watch` release flag; the flag flips **only when
`n >= threshold`** — a **LOGICAL arrival count, never wall-clock** (confirmed by reading lines
35–80; the `Duration` values are timeout deadlock-guards, never asserted-on).

- `concurrent_burst_releases_rendezvous_and_passes`: `race_burst(k=4)` against `threshold=2` reaches
  ≥2 simultaneous arrivals → barrier releases → all 4 branches return `200 redeemed`. If reqwest
  serialized, the barrier never releases and the 15 s timeout would fire.
- `serialized_burst_deadlocks_rendezvous`: sequential `harness.inject` (one in flight) leaves only 1
  arrival ⇒ barrier never releases ⇒ 3 s timeout **ELAPSES = FAIL** (`assert!(outcome.is_err())`).
  This is the discriminating half — the fixture is concurrency-STRUCTURE sensitive.

Evidence: `race_burst` 5/5 (`concurrent_burst_releases_rendezvous_and_passes ... ok`,
`serialized_burst_deadlocks_rendezvous ... ok`). Net-free, deterministic (logical count).

### SC2 — `Harness::race_burst`: gated K sends, distinct auth, reserved budget — ✅ PASS

Read `src/detect/harness.rs:1227–1290`. `race_burst` (`#[cfg(feature="race")]`) issues K concurrent
sends by mapping `0..k` into futures each calling the EXISTING private `inject_as_gated(identity,
candidate, payload, true, Some(race_budget))`, driven by `futures::future::join_all` — **no new
`reqwest::Client`/`TcpStream`/`.connect(`/`.send(`**, the concurrent sibling of `replay_flow`.
Identities picked round-robin over the supplied slice (empty ⇒ `&self.identity`). Warming issues
`warm` non-destructive GET reads through the same gate, also metered on `race_budget`.

- `distinct_identity_round_robin`: k=4 over `[alpha,beta]` → labels `[alpha,beta,alpha,beta]`
  (distinct `auth_ctx`, MA-3); single identity → all `solo` + `race_burst_degraded(1,4,false)==true`.
- `burst_and_warming_meter_reserved_budget_not_detect`: after `race_burst(k=4, warm=2)` the shared
  `config.budget` is **UNTOUCHED**; the reserved `EnumBudget` is debited **exactly `4+2=6`**.
- `destructive_post_blocked_without_allow_destructive`: POST burst without `--allow-destructive` ⇒
  every branch `Err(MethodDenied)` (PolicyBlocked, MI-2), reserved budget intact (gate-2 precedes
  gate-4). Never a false clean.

Evidence: race_burst 5/5.

### SC3 — Pure `RaceContract::verdict → RaceVerdict` + RACE-05 candidate exclusion — ✅ PASS

Read `src/detect/race/contract.rs`. `RaceVerdict{Firm,Tentative,NotObserved}` is a **distinct enum**
(NOT `Confidence`; MI-5). `RaceContract::verdict(baseline, burst_rounds)` computes purely over
recorded `Outcome` vectors via `accepted_count` + `margin.max(1)`/`min_rounds.max(2)` floors —
**no `Instant`, no RNG, no wall-clock** (per-response `Instant` lives only on `RaceResponse`, never
fed here). Firm iff over-runs ≥ min_rounds (floor 2), Tentative on exactly one, else NotObserved.
7 unit tests incl. `verdict_is_byte_identical_under_fixed_vectors` (BUILD-28 spine, 64× stable) and
`not_observed_when_no_round_over_runs` (firing NotObserved control).

`src/detect/race/candidate.rs`: `is_race_candidate` returns `false` for SAFE methods
(GET/HEAD/OPTIONS/TRACE), `append_only`, and `distinct_record_keyed`; `true` only for plain
state-changing actions. `idempotent_get_yields_no_candidate` asserts a GET → no candidate. 4 tests.

Evidence: contract 7/7 + candidate 4/4 (part of race lib unit tests, all in the 479).

### SC4 — nm + source byte-proof + SEC-16 send-monopoly — ✅ PASS

`tests/race_cfg_coverage.rs` (UNGATED — runs on default `cargo test`), **4/4**:
- `default_rlib_has_no_race_only_symbols`: builds the default rlib in its own target-dir, asserts
  `run_scan` present (**non-vacuous**), and NONE of the 5 markers `[race_burst, RaceDetector,
  RaceContract, RaceFamilyPartition, RaceBudgets]` appear.
- `negative_control_race_rlib_contains_race_symbols`: the `--features race` rlib contains ALL 5
  markers — gate proven not vacuous.
- `cargo_tree_default_graph_byte_unchanged`: default `cargo tree -e no-dev` sha256 ==
  `a7753795…` (independently re-derived by QA — MATCH).
- `no_always_compiled_source_diff_under_race_cfg`: strips every `#[cfg(feature="race")]` region from
  `mod.rs`/`harness.rs`/`main.rs` — no race marker survives AND stripped text == `git show HEAD:`
  stripped.

Send-monopoly (`tests/sec_regression.rs`): under `--features race` the `race_burst_body_no_direct_egress`
body-scan (extracts the `race_burst` fn body, bans any HTTP-client token beyond delegating to
`inject_as_gated`, control-aware) and `review03` race/** path-scan are GREEN (9/9). Under
`--features race,test-bypass` they **FIRE**: `race_burst_body_no_direct_egress` FAILS on the in-body
`#[cfg(feature="test-bypass")]` `reqwest::Client::new()` (harness.rs:1243), and `review03` explicitly
lists `src/detect/race/mod.rs:57: let _client = reqwest::Client::new();` (the `_race_bypass_direct_send`
grandchild control) — proving the recursive scan genuinely covers `src/detect/race/**` path-aware.
4 controls fail (race_burst_body + review03 + evo + protocol).

## Reserved-detector honesty (P70→P71 precedent check)

`src/detect/race/reserved.rs` `RaceDetector` is a **structural mirror** of the established
`src/detect/multistep/reserved.rs` `ReservedMultistepDetector` (P70→P71): identical `{name, cwe}`
shape, empty `candidates()`, never-invoked `run()`, and `family_coverage()` →
`honest_status(true,false,false,false)` = `CapabilityStatus::Unavailable` with a `debug_assert`.
Registered in `main.rs:996–1001` under `#[cfg(feature="race")]` alongside authvuln/bizlogic/multistep
reserved registrations. It renders **honestly** as `"unavailable"` (serde) — asserted `!= "not_present"`
by `reserved_family_reports_unavailable_never_clean`. This is the legitimate reserved-detector pattern,
**NOT a fake pass**: the family is `--scan`-selectable and reports Unavailable, never a silent clean.
`RACE_FAMILY_CWES` = 367 (limit-overrun) / 362 (duplicate-resource); `cwe_never_840` asserts never 840.
No `TODO`/`unimplemented!`/`todo!`/`placeholder` anywhere under `src/detect/race/`.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| RACE-01 | ✅ pass | `race_burst` K gated sends via join_all + reserved budget + round-robin distinct identities; rendezvous concurrency + serialized-deadlock proofs (5/5) |
| RACE-02 | ✅ pass | pure `RaceContract::verdict → RaceVerdict` distinct enum, deterministic, firing NotObserved control (7/7) |
| RACE-05 | ✅ pass | `is_race_candidate` excludes safe/append-only/distinct-record; idempotent GET no candidate (4/4) |
| SEC-16 | ✅ pass (spine) | body-scan + race/** path-scan green on race, FIRE under test-bypass. Redaction leg is P81, final is P83 |
| BUILD-27 | ✅ pass (nm+source leg) | nm 2/2 + source-diff guard + cargo-tree sha + Cargo.lock empty (zero new crates). banned-dep-gate.sh leg is P83 |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; race off-by-default; zero new crates | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; source-diff guard; default 375 |
| ONE gated send chokepoint; no second egress in detect | ✅ | race_burst routes only through `inject_as_gated`; body-scan + race/** scan FIRE under test-bypass |
| Pure `RaceContract::verdict` deterministic (no wall-clock) | ✅ | verdict over Outcome vectors + floors, byte-identical 64×; Instant only on RaceResponse |
| Real oracle + firing negative control per family | ✅ | rendezvous concurrent-pass vs serialized-deadlock; NotObserved control; nm neg-control |
| Honest capability lattice | ✅ | reserved RaceDetector → Unavailable (mirrors multistep); race_burst_degraded observable-only |
| Rendezvous concurrency spike (concurrent passes, serialized FAILs) | ✅ | `concurrent_burst_releases…` ok + `serialized_burst_deadlocks…` ok (logical count) |

## gate_result

```yaml
gate_result:
  phase: 80
  verdict: passed
  criteria:
    SC1_RACE01_rendezvous_concurrency_spike: pass
    SC2_RACE01_race_burst_distinct_auth_reserved_budget: pass
    SC3_RACE02_pure_verdict_and_RACE05_candidate_exclusion: pass
    SC4_BUILD27_nm_source_byteproof_and_SEC16_sendmonopoly: pass
  requirements_status:
    RACE-01: pass
    RACE-02: pass
    RACE-05: pass
    SEC-16: pass    # spine only (body-scan + race/** path-scan); redaction P81, final P83
    BUILD-27: pass  # nm + source byte-proof leg; banned-dep-gate.sh leg P83
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_spine: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status: pass
  evidence:
    default_tests: 375              # QA-summed, 0 failed
    race_tests: 479                 # QA-summed, 0 failed
    race_burst_substrate_tests: "5/5"
    race_cfg_coverage: "4/4"        # nm default-clean + nm neg-control + cargo-tree sha + source-diff guard
    sec_regression_green: "9/9 (--features race)"
    sec_regression_fires: "4 FAILED under race,test-bypass (race_burst_body + review03 lists src/detect/race/mod.rs:57 + evo + protocol)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty  # zero new crates
    clippy_new: 0                   # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    determinism: byte-identical     # RaceContract::verdict, 64x stable
  block_triggered: false
  independent_verifier: Phase80Verifier
  notes: >
    Independent QA re-ran every gate (did NOT trust the build agent's self-report). Default 375 / race
    479 / 0 fail confirmed by summing real cargo output. Byte-unchanged proven three ways: cargo-tree
    sha256 re-derived == a7753795…, Cargo.lock diff empty (zero new crates), nm cfg-coverage 2/2 +
    source-diff guard. race_burst routes K concurrent sends through the EXISTING inject_as_gated via
    join_all (no second egress; the body-scan FIRES under test-bypass on a planted reqwest::Client),
    metered by a reserved EnumBudget (detect budget untouched, debited exactly k+warm). The net-free
    rendezvous fixture proves genuine overlap by a logical arrival count (concurrent passes, serialized
    deadlocks to a timeout FAIL). RaceContract::verdict is a pure, deterministic distinct RaceVerdict
    enum. RACE-05 candidate exclusion drops idempotent/append-only/distinct-record endpoints. The
    reserved RaceDetector is the genuine P70→P71 multistep pattern (honest Unavailable, renders
    "unavailable" not "not_present"), not a fake pass. No stubs/TODOs. clippy 0 new. NO GAPS.
```
