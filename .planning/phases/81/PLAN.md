---
phase: 81
title: "Limit-overrun / TOCTOU oracle (CWE-367) — implementation plan (RACE-03 + RACE-06 + SEC-16 redaction leg)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 81 — PLAN

§-seated, grounded at HEAD `70c4f8f` (P80 committed). Every edit to an ALWAYS-COMPILED file
(`src/detect/mod.rs`, `src/detect/harness.rs`, `src/main.rs`, `src/cli.rs`) is
`#[cfg(feature="race")]`-gated so the default binary is byte-identical (nm cfg-coverage + source
guard + cargo-tree sha `a7753795…`). No new crates (`race = ["inject"]`).

## §A — new race-family source (all `race`-gated via `detect/mod.rs`'s gated `pub mod race`)

**§A1 — `src/detect/race/knobs.rs`.** `RaceKnobs{ k, rounds, margin, warm }` with pinned defaults
(k=8, rounds=3, margin=1, warm=2) + `RaceKnobs::clamped(k, rounds, margin)` applying the RACE-06
honesty clamps: `k = k.clamp(1, 30)` (hard cap 30), `rounds = rounds.max(2)` (floor 2),
`margin = margin.max(1)`. `#[cfg(test)]` clamp unit tests. nm marker: `RaceKnobs`.

**§A2 — `src/detect/race/redact.rs`.** `redact_evidence(body: &str) -> String` (SEC-16 / MA-5): scrub
a response-body snippet for the before/after diff — replace `Set-Cookie` values, sensitive
`name=value` cookies/params (session/sid/token/csrf/auth/password/secret/apikey/bearer), `Bearer
<tok>`, and email-shaped substrings with `REDACTED`; bound to ≤200 chars. `#[cfg(test)]` tests
(planted secret gone, `REDACTED` present, bound respected). Pure, net-free.

**§A3 — `src/detect/race/limit_overrun.rs`.** `RaceLimitOverrunDetector` (nm marker
`RaceLimitOverrunDetector`) implementing `Detector`:
- Fields: `identities: Vec<Arc<Identity>>`, `knobs: RaceKnobs`, `budgets: RaceBudgets`,
  `seen: Mutex<HashSet<String>>`, `obs: Mutex<Obs>`.
- `name()` = `"race-limit-overrun"`; CWE 367.
- `candidates(&surface)`: one candidate per non-excluded state-changing single-endpoint action —
  `surface.forms` (method ∈ {POST,PUT,PATCH,DELETE}) + (`#[cfg(feature="proto")]`) mutating
  `surface.rest_operations`, each filtered through `is_race_candidate(EndpointTraits::state_changing(method))`
  and templated-URL/dedup guarded. `Locus::QueryParam("coupon")`. Records `has_surface`.
- `run(&self, candidate, harness)`:
  1. dedup on `endpoint_template`; mark `probed`.
  2. `budget = budgets.burst_budget("race-limit-overrun")`; `rate_limited =
     harness.config.rate_limiter.enabled()`.
  3. **Warm** once: `race_burst(identities, warm_candidate, "", k=0, warm=knobs.warm, budget)` (pure
     warming pass, precedes the burst).
  4. **Baseline** (spaced): `knobs.k` sequential width-1 sends — loop `race_burst(identities,
     cand_w(1,"evorace-base"), "evorace-base", k=1, warm=0, budget)`, collect `Outcome{accepted =
     2xx}`. If EVERY baseline send is `Err(MethodDenied)` ⇒ `obs.policy_blocked=true`, return `[]`
     (PolicyBlocked). Other errors ⇒ neutral (return `[]`).
  5. **Burst rounds**: for r in 0..knobs.rounds: `race_burst(identities, cand_w(k,"evorace-b{r}"),
     "evorace-b{r}", k=knobs.k, warm=0, budget)`; collect Outcomes; keep a redacted sample body.
  6. `verdict = RaceContract{margin: knobs.margin, min_rounds: 2}.verdict(&baseline, &rounds)`.
  7. `Firm` ⇒ `obs.firm=true`, emit `Finding{kind, High, Firm, cwe:Some(367)}`; `Tentative` ⇒
     `obs.tentative=true`, emit `Finding{Medium, Tentative, cwe:Some(367)}`; `NotObserved` ⇒ `[]`.
     `evidence` = bounded before/after diff `baseline redeemed L/k; burst redeemed M/k … resp:
     <redact_evidence(sample)>`. `param="coupon"`. `request` = `ReproducibleRequest::build(...)`.
  8. `obs.degraded |= race_burst_degraded(max(identities.len(),1), knobs.k, rate_limited)`.
- `cand_w(w, coupon)` helper: clone candidate, set URL query `_evo_rv=w` (benign rendezvous cohort
  hint; real servers ignore it — the net-free fixture uses it for deterministic overlap), payload=coupon.
- `family_coverage()`: `honest_status(precondition_absent = !has_surface && !probed,
  destructive_off = policy_blocked, observational = degraded, fired_hit = firm||tentative)` → one
  `FamilyCoverage` row. Firm/Tentative ⇒ Supported; policy-blocked ⇒ PolicyBlocked; degraded ⇒
  Degraded; probed-no-signal ⇒ NotObserved; no candidate ⇒ Unavailable.

**§A4 — `src/detect/race/mod.rs`.** Add `pub mod {knobs, redact, limit_overrun};` +
`pub use {knobs::RaceKnobs, redact::redact_evidence, limit_overrun::RaceLimitOverrunDetector};`.

**§A5 — `src/detect/race/reserved.rs`.** `reserved_detectors()` no longer reserves
`race-limit-overrun` (now real). Add `RESERVED_RACE_FAMILIES: &[&str] = &["race-duplicate-resource"]`
and build reserved detectors from it (mirrors multistep P71). Update the reserved unit test to expect
only `race-duplicate-resource`; keep `RACE_FAMILY_CWES` (full) + the never-840 test.

## §B — CLI + registry wiring (`src/cli.rs`, `src/main.rs` — `#[cfg(feature="race")]`)

**§B1 — `src/cli.rs`.** In `Command::Scan`, add three race-gated single-line-item args (mirroring the
oast-gated fields): `#[cfg(feature="race")] #[arg(long="race-k", default_value="8")] race_k: usize`,
`race_rounds: usize` (default 3), `race_margin: usize` (default 1). Each field terminates with `,`
(the source-diff strip is extended to terminate single items on `,`).

**§B2 — `src/main.rs`.** Destructure the three fields race-gated in the `Scan` arm (mirror
`#[cfg(feature="oast")] oast_poll_rounds,`). In the existing `#[cfg(feature="race")]` registry block:
build `RaceKnobs::clamped(*race_k, *race_rounds, *race_margin)`; collect the available relational
identities into `Vec<Arc<Identity>>` (owner `identity` + any idor/userc identities already built);
register `RaceLimitOverrunDetector::new(knobs, identities)` BEFORE the reserved loop; then
`for d in race::reserved_detectors() { registry.register(d); }` (now only the duplicate-resource
reserved detector).

## §C — tests

**§C1 — `tests/race_limit_overrun.rs`** (NEW, `#![cfg(feature="race")]`) — the firing oracle suite,
net-free with a deterministic two-phase-rendezvous redeem-once TCP fixture (`_evo_rv`-keyed cohort;
`AtomicUsize` + `watch`, no wall-clock). `spawn_redeem_once(locked: bool, secret: Option<&str>)`:
- `firm_on_reproducible_over_limit_rendezvous` — vulnerable fixture; detector run ⇒ ≥1 Firm
  `race-limit-overrun` finding, cwe 367.
- `locked_endpoint_does_not_fire` — locked (atomic) fixture ⇒ NO finding (firing negative control).
- `spaced_control_reproduces_baseline` — on the vulnerable fixture, `knobs.k` sequential width-1
  sends redeem exactly 1 (== baseline limit); the burst redeems >1 (asserted on the SAME fixture).
- `destructive_post_blocked_without_allow_destructive` — allow_destructive=false ⇒ no finding +
  `family_coverage()` PolicyBlocked.
- `knob_clamps` — `RaceKnobs::clamped(99, 1, 0)` ⇒ k=30, rounds=2, margin=1.
- `rate_limit_degraded_and_no_stall` — non-trivial `HostRateLimiter` ⇒ coverage Degraded AND the
  detector run completes under a generous `tokio::time::timeout` (MI-1 no-stall) while the shared
  detect budget is untouched.
- `connection_warming_precedes_burst` — fixture counts `_evo_warm` GET arrivals ⇒ ≥1 warm before the
  first burst POST.
- `single_identity_reports_degraded` — empty/1-identity run ⇒ `family_coverage()` Degraded note.
- `redaction_firing_test` — fixture body carries a planted `Set-Cookie: session=<SECRET>` + PII; the
  emitted Firm finding's `evidence` does NOT contain the raw secret and DOES contain `REDACTED`.

**§C2 — `tests/race_cfg_coverage.rs`** — add `"RaceLimitOverrunDetector"` to `RACE_MARKERS`; add
`"src/cli.rs"` to `ALWAYS_COMPILED_EDITED`; extend `strip_race_cfg` so a non-brace single item also
terminates on a trailing `,` (struct-field / pattern-binding race items) — keeps the guard sound for
the new cli.rs + main.rs field/pattern race regions.

**§C3 — `tests/sec_regression.rs`** — add `race/knobs.rs`, `race/redact.rs`, `race/limit_overrun.rs`
to the review03 required-files list (path-aware coverage tripwire).

## §D — lib unit tests (`#[cfg(test)]`)

knobs clamp tests; redact tests (secret gone / REDACTED present / bound); limit_overrun candidate
selection + verdict-wiring smoke (pure, net-free where possible).

## §E — gate battery (every claim a real cargo run at HEAD after the P81 edits; TMPDIR on disk)

| Gate | Command |
|------|---------|
| default build | `cargo build` |
| race build | `cargo build --features race` |
| default tests (byte-unchanged + count) | `cargo test` |
| race tests | `cargo test --features race` |
| send-monopoly FIRES | `cargo test --features race,test-bypass --test sec_regression` |
| nm cfg-coverage + source guard | `cargo test --test race_cfg_coverage` (+ `--features race` neg-control) |
| cargo-tree sha == a7753795… | `cargo tree -e no-dev \| sha256sum` |
| clippy race (0 new) | `cargo clippy --features race` |

## §F — artifacts

Write `SUMMARY.md` with typed §5 records (gate_result / claim / evidence), mirror P80. Do NOT commit;
no project-wide formatters; do NOT sweep untracked files. Return the structured typed summary.

## Risk register
- **Byte-unchanged:** every always-compiled edit `#[cfg(feature="race")]`-gated; re-run nm gate +
  source guard + cargo-tree sha after edits. `strip_race_cfg` extended for `,`-terminated items — the
  new cli.rs/main.rs race fields/patterns must be single-line so the strip delimits them correctly.
- **Determinism:** the redeem-once fixture releases on LOGICAL arrival/check counts (two-phase
  barrier), never wall-clock; the verdict is pure over recorded Outcomes.
- **MI-1 no-stall:** the burst concurrency lives inside the detector's run; the outer scan loop is
  untouched. The rate-limit test asserts the run finishes under a generous timeout with the reserved
  budget metered and the shared detect budget intact.
- **Redaction (MA-5):** `redact_evidence` is applied to EVERY response-body snippet that enters
  `evidence`; the firing test plants a known secret and asserts it never appears.
