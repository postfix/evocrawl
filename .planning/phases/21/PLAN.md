---
author: Phase21BOLA
phase: 21
phase_type: implementation
---

# Phase 21 Plan — Cross-object IDOR / object-enumeration BOLA

Blast radius (as scoped by ROADMAP): `src/detect/idor.rs`, `src/detect/candidate.rs`,
`src/detect/harness.rs` (reserved budget partition), `src/cli.rs`/`src/main.rs` (flags + userC).
No new send path; no writes; no new dependency.

## Step 1 — candidate.rs: enumerable id shapes (BOLA-01)
- Extend `is_id_like` (shared extractor gate) to also recognize **tight numeric-suffixed composites**
  via a new `is_numeric_composite`: `word[-_]digits` (`order-1042`) and `digits.ext` (`1042.json`).
  Intentionally narrow so `v1`/`api2`/`s3` are NOT collapsed (avoids candidate-set regressions).
- Unit tests: pure-numeric/UUID/composite are id-like; version-like segments are not.

## Step 2 — harness.rs: reserved budget partition + metered replay (BOLA-04 / RT:MAJOR-1)
- Add `EnumBudget { budget: Arc<AtomicUsize>, budget_max }` mirroring `ScanConfig`'s pair (like
  `EvoEgressConfig::budget_max`); `new(max)` (`0`=unlimited), `remaining()`.
- Extract `try_spend(budget, budget_max)` (the gate-4 decrement) and route all four existing budget
  blocks + the new metered path through it (one convention).
- Add `replay_as_metered(identity, candidate, &EnumBudget)`: identical gate order/semantics to
  `replay_as` (scope→method(GET-only)→destructive→budget→rate), but gate 4 spends the RESERVED
  partition, so cross-object reads never deduct from the shared detect budget. Send stays in
  harness.rs (send-monopoly holds).

## Step 3 — idor.rs: cross-object pass (BOLA-01..04)
- Struct gains `user_c: Option<Arc<Identity>>`, `firm_threshold`, `enum_window`, `enum_max`,
  `enum_budget: EnumBudget`. `new` keeps its signature (defaults); add `with_cross_object(user_c,
  window, max_per_locus, reserved_budget)` builder.
- Refactor `run` into: `same_object_pass` (v2 logic verbatim, runs first — its dedup keys suppress a
  redundant cross-object finding) then `cross_object_pass`.
- `cross_object_pass`:
  - GET-only guard; parse the locus value via `parse_id` → `IdShape::Numeric{prefix,base,suffix}` for
    a single digit run (numeric + composite), else `NonEnumerable` (UUID/opaque/hashid → skip).
  - `enum_window_ids(base,k,max)` = `{base±i:1..=k, ≥1} ∪ {1,2} \ {base}`, sorted, capped — pure,
    RNG-free.
  - Reader soft-404 template = probe a sentinel id (`base + SENTINEL_OFFSET`). Reader+anon reads over
    the window collected up front.
  - Guards: (a) anon ≈ reader ⇒ PUBLIC out; (b) `looks_absent` (404 or ≈ reader template) ⇒ ABSENT;
    (c) all reader 2xx reads mutually similar ⇒ generic template ⇒ suppress; (d) enforcement witness
    = any 401/403 or built-in access-denied keyword.
  - Per `other` (owner-evidence): reader must match `other`'s present, non-absent 2xx PRIVATE object
    (`similarity ≥ threshold`). Triad: with userC, leak requires userC ≉ reader (authz enforced vs C,
    bypassed for reader); userC ≈ reader ⇒ personalization/shared noise ⇒ suppress. Without userC ⇒
    cannot subtract.
  - **Honesty contract**: High/Firm ONLY when `high_qualified` (userC-confirmed) AND
    `enforcement_witness`; else Medium/Tentative. Reuse the `seen` dedup key
    `(endpoint_template, owner, other)`; ONE finding per endpoint × identity-pair listing all leaked
    ids.
- Unit tests: `parse_id` numeric/composite/UUID-opaque; `enum_window_ids` sorted/bounded/pure;
  `is_enforcement_signal`.

## Step 4 — cli.rs/main.rs: flags + userC identity
- Scan flags: `--idor-enum-window` (5), `--idor-enum-max` (10), and `--idor-userc-*` (bearer/basic/
  api-key/cookies/cookies-json/headers-file) mirroring the second-identity set.
- main.rs: build userC via `build_scan_identity("userC", …)` when any userc flag set; construct
  `IdorDetector::new(...).with_cross_object(userc, window, max, budget_max)` — reserved partition
  MIRRORS the shared `injection_budget` as a SEPARATE atomic. Warn when a second identity is present
  but userC is not (cross-object capped).

## Step 5 — tests/bola_integration.rs (deterministic, in-process FixtureServer)
SC1 leak High w/ userC; SC2 gated GET-only (method recorder); SC3 personalized no-High-without-userC
+ suppressed-with-userC; SC4a negative control; SC4b reserved-budget-not-starving + echo/XSS inject
still succeeds after capped BOLA; SC5 dedup lists all leaked ids + UUID non-enumerable skip; guards
(a)(b)(c)(d); send-monopoly text-scan.

## Verification
`cargo build`/`--all-features` clean; `cargo test` (baseline 221 + new) green; clippy clean for the
touched code; `review03_send_monopoly_no_direct_reqwest_in_detect` + `bola_pass_holds_send_monopoly`
green; `cargo tree` no banned dep; no `reqwest`/`.send()` token in idor.rs.
