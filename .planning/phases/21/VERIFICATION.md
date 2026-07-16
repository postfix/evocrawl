---
author: Phase21BOLA
phase: 21
phase_type: implementation
---

# Phase 21 Verification — success criteria → proving test/evidence

All tests are deterministic + network-free (in-process `FixtureServer`). Run:
`cargo test --test bola_integration` (13 passed) and `cargo test` (241 passed / 0 failed).

## ROADMAP Phase 21 Success Criteria

| # | Criterion | Proof | Result |
|---|-----------|-------|--------|
| 1 | Cross-object pass: parse id, pure-function window `W(base)=base±k∪{1,2}` (sorted, RNG-free, seed-reproducible); numeric **and** numeric-suffixed composites enumerable, UUID/opaque non-enumerable + skipped; report A-reads-B's-private-object High/CWE-639 (BOLA-01) | `bola_cross_object_leak_high_with_userc` (High, cwe 639, evidence lists leaked id, self-labels "cross-object"); unit `parse_id_numeric_and_composites`, `parse_id_uuid_and_opaque_non_enumerable`, `enum_window_is_pure_sorted_and_bounded`; `bola_uuid_locus_is_non_enumerable_and_skipped` (no sibling paths enumerated); candidate.rs `numeric_suffixed_composites_are_id_like` | PASS |
| 2 | Every enumerated read is a gated GET via the harness; no non-GET / no new send path; never writes (BOLA-02) | `bola_enumeration_is_gated_get_only` (server records EVERY request method == GET); `replay_as_metered` is GET-only inside `harness.rs`; `bola_pass_holds_send_monopoly` + `review03_send_monopoly_no_direct_reqwest_in_detect` (no `reqwest`/`.send()` token added) | PASS |
| 3 | Per-enumerated-id FP guards (public / soft-404 / generic-template / enforcement-exists + owner-evidence match); **STRUCTURAL honesty: Firm/High ONLY with userC noise-subtraction AND enforcement witness; without userC cap at Tentative**; personalized-but-not-leaked yields NO High without userC (BOLA-03) | `bola_guard_public_resource_suppressed` (a), `bola_guard_soft_404_absent_suppressed` (b), `bola_guard_generic_template_suppressed` (c), `bola_no_enforcement_witness_not_high` (d); **`bola_personalized_no_high_without_userc`** (SC: no High without userC) + `bola_personalized_suppressed_with_userc` (triad subtracts → no finding); owner-evidence match reuses `normalize`/`similarity`/0.85/0.98 | PASS |
| 4 | Bounded, non-starving BY MECHANISM: reserved budget partition separate from shared detect budget; `--idor-enum-window`/`--idor-enum-max`; deterministic under seed; negative control yields no finding AND XSS still runs when BOLA hits its cap (BOLA-04) | **`bola_reserved_budget_does_not_starve_shared_pool`** (shared budget intact ≥90/100 after a reserved=2 capped BOLA pass; a subsequent inject — standing in for XSS — still succeeds); `bola_negative_control_authorized_endpoint` (no finding); `enum_window_is_pure_sorted_and_bounded` (deterministic + bounded); flags verified via `scan --help` | PASS |
| 5 | Findings self-label honestly and reuse `seen` dedup (endpoint × identity-pair, leaked ids in evidence); standing invariants hold | `bola_dedup_one_finding_lists_all_leaked_ids` (exactly ONE finding, evidence lists 1000 & 1002); evidence strings carry "cross-object BOLA … enforcement-witness=… userC …"; invariants below | PASS |

## REQUIREMENTS mapping
BOLA-01 → crit 1 · BOLA-02 → crit 2 · BOLA-03 → crit 3 · BOLA-04 → crit 4 (+ crit 5 dedup).

## Standing invariants
| Invariant | Evidence | Result |
|-----------|----------|--------|
| Send-monopoly (only `harness.rs` touches reqwest/`.send()`) | `review03_send_monopoly_no_direct_reqwest_in_detect` ok; `bola_pass_holds_send_monopoly` ok; enumeration routes through `Harness::replay_as_metered` in `harness.rs` | PASS |
| No banned dependency CLASS in default graph; no new dep | `cargo tree -p evocrawl -e no-dev \| grep -iE 'openssl-sys\|native-tls\|chromiumoxide\|[a-z]-sys v\|redb'` → empty; cross-object pass adds no crate | PASS |
| Deterministic + network-free tests; seed-reproducible enumeration | window is a pure function (no RNG); all 13 tests in-process FixtureServer | PASS |
| Two-pass seam preserved | `AttackSurface`/`CandidateExtractor` consumed unchanged; `candidate_extractor_ignores_evo_provenance` still green | PASS |
| Baseline not reduced | 221 baseline + 20 new = 241 passed / 0 failed | PASS |

## Known caveats (honest)
- `cargo clippy --all-targets -- -D warnings` is **not** globally green, but ONLY due to 3
  PRE-EXISTING baseline lints (Rust 1.96.0 toolchain drift): `field_reassign_with_default`
  (`src/config.rs`, test helper), `manual_contains` (`src/detect/sarif.rs`), and
  `large_size_difference_between_variants` on `cli::Command` (dominated by the pre-existing `Crawl`
  variant). All three fire on the untouched baseline (verified by stashing this phase's diff) and are
  outside the blast radius; the `cli::Command` size lint cannot be resolved without boxing enum
  variants (an unrelated refactor the task forbids). **This phase's touched code adds zero new clippy
  findings** — verified by `cargo clippy --all-targets` filtered to the modified files. FAIL is
  therefore a pre-existing environment condition, not a phase regression.
- The musl static-link `ldd` check could not execute: `x86_64-linux-musl-gcc` (required by `ring`) is
  not installed here. The dependency-class half of invariant #1 is verified via `cargo tree`.
