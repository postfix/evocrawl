---
author: architect
responsible: architect
phase: 46
milestone: v8.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/46/SUMMARY.md
---

# Phase 46 — VERIFICATION (OAST foundation & deferred-confirmation spine)

Verdict: **passed**. All 8 success criteria met, grounded in `cargo` (authoritative for Rust; SMTC
daemon up but cargo is the load-bearing gate per the v4-close resolution).

| SC | Check | Evidence |
|----|-------|----------|
| 1 | `oast=["inject"]` dep-free umbrella; 4 builds compile; default graph + no-crate | `cargo build` (default), `--features oast`, `oast-interactsh`, `oast-listener` all exit 0; `build15_oast_graph_carries_no_banned_dependency_class` asserts NO crate added vs default |
| 2 | object-safe `Collaborator` + deterministic `MockCollaborator` | `Box<dyn Collaborator>`/`&dyn Collaborator` compile + used; `oast::mock::tests` (mint deterministic + run-scoped, host=token.domain, inbox drains once) green |
| 3 | `PendingRegistry`+drain after `run_scan`; run_scan byte-identical; exact-key; bounded; stale/dedup | `run_scan` source UNCHANGED (drain in `main.rs` post-`run_scan`); `lifecycle_hit_yields_finding_and_supported` asserts finding comes from the drain not run_scan (0 findings post-scan, 1 post-drain); `stale_token_ignored_and_duplicate_deduped` green |
| 4 | OOB lifecycle 3 legs (hit⇒Finding+Supported; no-hit⇒NotObserved; no-collab⇒Unavailable) | `lifecycle_hit_*` / `lifecycle_no_interaction_is_not_observed` / `lifecycle_no_collaborator_is_unavailable` all green |
| 5 | `Clock` seam + `oast`-gated budget no-starvation | `oast::clock::tests` (scripted deltas, monotonic) + `oast_budget_partitions_do_not_starve_v7_families` (exhaust `ssrf` ⇒ `sqli`/`sqli-blind-time` intact); `OAST_FAMILIES` `#[cfg(oast)]` so inject-only partition list byte-unchanged (proven by cfg-coverage) |
| 6 | canonical mapping: Unavailable never PolicyBlocked; NotObserved≠NotPresent | `lifecycle_no_collaborator_is_unavailable` asserts `!= PolicyBlocked`; `reconciled_status_not_planted_is_not_observed_not_notpresent` |
| 7 | 7 v8 detector names as `--scan`-selectable budget partitions | `OAST_FAMILIES` = the 7 names; `oast_budget_partitions_*` asserts each has a partition (registration + `--scan` exercised once families land P47+) |
| 8 | BUILD-15 cfg-coverage green; banned-dep matrix; `src/oast/` carve-out gate + firing negative control | `oast_cfg_coverage` (default rlib no oast symbols + non-vacuous negative control) green; `build15_*` green; `oast_send_monopoly` PASSES normally + **FAILS under `--features oast,test-bypass`** (catches the rogue `reqwest::Client::new()` — fireable) |

## Test evidence (cargo, authoritative)

- **Default suite: 351 passed / 0 failed** (v7 close baseline 346 + 5 new gate tests: cfg-coverage 2,
  banned-dep build15 2, send-monopoly 1). Byte-unchanged default behavior + all v7 send-monopoly
  source-scans (detect/evo/protocol) still green.
- **`--features oast`: 445 passed / 0 failed** (53 test binaries `ok`; 0 `test result: FAILED`).
- **`cargo clippy --features oast --lib`:** oast code clean; ONE pre-existing warning in v7
  `src/detect/sarif.rs:171` (`manual_contains`, a rust-1.96 lint on shipped code — NOT a P46 change,
  left untouched to avoid a byte-change to the SARIF path).
- **run_scan-byte-identical:** `git diff` shows zero edits to `src/detect/mod.rs::run_scan`.

## Standing invariants (re-verified)

- Single-static-musl default byte-unchanged (local proof): cfg-coverage gate + banned-dep no-new-crate
  + default suite unchanged. (binary-hash/`ldd`/reproducible = CI-only, carried caveat.)
- Send-monopoly: zero new `reqwest`/`.send(`/`.execute(` in `src/detect/**`/`src/evo/**`; the one
  audited `src/oast/` carve-out is gated + fireable.
- Determinism: seeded-ChaCha mint, run-scoped tokens, net-free tests (Mock + MockClock), bounded drain.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: qa
  id: G46-verify
  kind: phase_verification
  gates_subject: phase-46
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "8/8 SCs met. Default 351/0 (was 346 +5 gates), oast 445/0. run_scan byte-identical (untouched). src/oast/ carve-out gate fires under test-bypass. cfg-coverage + banned-dep matrix + lifecycle 3 legs + stale/dedup + budget no-starvation all green. Pre-existing sarif.rs manual_contains clippy warning noted, out of scope."
```
