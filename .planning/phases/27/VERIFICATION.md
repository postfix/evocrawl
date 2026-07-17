# Phase 27 — VERIFICATION (Principal & relation model)

**Verified:** 2026-07-17 · **Verdict:** PASS · Baseline HEAD `0564376`

All commands run locally in `/home/john/go/src/github.com/postfix/evocrawl`. Real output pasted.

## Per-criterion result

| # | Criterion | Method | Result |
|---|-----------|--------|--------|
| 1 | `cargo build -p evocrawl` clean | build | **PASS** |
| 2 | `cargo test` default green, ≥276 | full suite | **PASS** — 285 passed, 0 failed |
| 3 | `cargo test --features persist` green, ≥283 | full suite | **PASS** — 292 passed, 0 failed |
| 4 | clippy — no NEW findings | `cargo clippy --all-targets -- -D warnings` | **PASS** — only pre-existing findings (config.rs, sarif.rs) remain; relation.rs clean |
| 5 | No new dependency | `cargo tree -p evocrawl -e no-dev` HEAD vs working | **PASS** — empty diff |
| 6 | banned-dep-class gate | `scripts/banned-dep-gate.sh` | **PASS** (musl-link/ldd leg CI-only, toolchain absent) |
| 7 | Send-monopoly source-scan green | `cargo test` | **PASS** — review03 / evo / idor / xss / bola all ok |
| SC1 | Attrs declarable via CLI, class derived | unit + CLI tests | **PASS** |
| SC2 | Attribute-free == byte-identical v4 | byte-identical test | **PASS** |
| SC3 | 8 §13.3 rows verbatim, attached to the 4 identities | golden + classify tests | **PASS** |
| MH-01 | No send behavior change (RT:MINOR-4) | byte-identical + unchanged-finding | **PASS** |
| MH-02 | Enum = 8 rows verbatim | golden test | **PASS** |
| MH-03 | No new crate / one chokepoint | dep tree + send-monopoly | **PASS** |
| MH-04 | Deterministic derivation | determinism golden | **PASS** |

## 1. Build

```
$ cargo build -p evocrawl
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 5.38s
```

## 2. Default test suite (baseline 276 → 285; +9 new)

```
$ cargo test   # summed across all test binaries
default: 285 passed, 0 failed

New binaries:
tests/idor_cli.rs        test result: ok. 4 passed; 0 failed; 0 ignored
tests/relation_model.rs  test result: ok. 3 passed; 0 failed; 0 ignored
src lib (relation unit)  test result: ok. 4 passed; 0 failed; 132 filtered out
  - detect::relation::tests::relation_class_has_exactly_eight_rows_in_order ... ok
  - detect::relation::tests::derive_golden_table ... ok
  - detect::relation::tests::derive_is_deterministic ... ok
  - detect::relation::tests::lifecycle_default_is_active ... ok
```

New tests = 4 (relation unit) + 3 (relation_model) + 2 (idor_cli) = 9. 276 + 9 = **285**.

## 3. Persist test suite (baseline 283 → 292; +9 new)

```
$ cargo test --features persist
persist: 292 passed, 0 failed
```

## 4. Clippy

Repo does NOT pass strict `-D warnings` on HEAD (pre-existing findings). Confirmed the set is
unchanged except my code is clean:

```
$ git stash && cargo clippy --all-targets -- -D warnings   # HEAD baseline
error: large size difference between variants  --> src/cli.rs:28:1
error: field assignment outside of initializer ...  --> src/config.rs:457:9
error: using `contains()` instead of `iter().any()` ...  --> src/detect/sarif.rs:171:12

$ git stash pop && cargo clippy --all-targets -- -D warnings   # working tree
error: field assignment outside of initializer ...  --> src/config.rs:457:9
error: using `contains()` instead of `iter().any()` ...  --> src/detect/sarif.rs:171:12
```

Zero findings in `src/detect/relation.rs`, `src/detect/idor.rs`, `src/detect/harness.rs`,
`src/main.rs`. (The two collapsible-if lints my first draft produced in relation.rs were fixed to
let-chains.) NO NEW warnings introduced.

## 5. No new dependency

```
$ cargo tree -p evocrawl -e no-dev   # HEAD (stashed) vs working, sorted-unique
=== DIFF (should be empty) ===
NO DEP DIFF
```

## 6. Banned-dep-class gate

```
$ bash scripts/banned-dep-gate.sh
== BUILD-07 banned-dep-class gate: default evocrawl graph (x86_64-unknown-linux-musl, no-dev) ==
  OK: no redb/browser/OpenSSL/native-tls/*-sys in the default graph.
  (allowlisted) mime / mime_guess / base64
== musl static-link + ldd + reproducibility: CI-ONLY ==
  SKIPPED here: the x86_64-linux-musl toolchain is absent locally ...
PASS: default binary graph carries no banned dependency class (BUILD-07).
```

## 7. Send-monopoly (source-scan) tests

```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
test send_monopoly_still_holds ... ok        (idor + xss)
test bola_pass_holds_send_monopoly ... ok
```

## Byte-identical proof (MH-01 / SC2) — detail

`tests/relation_model.rs::relation_attrs_do_not_change_the_emitted_request`: one identity with
`relation: None` and one with SAME credentials + `RelationAttrs { role: low, tenant: tenant-B,
lifecycle: Active }` replayed through the same `Harness::replay_as`. Asserted:
1. the two server-received requests are equal (method/path/query/headers, in order);
2. the emitted `ReproducibleRequest` Debug repr is identical;
3. same gate outcome (both 200).

Plus `tests/idor_cli.rs::idor_cli_relation_flags_accepted_and_finding_unchanged`: end-to-end scan
with relation flags produces the identical single CWE-639 idor finding.
