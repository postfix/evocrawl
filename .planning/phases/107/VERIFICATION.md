---
author: architect
responsible: architect
phase: 107
verdict: passed
requirements: [UNDOC-01, BUILD-35, SEC-20]
---

# Phase 107 — Verification (Foundation: opt-in gene-source, quarantine spine & gates)

Independent pass: each criterion checked against CODE REALITY (not the SUMMARY), every gate re-run.
An independent read-only reviewer (`P107Verify`) re-checked the 7 criteria against source
(file:line) and returned **correct / passed** (confidence 0.93) — no always-compiled leak, no
stub/placeholder, quarantine cannot be defeated. cargo is authoritative for all build/test verdicts.

## Gate results (all GREEN)

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -   ← == pinned baseline ✓

$ git status --short Cargo.lock Cargo.toml
(empty)                                                              ← no lockfile/manifest churn ✓

$ cargo build                    → Finished (default compiles clean) ✓
$ cargo build --features discover → Finished (discover compiles clean) ✓

$ cargo test --features discover --test discover_cfg_coverage
  default_rlib_has_no_discover_only_symbols ... ok
  negative_control_discover_rlib_contains_discover_symbols ... ok
  test result: ok. 2 passed; 0 failed                                ← new v19 symbols absent from
                                                                        default rlib, present under discover ✓

$ cargo test --features discover --test sec_regression
  test result: ok. 17 passed; 0 failed                               ← send-monopoly (recursive
    evo_send_monopoly_no_direct_reqwest_in_evo ... ok                   src/evo/** + src/protocol/**) ✓
    protocol_send_monopoly_no_direct_reqwest_in_protocol ... ok

$ cargo test --features discover --test banned_dep_gate
  test result: ok. 16 passed; 0 failed                               ← zero banned-dep delta ✓

$ cargo clippy --features discover
  warning: `evocrawl` (lib) generated 1 warning                      ← the ONE warning is in
    → src/detect/sarif.rs:171 (manual_contains)                         src/detect/sarif.rs (UNTOUCHED
                                                                        by P107) — a pre-existing
                                                                        clippy-version lint. 0 NEW ✓

$ cargo test --features discover --test discover_undoc_quarantine
  guessed_probe_yields_zero_calibrated_and_zero_surface ... ok
  discriminating_control_non_guessed_canary_does_calibrate ... ok
  seed_undoc_is_guessed_noncanary_capped_and_deterministic ... ok
  cap_zero_uses_default_and_bounds_large_input ... ok
  guessed_provenance_value_roundtrips_and_tag_is_reserved ... ok
  test result: ok. 5 passed; 0 failed                                ← THE quarantine proof ✓

$ cargo test --features discover --test discover_witness
  test result: ok. 4 passed; 0 failed                                ← shipped confirm path UNREGRESSED ✓

$ cargo test              (full DEFAULT suite)   → 0 failures         ← incl. v18_cfg_coverage source-diff ✓
$ cargo test --features discover (full suite)    → 0 failures ✓
```

## Per-criterion verdicts (code reality, file:line)

### Criterion 1 — opt-in `--undoc-discovery`, OFF by default — PASS
`--undoc-discovery` + `--undoc-probe-budget` on `Command::Crawl` (src/cli.rs:246-258) AND
`Command::Scan` (src/cli.rs:413-423), each `#[cfg(feature="discover")]`, bool defaults `false`.
Minting is gated `if evo.undoc_discovery { pool.extend(seed_undoc_op_genes(...)) }`
(src/crawl.rs:657-661) INSIDE the pre-existing `#[cfg(feature="discover")]` run_esm block ⇒ OFF ⇒
zero guessed genes ⇒ byte-identical to v15/v18. `crawl --help` / `scan --help` list both flags.
The Scan flag is bind-ignored (`undoc_discovery: _`, src/main.rs:360-366) — honest inert mirror
(the discovery ESM runs during CRAWL's `run_esm`, not the static-surface Scan pass).

### Criterion 2 — `seed_undoc_op_genes` gene-source, NO method-widening — PASS
`#[cfg(feature="discover")] pub fn seed_undoc_op_genes(known_ops, cap) -> Vec<Gene>`
(src/evo/discover.rs, after `seed_op_genes`), called beside `seed_op_genes` in `run_esm`. Mints REST
path-mutation (`op:openapi:GET {base}/{w}`) + hidden-param (`GET {base}?{w}=undoc`) + GraphQL
query-field/argument (`op:graphql:query {w}`) candidates as `Action::Invoke` genes. **Only GET/query**
— NO POST/PUT/DELETE/method-enumeration candidates minted (method-widening deferred to P108, ✎RT-m2).

### Criterion 3 — QUARANTINE (load-bearing) — PASS
Two composing mechanisms verified: (a) guessed bindings are NON-canary (`"1"`/`"undoc"`, no
`esm<digit>`) so `canary_echo`/`is_canary_marker` (src/evo/default_executor.rs:932/949) structurally
cannot fire; (b) the executor guard `if super::discover::gene_is_guessed(gene) { continue; }`
(src/evo/default_executor.rs:644-649) sits AFTER `realize_invoke_metered` returns observations (probe
SENT, reserved budget spent) and BEFORE the normalize→`recovered_ops_detail` push + correlate/op_reveal
+ `calibrated_ops` crediting ⇒ a guessed gene contributes ZERO. `tests/discover_undoc_quarantine.rs`
proves: a guessed probe vs a blanket-echo/soft-404 fixture ⇒ `calibrated_ops==0`, `recovered_ops==0`,
`recovered_operations().is_empty()`, reserved budget spent (realized), detect budget untouched; the
discriminating control (a NON-guessed `esm7` canary vs the SAME fixture) ⇒ `calibrated_ops>0` (the
quarantine, not a dead fixture, suppresses the guessed credit).

### Criterion 4 — provenance carrier — PASS
`DiscoveryProvenance::Guessed` added inside the already `#[cfg(feature="discover")]`-gated enum
(src/protocol/mod.rs:173-178) — NO new `DiscoveryEvidence`/`CapabilityStatus`/lattice variant.
`GUESSED_EVIDENCE_TAG: &str = "guessed"` is the reserved `RestOperation.provenance` evidence-string.
`GUESSED_BINDING_KEY` stripped before `synthesize` in BOTH `realize_invoke` (src/evo/discover.rs:450)
and `realize_invoke_metered` (src/evo/discover.rs:499) — never sent. `Guessed` serde round-trips
(test `guessed_provenance_value_roundtrips_and_tag_is_reserved`).

### Criterion 5 — named gated corpus + gates — PASS
Wordlist ships as NAMED `#[cfg(feature="discover")] pub fn undoc_rest_wordlist()/undoc_graphql_wordlist()`
(fns, NOT bare `const &[&str]` — ✎RT-M4). `DISCOVER_MARKERS` (tests/discover_cfg_coverage.rs:53-58)
adds `seed_undoc_op_genes`, `gene_is_guessed`, `undoc_rest_wordlist`, `undoc_graphql_wordlist`; the
cfg-coverage gate proves them absent from the default rlib / present under discover. Every new v19
symbol is `#[cfg(feature="discover")]`-gated (incl. the evo/mod.rs re-export block). The
`tests/v18_cfg_coverage.rs` edit only ADDS `#[cfg(feature="discover")]` to the off-by-default cfg
strip set (a correctness generalization: `discover` is off-by-default since v13, so the
byte-unchanged-default source-diff comparison must strip its regions — the sibling
`h2probe`/`race`/`grpcweb_reflect` guards ALREADY strip `discover`; v18's omission was the anomaly).
Not a weakening — the nm gate still enforces absence.

### Criterion 6 — probe-volume bound — PASS
`seed_undoc_op_genes` caps at `cap` (early-return at `genes.len() >= cap`);
`DEFAULT_UNDOC_CANDIDATE_CAP = 64`; `cap == 0` ⇒ default. NO new `DiscoveryBudget::new`/Arc — the
reserve stays the single shared `DiscoveryBudget::new(evo_cfg.egress.max_requests)` at
src/crawl.rs:1145 (grep-confirmed no new sub-reserve, ✎I-M3). Deterministic (fixed-order corpus +
order-preserving `BTreeSet` dedup by `element_ref`). Tests
`seed_undoc_is_guessed_noncanary_capped_and_deterministic` + `cap_zero_uses_default_and_bounds_large_input`.

### Criterion 7 — U1 GraphQL error-string decision — PASS
Typed `decision` D107-U1 in CONTEXT.md (+ PLAN.md) locks the source-verified, suggestion-independent
matcher `(?i)(cannot query field|unknown field|doesn'?t exist on type)` across graphql-js/Apollo/
async-graphql/graphql-ruby, with the confirmed Degraded honesty ceiling (an engine masking both the
suggestion AND a distinguishable error stays honestly `Degraded`). Source-verified via the
`U1GraphqlErrors` librarian pass (file:line citations).

## Verdict: passed

All 7 success criteria met in real code; all invariant gates GREEN (dep-graph sha unchanged, Cargo.lock
clean, both builds compile, cfg-coverage / sec_regression / banned-dep green, clippy 0 new); the
quarantine proof + its discriminating control pass; `--undoc-discovery` OFF ⇒ byte-identical to
v15/v18; all four .planning/phases/107/*.md on disk with envelope frontmatter. No stubs, no
un-gated leak into the default build, no method-widening minted (correctly deferred to P108).
