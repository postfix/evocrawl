---
author: architect
responsible: engineer
phase: 107
status: ready_for_execution
parent_artifacts: [.planning/phases/107/CONTEXT.md, .planning/ROADMAP.md, .planning/REQUIREMENTS.md]
requirements: [UNDOC-01, BUILD-35, SEC-20]
wave: 1
autonomous: true
files_modified:
  - src/protocol/mod.rs
  - src/evo/discover.rs
  - src/evo/default_executor.rs
  - src/evo/mod.rs
  - src/crawl.rs
  - src/cli.rs
  - src/main.rs
  - tests/discover_cfg_coverage.rs
  - tests/discover_undoc_quarantine.rs
---

# Phase 107 — PLAN (Foundation: opt-in gene-source, quarantine spine & gates)

All new code is `#[cfg(feature="discover")]`. ZERO new `[dependencies]`, NO new feature. Every
centerpiece symbol grounded at a confirmed file:line in CONTEXT.md's Code-context section.

## must_haves (goal-backward truths)

- **T1 (opt-in off by default).** `--undoc-discovery` exists on Crawl (functionally wired) + Scan
  (inert, mirroring `--evo-*`); OFF by default even under `discover`. With it OFF, `run_esm` mints ZERO
  guessed genes ⇒ behaviourally byte-identical to v15/v18.
- **T2 (gene-source).** `#[cfg(feature="discover")] seed_undoc_op_genes(known_ops, cap) -> Vec<Gene>`
  exists in `src/evo/discover.rs`, called beside `seed_op_genes` in `run_esm` under the opt-in; mints
  REST path-mutation/hidden-param + GraphQL query-field/argument candidates as `Action::Invoke` genes.
  NO method-widening (deferred to P108).
- **T3 (quarantine, load-bearing).** A realized guessed probe against a soft-404/blanket-echo fixture
  yields `calibrated_ops == 0` AND `recovered_operations().is_empty()` (no surface promotion), while a
  non-guessed `esm`-canary gene against the SAME fixture yields `calibrated_ops > 0` (discriminating
  control — the quarantine is not vacuous).
- **T4 (provenance carrier).** `#[cfg(feature="discover")] DiscoveryProvenance::Guessed` exists +
  serde-round-trips; `GUESSED_EVIDENCE_TAG` is the reserved `RestOperation.provenance` evidence-string.
- **T5 (named gated corpus).** The wordlist ships as NAMED `#[cfg(feature="discover")]` fns
  (`undoc_rest_wordlist`, `undoc_graphql_wordlist`) added to `DISCOVER_MARKERS`; every new v19 symbol
  proven ABSENT from the default rlib (`discover_cfg_coverage` green).
- **T6 (probe-volume bound).** `seed_undoc_op_genes` caps minted candidates at `C`
  (`DEFAULT_UNDOC_CANDIDATE_CAP`, `--undoc-probe-budget` overrides); the reserve is the single shared
  `DiscoveryBudget` (NO sub-reserve). Deterministic minting (fixed-order corpus).
- **T7 (gates green).** dep-graph sha == `a7753795…`; `Cargo.lock` clean; default + `discover` build;
  `sec_regression` (send-monopoly) + `banned_dep_gate` green over new files; clippy 0 new.
- **T8 (U1 decision recorded).** The locked GraphQL error-string set (D107-U1) is in CONTEXT.md + here.

## Task 1 — `DiscoveryProvenance::Guessed` value (T4)

<read_first>src/protocol/mod.rs:158-174</read_first>
<action>
In `src/protocol/mod.rs`, add a `Guessed` variant to the already `#[cfg(feature="discover")]`-gated
`DiscoveryProvenance` enum (after `Probed`, before the `NO TraceInferred` comment):
```
    /// GA-minted undocumented candidate (v19 UNDOC-01) — a GUESS, not observed/probed/spec. The
    /// SOURCING tag distinguishing guessed surface from spec/observed surface so it cannot silently
    /// collide with a spec op under fold_ops_into_surface's (method,path) dedup (✎RT-M3 / UNDOC-05).
    Guessed,
```
Do NOT touch `DiscoveryEvidence` (zero new evidence variant — invariant 7).
</action>
<acceptance_criteria>
- `grep -n 'Guessed' src/protocol/mod.rs` shows the variant inside the `#[cfg(feature="discover")]` enum.
- `cargo build --features discover` compiles.
</acceptance_criteria>

## Task 2 — corpus + markers + `seed_undoc_op_genes` + `gene_is_guessed` (T2, T5, T6)

<read_first>src/evo/discover.rs:1194-1273, src/evo/discover.rs:255-272, src/evo/discover.rs:441-516</read_first>
<action>
In `src/evo/discover.rs`, after `seed_op_genes` (ends :1220) add, all `#[cfg(feature="discover")]`:

```rust
/// ✎RT-M3 carrier: the reserved evidence-string marking a GA-minted (guessed) op on the free-form
/// `RestOperation.provenance` bag + the companion of `DiscoveryProvenance::Guessed`. Output + dedup
/// key on THIS string (fold-back lands in P110). Deliberately lowercase, evidence-bag convention.
pub const GUESSED_EVIDENCE_TAG: &str = "guessed";

/// The reserved Invoke-gene binding KEY marking a P107 guessed (quarantined) candidate. Detected by
/// [`gene_is_guessed`]; STRIPPED before synthesize (never sent). NON-canary by construction.
pub const GUESSED_BINDING_KEY: &str = "__esm_undoc_guessed";

/// Default per-scan candidate cap `C` (✎RT-m1). `--undoc-probe-budget` overrides. Worst-case
/// `C × ~8` metered sends/candidate (P108 oracle controls) must stay ≤ the reserved DiscoveryBudget
/// ceiling (= evo egress max_requests); in P107 each guessed candidate is ~1 metered send.
pub const DEFAULT_UNDOC_CANDIDATE_CAP: usize = 64;

/// NAMED gated REST path-segment corpus (✎RT-M4 — a fn, not a bare const, so nm sees a symbol the
/// cfg-coverage gate can check). Fixed order ⇒ deterministic minting.
pub fn undoc_rest_wordlist() -> &'static [&'static str] {
    &[
        "admin", "debug", "internal", "config", "status", "health", "metrics", "backup",
        "private", "console", "actuator", "info", "trace", "env", "users", "accounts",
    ]
}

/// NAMED gated GraphQL field-name corpus (✎RT-M4). Fixed order ⇒ deterministic minting.
pub fn undoc_graphql_wordlist() -> &'static [&'static str] {
    &[
        "users", "user", "admin", "adminUsers", "secrets", "secret",
        "internalConfig", "auditLog", "allUsers", "me", "viewer", "settings",
    ]
}

/// Whether an Invoke gene is a P107 guessed (quarantined) candidate — detected by the reserved
/// [`GUESSED_BINDING_KEY`] in its bindings. The load-bearing quarantine key (the executor skips
/// tally-contribution for a guessed gene; ✎RT-B1).
pub fn gene_is_guessed(gene: &Gene) -> bool {
    parse_bindings(gene).iter().any(|(k, _)| k == GUESSED_BINDING_KEY)
}

/// UNDOC-01: mint OPT-IN, QUARANTINED undocumented-op candidate genes (✎RT-B1). REST path-mutation /
/// hidden-param + GraphQL query-field / argument candidates as `Action::Invoke` genes. NO
/// method-widening (P108, ✎RT-m2). Each guessed candidate carries the [`GUESSED_BINDING_KEY`] marker
/// + NON-canary bindings (no `esm<digit>` token) so `canary_echo` structurally cannot false-confirm
/// it. Capped at `cap` candidates (probe-volume bound, ✎RT-m1); `cap == 0` ⇒ [`DEFAULT_UNDOC_CANDIDATE_CAP`].
/// Deterministic: fixed-order corpus, order-preserving dedup by `element_ref` (mirrors seed_op_genes).
/// PURE (no I/O) — sends happen only later in the executor's metered path.
pub fn seed_undoc_op_genes(known_ops: &[RecoveredOperation], cap: usize) -> Vec<Gene> { ... }
```

`seed_undoc_op_genes` algorithm (deterministic, order-preserving, capped):
1. `let cap = if cap == 0 { DEFAULT_UNDOC_CANDIDATE_CAP } else { cap };`
2. `seen: BTreeSet<String>`, `genes: Vec<Gene>`. Helper `push(element_ref, value_json)` that dedups on
   `element_ref` and stops at `cap`.
3. Build the guessed value JSON with the marker + a NON-canary probe value, e.g.
   `format!("{{\"{GUESSED_BINDING_KEY}\":\"1\"}}")` for path candidates and
   `format!("{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{param}\":\"undoc\"}}")` for hidden-param/arg
   candidates (`"1"`/`"undoc"` carry NO `esm<digit>` marker ⇒ non-canary).
4. **REST legs** — derive a base path prefix from each openapi known op's endpoint (`op.adapter=="openapi"`);
   for the seed base of each such op:
   - path-mutation: for each `w` in `undoc_rest_wordlist()`, `element_ref = format!("op:openapi:GET {base}/{w}")`, empty-probe value (marker only).
   - hidden-param: `element_ref = "op:openapi:GET {endpoint}"` (the known op's own endpoint) with value marker + `{w:"undoc"}` for each `w`.
   If NO openapi known op exists, mint nothing for REST (no base to mutate).
5. **GraphQL legs** — for each `w` in `undoc_graphql_wordlist()`: query-field `element_ref = format!("op:graphql:query {w}")` (marker-only value); argument candidate `element_ref = "op:graphql:query {w}"` with value marker + `{arg:"undoc"}` (dedup drops the second if same element_ref — keep field-only + one arg variant with a distinct arg key). Gate the GraphQL leg on an openapi/graphql presence heuristic is NOT required; mint them (they are quarantined). Keep total ≤ cap.
6. Return `genes` (≤ cap, deterministic order).

Register the four new pub fns/consts in `src/evo/mod.rs`'s `#[cfg(feature="discover")]` re-export block
(after `seed_op_genes, fold_ops_into_surface`): add
`DEFAULT_UNDOC_CANDIDATE_CAP, GUESSED_BINDING_KEY, GUESSED_EVIDENCE_TAG, gene_is_guessed, seed_undoc_op_genes, undoc_graphql_wordlist, undoc_rest_wordlist`.
</action>
<acceptance_criteria>
- `grep -n 'pub fn seed_undoc_op_genes\|pub fn undoc_rest_wordlist\|pub fn undoc_graphql_wordlist\|pub fn gene_is_guessed' src/evo/discover.rs` — all four present, each preceded by `#[cfg(feature="discover")]`.
- `cargo build --features discover` compiles; `cargo build` (default) compiles (all new symbols cfg-gated).
- A unit test: `seed_undoc_op_genes(&[openapi_known_op], 8)` returns ≤ 8 genes, every gene `gene_is_guessed(&g) == true`, and no gene's binding value contains an `esm<digit>` token.
</acceptance_criteria>

## Task 3 — marker strip in realize + executor quarantine guard (T3)

<read_first>src/evo/discover.rs:441-516, src/evo/default_executor.rs:619-672</read_first>
<action>
1. In `src/evo/discover.rs` `realize_invoke` (:450) AND `realize_invoke_metered` (:494): after
   `let bindings = parse_bindings(gene);`, strip the marker so it is never sent:
   ```
   let bindings: Vec<(String, String)> =
       bindings.into_iter().filter(|(k, _)| k != GUESSED_BINDING_KEY).collect();
   ```
   (No behavior change for non-guessed genes — the filter is a no-op.)
2. In `src/evo/default_executor.rs::realize_invokes` (:619), add the QUARANTINE guard: after the
   `observations` are obtained (the `Some(obs) => obs, None => continue` match ends ~:640) and BEFORE
   the normalize loop (:643), insert:
   ```
   // ✎RT-B1 QUARANTINE (P107): a guessed candidate is REALIZED (sent above, reserved budget spent)
   // but ISOLATED from the shipped confirm/reward path — no recovered_ops_detail promotion, no
   // op_reveal, no calibrated_ops credit. ALL confirm-crediting is deferred to the P108/P109 oracles.
   if super::discover::gene_is_guessed(gene) {
       continue;
   }
   ```
</action>
<acceptance_criteria>
- `grep -n 'gene_is_guessed' src/evo/default_executor.rs` shows the guard inside `realize_invokes`, before the normalize loop.
- `grep -n 'GUESSED_BINDING_KEY' src/evo/discover.rs` shows the strip in both realize fns.
- The witness test `tests/discover_witness.rs` still passes (non-guessed genes unaffected).
</acceptance_criteria>

## Task 4 — config plumbing + opt-in wiring (T1, T6)

<read_first>src/evo/default_executor.rs (EvoEgressConfig), src/crawl.rs:434-457, src/crawl.rs:600-660, src/crawl.rs:1100-1135, src/cli.rs:220-244, src/cli.rs:389-398, src/main.rs:120-185, src/main.rs:255-390</read_first>
<action>
1. `EvoEgressConfig` (in `src/evo/default_executor.rs`): add two `#[cfg(feature="discover")]` fields
   `pub undoc_discovery: bool` and `pub undoc_probe_budget: usize` (with a cfg-gated `Default`/construction
   consistent with existing style; keep the default build's struct unchanged since fields are cfg-gated).
2. `EvoCtx` (`src/crawl.rs:434`): add `#[cfg(feature="discover")] undoc_discovery: bool` and
   `#[cfg(feature="discover")] undoc_probe_budget: usize`.
3. `run_esm` (`src/crawl.rs:639`, inside the existing `#[cfg(feature="discover")]` block): after
   `pool.extend(crate::evo::seed_op_genes(&candidates));` add:
   ```
   if evo.undoc_discovery {
       pool.extend(crate::evo::seed_undoc_op_genes(&candidates, evo.undoc_probe_budget));
   }
   ```
4. `EvoCtx` builder (`src/crawl.rs:1124`): populate the two fields from `evo_cfg.egress` (cfg-gated).
5. CLI (`src/cli.rs`): add to BOTH `Command::Crawl` and `Command::Scan`, each `#[cfg(feature="discover")]`
   (mirror the `#[cfg(feature="proto-graphql")] --graphql-endpoint` precedent):
   ```
   /// v19.0 UNDOC-01 (opt-in): enable GA-driven UNDOCUMENTED-op discovery (guessed candidates).
   /// OFF by default even under a `discover` build; guessed candidates are QUARANTINED (P107) —
   /// no confirm/reward until the P108/P109 calibrated oracle. Requires `--evo`.
   #[cfg(feature = "discover")]
   #[arg(long = "undoc-discovery")]
   undoc_discovery: bool,
   /// v19.0 UNDOC-01: per-scan undocumented-candidate cap C (0 ⇒ default 64). Worst-case C×~8
   /// metered sends must stay ≤ the reserved discovery budget (`--evo-max-requests`).
   #[cfg(feature = "discover")]
   #[arg(long = "undoc-probe-budget", default_value = "0")]
   undoc_probe_budget: usize,
   ```
6. `src/main.rs`: in the Crawl arm's `EvoEgressConfig` construction (~:155), add the two fields under
   `#[cfg(feature="discover")]` from the parsed flags; in the Scan arm's `EvoEgressConfig` (~:381) do the
   same (inert path, mirroring the existing Scan `--evo-*` handling that only logs). Destructure the new
   fields in the Crawl/Scan match arms (cfg-gated) so clap-parsed values reach the config.
</action>
<acceptance_criteria>
- `cargo build` (default) compiles; `cargo build --features discover` compiles.
- `grep -n 'undoc-discovery' src/cli.rs` shows the flag on both Crawl and Scan (cfg-gated).
- `grep -n 'seed_undoc_op_genes' src/crawl.rs` shows the opt-in-gated call in `run_esm`.
- `./target/debug/evocrawl crawl --help` (a `--features discover` build) lists `--undoc-discovery`.
</acceptance_criteria>

## Task 5 — extend `DISCOVER_MARKERS` (T5)

<read_first>tests/discover_cfg_coverage.rs:17-53</read_first>
<action>
Append to `DISCOVER_MARKERS` (before the closing `]`), with a `// P107 v19 undoc gene-source` comment:
`"seed_undoc_op_genes"`, `"gene_is_guessed"`, `"undoc_rest_wordlist"`, `"undoc_graphql_wordlist"`.
(`DiscoveryProvenance` is already a marker; consts `GUESSED_*`/`DEFAULT_UNDOC_CANDIDATE_CAP` are inlined
— not reliable nm markers, deliberately omitted, consistent with the file's documented policy.)
</action>
<acceptance_criteria>
- `cargo test --test discover_cfg_coverage` — `default_rlib_has_no_discover_only_symbols` AND `negative_control_discover_rlib_contains_discover_symbols` both PASS (the four new fns absent from default, present under discover).
</acceptance_criteria>

## Task 6 — the quarantine test (T3, the load-bearing proof)

<read_first>tests/discover_witness.rs:32-221</read_first>
<action>
Create `tests/discover_undoc_quarantine.rs` (`#![cfg(feature="discover")]`), cloning the
`discover_witness.rs` net-free fixture pattern (`mod common; use common::FixtureServer;` + `harness_for`
+ a `RecoveredOperation`/`Gene` builder). Contents:
1. `soft404_everything(server)`: register a catch-all route returning `(200, "text/plain", format!("ok
   path={} q={} echo-everything", req.path, req.query))` — a blanket-echo soft-404 (reflects input,
   200s every path). Register the same behavior for `/api` and a wildcard base.
2. `#[tokio::test] guessed_probe_yields_zero_calibrated_and_zero_surface`: build a known openapi op
   pointing at the fixture base; `let genes = seed_undoc_op_genes(&[known_op], 8);` assert non-empty;
   build `DefaultExecutor` over `harness_for(base, 1000)`, `register_adapter(OpenApiAdapter::new())`,
   `set_discovery_budget(DiscoveryBudget::new(50))`; `let out = exec.evaluate(&Sequence::new(genes)).await;`
   assert `out.calibrated_ops == 0` AND `out.recovered_ops == 0` AND `exec.recovered_operations().is_empty()`
   — even though the fixture blanket-echoes. Also assert the reserved budget WAS spent (`reserved.remaining() < 50`)
   proving the guessed probes were REALIZED (sent), not skipped-before-send.
3. `#[tokio::test] discriminating_control_non_guessed_canary_does_calibrate`: against the SAME
   blanket-echo fixture, a NON-guessed `op:openapi:GET {base}/api` gene carrying an `esm7` canary
   binding (like `openapi_invoke_gene`) yields `out.calibrated_ops > 0` — proving the fixture echoes and
   the quarantine (not the fixture) is what suppresses the guessed credit (non-vacuous).
4. `#[test] seed_undoc_is_deterministic_and_capped_and_guessed`: `seed_undoc_op_genes(&[op], 8)` twice ⇒
   byte-identical `Vec<Gene>`; len ≤ 8; every gene `gene_is_guessed(&g)` true; no binding value contains
   an `esm<digit>` token (assert via a small local `is_canary`-shaped check or a substring/regex over
   values).
5. `#[test] guessed_provenance_value_roundtrips`: `serde_json::to_string(&DiscoveryProvenance::Guessed)`
   round-trips back to `Guessed`; assert `GUESSED_EVIDENCE_TAG == "guessed"`.
</action>
<acceptance_criteria>
- `cargo test --features discover --test discover_undoc_quarantine` — all tests PASS.
- Test 2 asserts `calibrated_ops == 0` + `recovered_operations().is_empty()` + budget spent; test 3 asserts a canary gene yields `calibrated_ops > 0` on the same fixture.
</acceptance_criteria>

## Task 7 — full gate run + verification (T7)

<read_first>tests/discover_cfg_coverage.rs, tests/sec_regression.rs, tests/banned_dep_gate.rs</read_first>
<action>Run every gate command; paste outputs into SUMMARY.md + VERIFICATION.md.</action>
<acceptance_criteria>
- `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`.
- `git status --short Cargo.lock` EMPTY.
- `cargo build` AND `cargo build --features discover` both compile clean.
- `cargo test --features discover --test discover_cfg_coverage` GREEN.
- `cargo test --features discover --test sec_regression` GREEN (send-monopoly over new evo/protocol files).
- banned-dep gate GREEN (`cargo test --test banned_dep_gate`).
- `cargo clippy --features discover` — 0 NEW warnings.
- `cargo test --features discover --test discover_undoc_quarantine` GREEN.
- `cargo test --features discover --test discover_witness` GREEN (no regression to the shipped confirm path).
</acceptance_criteria>

## Notes / forward-compat

- Method-widening candidates are intentionally NOT minted here (P108, ✎RT-m2).
- `GUESSED_EVIDENCE_TAG` + `DiscoveryProvenance::Guessed` are DEFINED here (public API — no dead-code
  warning) and CONSUMED by the P110 fold-back; P107 only needs them to exist + round-trip.
- The `C × ~8 ≤ reserve` bound is documented; the runtime assertion lands with P108's oracle controls.
