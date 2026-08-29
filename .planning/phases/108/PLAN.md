---
author: architect
responsible: engineer
phase: 108
status: ready_for_execution
parent_artifacts: [.planning/phases/108/CONTEXT.md, .planning/ROADMAP.md, .planning/REQUIREMENTS.md]
requirements: [UNDOC-03]
wave: 1
autonomous: true
files_modified:
  - src/evo/discover.rs
  - src/evo/default_executor.rs
  - src/evo/mod.rs
  - tests/common/mod.rs
  - tests/discover_undoc_quarantine.rs
  - tests/discover_cfg_coverage.rs
  - tests/discover_undoc_oracle.rs
---

# Phase 108 — PLAN (REST Confirmed-witness oracle: calibrated differential)

All new code is `#[cfg(feature="discover")]`. ZERO new `[dependencies]`, NO new feature. Every
centerpiece symbol is grounded at a confirmed file:line in CONTEXT.md's Code-context section
(verified against source: `realize_invokes` guard `default_executor.rs:647-649`; `replay_as_metered`
`harness.rs:1250`; `confirm_reachable` `openapi.rs:338`; `seed_undoc_op_genes` `discover.rs:1301`;
`fold_ops_into_surface` `discover.rs:1373`; `reachability_verdict`/`CONFIRM_THRESHOLD`/`K_TRIALS`
`discover.rs:1021/898/894`).

## must_haves (goal-backward truths)

- **T1 (op calibrated differential).** A guessed openapi PATH candidate reaches `Confirmed` ONLY when
  its `(status, word/line, JSON-key-set)` fingerprint DIFFERS from a K≥3 known-absent miss-fingerprint,
  STABLE ≥2-of-3. Soft-404-everything / WAF-constant-200 / blanket-echo ⇒ candidate ≈ miss ⇒
  `Unconfirmed`. status!=404 alone NEVER confirms an op.
- **T2 (param reflection + control).** A guessed PARAM reaches `Confirmed` ONLY on ≥2-of-3 full-token
  reflection (`reachability_verdict`) AND a random-non-param-key control that does NOT reflect ≥2/3.
  Blanket-echo (both reflect) ⇒ NOT confirmed.
- **T3 (method 405 differential, minted here).** `seed_undoc_op_genes` mints method-widening candidates
  (`GUESSED_METHOD_KEY`); a method reaches `Confirmed` ONLY on ≥2-of-3 GET-405 where 405 ∉ the miss set.
- **T4 (quarantine LIFT on confirm, else zero).** The `realize_invokes` guard routes guessed genes to
  the oracle: `Confirmed` ⇒ `calibrated_ops += 1` + push a `Guessed`-tagged `RecoveredOperation` into
  `recovered_ops_detail`; else ⇒ the P107 zero-credit `continue`. Non-guessed genes UNCHANGED.
- **T5 (in-phase discriminating controls).** `tests/discover_undoc_oracle.rs`: PAIRED POSITIVE (op +
  param + method the oracle Confirms, crediting calibrated_ops + folding Guessed surface) AND the
  FIRING negatives (soft-404-everything, WAF-200, blanket-echo → all Unconfirmed) BOTH land here; a
  discrimination test proves an always-Unconfirmed verdict FAILS the positive.
- **T6 (P107 unregressed).** `discover_undoc_quarantine` stays GREEN (fixture strengthened to a TRUE
  soft-404-everything ⇒ still `Unconfirmed` ⇒ zero credit). `discover_witness` GREEN (non-guessed path
  untouched).
- **T7 (read-safe / reserved budget / untouched spec path).** Every oracle probe is a GET on the
  reserved `DiscoveryBudget` via `replay_as_metered`; detect budget untouched; `confirm_reachable` +
  `retain_headers` + `ProtocolObservation` UNCHANGED.
- **T8 (gates).** dep-graph sha == `a7753795…`; `Cargo.lock`/`toml` clean; both builds; new symbols in
  `DISCOVER_MARKERS` + absent from default rlib; `sec_regression`/`banned_dep`/clippy GREEN.

## Task 1 — pure calibrated-differential primitives (`src/evo/discover.rs`) (T1, T2, T3)

<read_first>src/evo/discover.rs:1231-1362 (undoc block), :888-1065 (K_TRIALS/CONFIRM_THRESHOLD/reachability_verdict/mint_discriminator_token/TaintGen import)</read_first>
<action>
In the P107 undoc block (after `seed_undoc_op_genes`, ~:1362), add, all `#[cfg(feature="discover")]`:

1. `pub const GUESSED_METHOD_KEY: &str = "__esm_undoc_method";` — reserved binding marking a
   method-widening candidate (stripped before any send; detected by the oracle).
2. `pub const UNDOC_CALIBRATION_K: usize = 3;` — the miss-fingerprint control-path count (≥3).
3. A cheap owned-only structural fingerprint (NO `serde_json::Value` on the struct — RT:B1):
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub struct ResponseFingerprint { pub status: u16, pub words: usize, pub lines: usize, pub json_keys: Vec<String> }
   pub fn response_fingerprint(status: u16, body: &str) -> ResponseFingerprint // words = split_whitespace().count(); lines = body.lines().count(); json_keys = top-level object keys sorted (serde_json parse; empty if not an object)
   ```
4. `pub struct MissProfile { statuses: Vec<u16>, min_words, max_words, min_lines, max_lines, key_sets: Vec<Vec<String>> }`
   + `pub fn miss_profile(controls: &[ResponseFingerprint]) -> MissProfile` (status set + word/line
   min/max envelope + the distinct key-sets seen).
5. `fn fp_differs(fp: &ResponseFingerprint, miss: &MissProfile) -> bool` — true iff `fp.status` ∉
   `miss.statuses` OR `fp.words` outside `[min_words,max_words]` OR `fp.lines` outside `[min,max]` OR
   `fp.json_keys` ∉ `miss.key_sets`.
6. `pub fn op_differential_confirmed(trials: &[ResponseFingerprint], miss: &MissProfile) -> bool` —
   collect the statuses of trials where `fp_differs`; return true iff some status appears
   ≥`CONFIRM_THRESHOLD` among those differing trials (≥2-of-3 differ AND agree on status = stable).
7. `pub fn param_reflection_confirmed(token: &str, param_echoes: &[Option<String>], control_echoes: &[Option<String>]) -> bool`
   — `reachability_verdict(token, param_echoes) == Confirmed && reachability_verdict(token, control_echoes) != Confirmed`.
8. `pub fn method_widening_confirmed(trials: &[ResponseFingerprint], miss: &MissProfile) -> bool` —
   `trials.iter().filter(|fp| fp.status == 405).count() >= CONFIRM_THRESHOLD && !miss.statuses.contains(&405)`.
9. Seeded, net-free minters (deterministic function of the candidate op-ref, via `TaintGen`):
   ```rust
   fn undoc_seed(op_ref: &str) -> u64  // splitmix-style fold of op_ref bytes (deterministic)
   pub fn undoc_control_segment(op_ref: &str, idx: usize) -> String // TaintGen marker -> high-entropy absent path segment
   pub fn undoc_reflection_token(op_ref: &str) -> String            // TaintGen marker -> full high-entropy reflection token
   ```
Add `#[cfg(test)] mod` unit tests OR rely on the integration tests (Task 6) — the pure fns are
covered there; a small in-module unit test for `op_differential_confirmed` (soft-404 vs distinct)
is RECOMMENDED.
</action>
<acceptance_criteria>
- `cargo build --features discover` compiles; `cargo build` (default) compiles (all cfg-gated).
- `op_differential_confirmed`: equal candidate/miss fingerprints ⇒ false; candidate status ∉ miss
  set on ≥2/3 ⇒ true. `param_reflection_confirmed`: param reflects ≥2/3 + control 0/3 ⇒ true; both
  reflect ⇒ false. `method_widening_confirmed`: ≥2/3 405 with 404 miss ⇒ true.
</acceptance_criteria>

## Task 2 — the async orchestrator `undoc_oracle_confirm` (`src/evo/discover.rs`) (T1, T2, T3, T7)

<read_first>src/evo/discover.rs:489-525 (realize_invoke_metered), :1076-1089 (probe_with_token), src/detect/harness.rs:1250-1311 (replay_as_metered)</read_first>
<action>
Add `use crate::detect::candidate::{Candidate, Locus};` under the discover-gated imports.
Add a private `async fn undoc_probe(harness: &Harness, budget: &DiscoveryBudget, url: &str) -> Option<(u16, String)>`
that builds `Candidate { method: "GET".into(), url: url.into(), locus: Locus::PathSegment(0), endpoint_template: url.into() }`
and calls `harness.replay_as_metered(harness.owner(), &candidate, budget.as_enum_budget()).await`
⇒ `Ok(r) => Some((r.status, r.body)), Err(_) => None`. (Read-safe GET, reserved partition; NO adapter,
NO `_disc`.) Then:
```rust
#[cfg(feature = "discover")]
pub async fn undoc_oracle_confirm(
    gene: &Gene,
    adapter_id: &str,
    harness: &Harness,
    budget: &DiscoveryBudget,
    miss_cache: &mut std::collections::HashMap<String, MissProfile>,
) -> Option<RecoveredOperation>
```
Algorithm:
1. `adapter_id == "openapi"` else `return None` (graphql guessed genes stay quarantined — P109).
2. `parse_op_ref` → `op_id`; split `op_id` into `(method, url)` via a local `split_method_path`
   (mirror `openapi.rs:882`: first space-separated ALL-CAPS token ≤8 chars = method, rest = url;
   default `GET`). Only proceed for a GET url (read-safe).
3. Derive `base_path` = url up to the last `/` (for path/method) or up to `?` then last `/` (for param).
4. Classify: `parse_bindings(gene)` has `GUESSED_METHOD_KEY` ⇒ METHOD; else url contains `?` ⇒ PARAM;
   else ⇒ OP.
5. Calibrate the miss profile ONCE per `base_path` (cache in `miss_cache`): for `i in 0..UNDOC_CALIBRATION_K`
   probe `{base_path}/{undoc_control_segment(op_id, i)}`; map `Some((s,b))` → `response_fingerprint`,
   `None` → a sentinel fp (status 0). `miss_profile(&fps)`.
6. Witness:
   - OP: for `t in 0..K_TRIALS` probe `url` → fingerprints; `op_differential_confirmed(&trials, miss)`.
   - METHOD: for `t in 0..K_TRIALS` probe `url` → fingerprints; `method_widening_confirmed(&trials, miss)`.
   - PARAM: extract the first query key `k` from url; `token = undoc_reflection_token(op_id)`; for
     `t in 0..K_TRIALS` probe `{base_path}?{k}={token}` → `Option<body>` (param_echoes) and
     `{base_path}?{undoc_control_segment(op_id, 100+t)}={token}` → control_echoes;
     `param_reflection_confirmed(&token, &param_echoes, &control_echoes)`.
7. If confirmed ⇒ `Some(RecoveredOperation { adapter: "openapi".into(), id: op_id.into(), method, endpoint: {url or base_path}, evidence: vec![GUESSED_EVIDENCE_TAG.into(), kind_tag], reachable: true, provenance: DiscoveryProvenance::Guessed, evidence_status: DiscoveryEvidence::Confirmed, inferred_schema: None })`
   where `kind_tag` ∈ {"undoc-op","undoc-param","undoc-method"}. Else `None`.
Doc it: rides the SAME metered door as `execute_for_discovery` (reserved partition, GET-only,
read-safe); NO new door/send-class; `confirm_reachable`/`status!=404` NOT reused.
</action>
<acceptance_criteria>
- `grep -n 'undoc_oracle_confirm\|fn undoc_probe' src/evo/discover.rs` present, discover-gated.
- No `reqwest` token added to `src/evo/**` (sec_regression green).
- Compiles under default + discover.
</acceptance_criteria>

## Task 3 — mint method-widening + strip the new marker (`src/evo/discover.rs`) (T3)

<read_first>src/evo/discover.rs:1301-1362 (seed_undoc_op_genes), :500-503 (marker strip)</read_first>
<action>
1. In `seed_undoc_op_genes`, after the REST path/param legs and BEFORE the GraphQL leg, add a
   method-widening leg: for each `op` where `op.adapter == "openapi" && !op.endpoint.is_empty()`,
   mint ONE gene `element_ref = format!("op:openapi:GET {}", op.endpoint.trim_end_matches('/'))`
   with value `format!("{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_METHOD_KEY}\":\"1\"}}")`,
   deduped via `seen`, respecting `cap`. (Distinct element_ref from path-mutation `{base}/{w}` and
   hidden-param `{base}?..`.) Keep path/param legs FIRST so the P107 cap-8 test still yields
   path-mutation genes.
2. Extend the marker-strip filter in `realize_invoke` (:450) AND `realize_invoke_metered` (:500) to
   also drop `GUESSED_METHOD_KEY` (belt-and-braces — guessed genes now route to the oracle, but the
   strip stays correct if any reaches synthesize).
</action>
<acceptance_criteria>
- A unit/integration assertion: `seed_undoc_op_genes(&[openapi_known_op], 64)` contains ≥1 gene whose
  bindings include `GUESSED_METHOD_KEY`, and every minted gene is `gene_is_guessed` + non-canary.
- The P107 `seed_undoc_is_guessed_noncanary_capped_and_deterministic` (cap 8) still passes.
</acceptance_criteria>

## Task 4 — restructure `realize_invokes` (the quarantine LIFT) (`src/evo/default_executor.rs`) (T4)

<read_first>src/evo/default_executor.rs:619-681</read_first>
<action>
Restructure the per-gene loop so a guessed gene is handled by the oracle BEFORE the normal realize:
```rust
async fn realize_invokes(&mut self, invokes: &[Gene]) -> DiscoveryTally {
    let mut tally = DiscoveryTally::default();
    let mut miss_cache = std::collections::HashMap::new();
    for gene in invokes {
        let Some((adapter_id, _)) = super::discover::parse_op_ref(&gene.element_ref) else { continue; };
        let Some(_adapter) = self.adapters.get(adapter_id).cloned() else { continue; };
        let adapter_id = adapter_id.to_string();
        // v19.0 UNDOC-03 (P108): a guessed candidate is routed to the calibrated oracle. Confirmed ⇒
        // the P107 quarantine LIFTS (credit calibrated_ops + fold as Guessed surface); else ⇒ the
        // P107 zero-credit path (unconfirmed guessed contributes nothing).
        if super::discover::gene_is_guessed(gene) {
            if let Some(op) = super::discover::undoc_oracle_confirm(
                gene, &adapter_id, &self.harness, &self.discovery_budget, &mut miss_cache,
            ).await {
                tally.calibrated_ops += 1;
                if !self.recovered_ops_detail.iter().any(|e| e.adapter == op.adapter && e.id == op.id) {
                    tally.recovered_ops += 1;
                    self.recovered_ops_detail.push(op);
                }
            }
            continue;
        }
        // ── non-guessed: the shipped v15 path (UNCHANGED) ──
        let observations = match super::discover::realize_invoke_metered(gene, _adapter.as_ref(), &self.harness, &self.discovery_budget).await {
            Some(obs) => obs, None => continue,
        };
        // (normalize → recovered_ops_detail; correlate → op_reveal_map; canary_echo → calibrated_ops)
        // ... EXACTLY the existing :650-678 body ...
    }
    tally
}
```
Keep the existing non-guessed body verbatim (normalize/correlate/canary). The ONLY change is the
guessed branch now runs the oracle instead of an unconditional `continue`, and the initial
`realize_invoke_metered` is no longer issued for guessed genes (the oracle does its own probes).
</action>
<acceptance_criteria>
- `grep -n 'undoc_oracle_confirm' src/evo/default_executor.rs` shows the guessed branch in `realize_invokes`.
- `cargo build --features discover` compiles; `cargo build` (default) compiles.
- `discover_witness` (non-guessed path) still GREEN.
</acceptance_criteria>

## Task 5 — re-exports + `DISCOVER_MARKERS` (`src/evo/mod.rs`, `tests/discover_cfg_coverage.rs`) (T8)

<read_first>src/evo/mod.rs:49-63, tests/discover_cfg_coverage.rs:52-59</read_first>
<action>
1. `src/evo/mod.rs` discover re-export block: add `GUESSED_METHOD_KEY, ResponseFingerprint,
   MissProfile, response_fingerprint, miss_profile, op_differential_confirmed,
   param_reflection_confirmed, method_widening_confirmed, undoc_oracle_confirm,
   undoc_control_segment, undoc_reflection_token, UNDOC_CALIBRATION_K` (the pub ones needed by tests).
2. `DISCOVER_MARKERS`: append (with a `// P108 v19 REST calibrated oracle` comment) the NAMED symbols
   that emit nm markers: `"undoc_oracle_confirm"`, `"op_differential_confirmed"`,
   `"param_reflection_confirmed"`, `"method_widening_confirmed"`, `"ResponseFingerprint"`,
   `"MissProfile"`, `"response_fingerprint"`, `"miss_profile"`, `"undoc_control_segment"`,
   `"undoc_reflection_token"`. (Consts `GUESSED_METHOD_KEY`/`UNDOC_CALIBRATION_K` are inlined — not
   markers, deliberately omitted per the file's documented policy.)
</action>
<acceptance_criteria>
- `cargo test --features discover --test discover_cfg_coverage` — both tests PASS (new symbols absent
  from default rlib, present under discover).
</acceptance_criteria>

## Task 6 — fixture catch-all + P107 strengthening + the P108 oracle test (T5, T6)

<read_first>tests/common/mod.rs:44-189, tests/discover_undoc_quarantine.rs:42-57, tests/discover_witness.rs:52-136</read_first>
<action>
1. `tests/common/mod.rs`: add `fallback: Arc<Mutex<Option<Handler>>>` to `FixtureServer` (init `None`);
   in dispatch, after the exact `routes`/`raw_routes` miss and BEFORE the 404, use the fallback handler
   if set. Add `pub fn register_fallback(&self, handler: Handler)`. Purely additive; existing tests
   (no fallback) keep the 404 default.
2. `tests/discover_undoc_quarantine.rs::register_blanket_echo`: ALSO install a fallback that 200+echoes
   `format!("ok path={} q={} echo-everything", req.path, req.query)` for EVERY path (a TRUE soft-404-
   everything), so the P108 oracle's calibration misses ALSO 200+echo ⇒ candidate ≈ miss ⇒ Unconfirmed
   ⇒ `calibrated_ops == 0`, `recovered_operations().is_empty()` STILL hold. (The explicit `/api/admin`
   route + the non-guessed canary control test are unaffected.)
3. NEW `tests/discover_undoc_oracle.rs` (`#![cfg(feature="discover")]`), net-free, cloning the witness
   fixture pattern (`mod common; use common::FixtureServer;` + a `harness_for` + a
   `DiscoveryBudget`). Genes are built DIRECTLY with the public markers (`GUESSED_BINDING_KEY`,
   `GUESSED_METHOD_KEY`) for full control. Tests:
   - `positive_op_confirms_credits_and_folds_guessed_surface`: register `/api/secret` → 200 JSON
     `{"secret":true}` (distinct shape), NO fallback (misses 404); a guessed OP gene
     `op:openapi:GET {base}/api/secret`. Assert `out.calibrated_ops > 0`, `exec.recovered_operations()`
     contains an op with `provenance == Guessed` + evidence contains `GUESSED_EVIDENCE_TAG`.
   - `positive_param_confirms_on_reflection_with_control`: register `/api/items` reflecting ONLY the
     `debug` key value (echo `debug` value; ignore other keys); a guessed PARAM gene
     `op:openapi:GET {base}/api/items?debug=undoc`. Assert `calibrated_ops > 0`.
   - `positive_method_confirms_on_405`: register `/api/legacy` → 405 for GET, NO fallback (misses 404);
     a guessed METHOD gene (`GUESSED_METHOD_KEY`) `op:openapi:GET {base}/api/legacy`. Assert
     `calibrated_ops > 0`.
   - `negative_soft404_everything_unconfirmed`: fallback 200+echo for EVERY path; guessed OP gene ⇒
     `calibrated_ops == 0`, `recovered_operations().is_empty()`.
   - `negative_waf_constant_200_unconfirmed`: fallback 200 with a CONSTANT body for every path; guessed
     OP gene ⇒ `calibrated_ops == 0`.
   - `negative_blanket_echo_param_unconfirmed`: fallback reflects ALL query keys (both param + control
     reflect); guessed PARAM gene ⇒ `calibrated_ops == 0`.
   - `discrimination_always_unconfirmed_fails_positive`: assert directly on the pure oracle that an
     always-Unconfirmed verdict (empty `trials` / equal fingerprints) is false on the SAME inputs where
     the real `op_differential_confirmed` returns true for the positive fixture's `(status,shape)` — i.e.
     `op_differential_confirmed(&distinct_trials, &miss_404) == true` while
     `op_differential_confirmed(&[], &miss_404) == false` — proving the negative control discriminates
     (an always-Unconfirmed oracle would FAIL the positive fixture).
</action>
<acceptance_criteria>
- `cargo test --features discover --test discover_undoc_oracle` — all PASS.
- `cargo test --features discover --test discover_undoc_quarantine` — all PASS (P107 unregressed).
- Positive tests credit calibrated_ops + fold Guessed surface; all three negatives ⇒ zero.
</acceptance_criteria>

## Task 7 — full gate run + verification (T8)

<action>Run every gate; paste outputs into SUMMARY.md + VERIFICATION.md. Spawn an INDEPENDENT
verifier sub-agent (OMP `task`) to re-check each criterion against CODE REALITY + confirm the
discrimination.</action>
<acceptance_criteria>
- `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`.
- `git status --short Cargo.lock Cargo.toml` EMPTY.
- `cargo build` AND `cargo build --features discover` compile clean.
- `cargo test --features discover --test discover_cfg_coverage` GREEN.
- `cargo test --features discover --test sec_regression` GREEN (send-monopoly over evo/protocol).
- `cargo test --features discover --test banned_dep_gate` GREEN.
- `cargo test --features discover --test discover_witness` GREEN (no regression).
- `cargo test --features discover --test discover_undoc_quarantine` GREEN (P107 still green).
- `cargo test --features discover --test discover_undoc_oracle` GREEN (positive + firing negatives + discrimination).
- `cargo clippy --features discover` — 0 NEW warnings.
- `cargo test` (default) + `cargo test --features discover` — 0 failures.

## Notes / forward-compat
- The `Guessed` fold-back into the frontier + `w_novel_ops` reward is P110 (this phase only credits
  `calibrated_ops` + lands the op in `recovered_ops_detail`).
- GraphQL guessed genes stay quarantined (oracle returns `None` for non-openapi) — P109.
- The REST ceiling is calibration-GUARDED, not FP-immune (✎RT-m4); the per-method `Allow` enumeration
  is out-of-ceiling (D108-METHOD) — surfaced honestly in P111's coverage table.
