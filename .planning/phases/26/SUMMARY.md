# Phase 26 — SUMMARY (implementation half: OUT-07 + BUILD-07 + docs)

> **Scope:** the build/output/docs half only. **SC4 (independent security review + MILESTONE-AUDIT +
> archaeologist codebase-map refresh) is the ARCHITECT's and was NOT done here.** Not committed.

## What actually changed

### OUT-07 — honest v4 findings in JSON / NDJSON / SARIF
- `src/report.rs`
  - `TaintFlowRecord::KIND = "xss: taint"` — the distinct label used across all serialized output
    (mirrors the sidecar's `TaintFinding::KIND`).
  - `AttackSurface::write_ndjson` now emits each `self.evo.taint_flows` entry as a distinct
    `xss: taint`-tagged NDJSON record (source→sink + Firm/Tentative). Empty on the default no-browser
    path ⇒ zero extra lines (evo-off NDJSON byte-identical).
  - tests: `ndjson_renders_taint_flows_as_distinct_xss_taint_records` (NDJSON tag + confidence; JSON
    carries the flow under the flattened `evo` block).
- `src/detect/sarif.rs`
  - refactored `fingerprint` → reusable `fnv1a(key)`.
  - added `taint_rule()` + `taint_result()` (const `TAINT_CWE=79`, `TAINT_SECURITY_SEVERITY="6.1"`):
    a distinct `xss: taint` rule (CWE-79 helpUri) + one `warning` result per flow, message
    `"xss: taint: DOM taint flow <src> → <sink> (<conf>); black-box marker/substring, NOT
    server-truth execution"`, props `cwe: CWE-79`, `confidence`, `fidelity: dom-taint-marker`.
  - `to_sarif` appends the taint rule + results from `report.surface.evo.taint_flows` (empty ⇒ none).
  - **Cross-object BOLA needed NO code change** — `src/detect/idor.rs` already emits
    `Finding{ kind:"idor", cwe:Some(639), evidence: reader/owner-evidence/leaked-id triple }`, which
    `to_sarif` maps to `ruleId:"idor"` / `helpUri .../639.html` / `cwe:"CWE-639"` with the triad in
    the message. Verified by test, not modified.
- `tests/sarif_export.rs` (schema-checked output tests):
  - `sarif_bola_cross_object_renders_as_idor_cwe639_with_triad`
  - `sarif_dom_taint_renders_as_distinct_xss_taint_rule_and_result` (SARIF envelope + distinct rule +
    Firm/Tentative tiers + honest-fidelity note; proves taint is NOT folded into `xss`)
  - `sarif_no_taint_flows_adds_no_taint_rule` (byte-identical guard on the default path)

### BUILD-07 — banned-dependency-CLASS CI gate + negative control
- `scripts/banned-dep-gate.sh` (new, executable): asserts via
  `cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev` that the banned CLASSES
  (redb, browser, OpenSSL/native-tls, any `*-sys`) are ABSENT from the default graph, with
  `mime`/`mime_guess`/`base64` on an explicit **allowlist** (not a crate-count diff). `--negative-control`
  runs the SAME detector on the `--features persist` graph and asserts redb is detected (gate FIRES).
  The musl static-LINK + `ldd` + reproducible-artifact leg is explicitly marked **CI-ONLY** (the
  x86_64-linux-musl toolchain is absent locally) — NOT faked.
- `tests/banned_dep_gate.rs` (new): reimplements the class detector over `cargo tree` (string parse,
  no regex dep) and wires it into `cargo test`:
  `build07_default_graph_carries_no_banned_dependency_class`,
  `build07_negative_control_gate_fires_on_redb_via_persist`,
  `build07_gate_script_runs_and_negative_control_fires`.

### SC3 — docs
- `README.md`: v4 banner; crawl-table `--persist`/`--resume` row; scan-table `userC` +
  `--idor-enum-window`/`--idor-enum-max` rows; cross-object-BOLA + SARIF paragraphs (idor triad +
  `xss: taint`); multipart-upload note (behind `--evo-submit-forms`); `xss: taint` fidelity bullet +
  marker ceiling; isolation-invariant rewrite (banned-dep-class gate + CI-only ldd/repro); feature-flag
  `persist`; new "Resumable crawls" section.
- `docs/BUILD.md`: feature-matrix `persist` row; persist paragraph (shipped, off-by-default); test
  counts (276/282) + v4 test files; invariant-checks banned-dep-class gate + CI-only note; new "v4
  surface" section (BOLA enum/userC, uploads, `xss: taint`, resumable).

## Verification evidence
- `test result: ok. … ` totals: **default = 276 passed, 0 failed** (baseline 269 + 7 new);
  **persist = 282 passed, 0 failed** (baseline 275 + 7 new).
- Banned-dep gate: `scripts/banned-dep-gate.sh` → `PASS: default binary graph carries no banned
  dependency class (BUILD-07).` (exit 0); `--negative-control` → `NEGATIVE CONTROL PASSED: grafting
  redb (via --features persist) is rejected by the gate.` (exit 0, names `redb`).
- `cargo tree -p evocrawl -e no-dev` banned-class grep → **no banned class in default graph**;
  allowlist present: `mime v0.3.17`, `mime_guess v2.0.5`, `base64 v0.22.1`.
- `cargo clippy --all-targets` (+ `--features persist`): **ZERO new findings**. The only warning in a
  touched file (`sarif.rs:171`, `manual_contains`) is PRE-EXISTING — the identical
  `seen.iter().any(…)` line exists at `HEAD:src/detect/sarif.rs:108`, unchanged by this phase.
- Send-monopoly invariants unaffected: `review03_send_monopoly_no_direct_reqwest_in_detect`,
  `evo_send_monopoly_no_direct_reqwest_in_evo`, `bola_pass_holds_send_monopoly` all green.
- Rendered honest-label sample (via the real binary, `scan --format sarif`):
  `"message.text": "xss: taint: DOM taint flow location → innerHTML (tentative); black-box
  marker/substring, NOT server-truth execution"`, `properties.cwe: "CWE-79"`,
  `properties.fidelity: "dom-taint-marker"`, `ruleId: "xss: taint"`.

## Honest caveats
- The musl static-link / `ldd`-clean / reproducible-binary leg of BUILD-07 CANNOT run locally
  (`x86_64-linux-musl-gcc` absent; the target/ musl binary is a STALE pre-v4 artifact). It is marked
  CI-only in the gate and docs and was NOT fabricated. The faithful, load-bearing half — the
  banned-dependency-CLASS `cargo tree` gate + negative control — is fully implemented, runnable, and
  tested here.

## Records
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G26-build-test-default
  kind: phase_verification
  gates_subject: phase-26
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "cargo test -> 276 passed / 0 failed (baseline 269 + 7)"
```
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G26-build-test-persist
  kind: phase_verification
  gates_subject: phase-26
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "cargo test --features persist -> 282 passed / 0 failed (baseline 275 + 7)"
```
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G26-banned-dep-class
  kind: phase_verification
  gates_subject: phase-26
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "scripts/banned-dep-gate.sh PASS; --negative-control FIRES on redb (exit 0); cargo tree default graph carries no banned class"
```
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G26-clippy-no-new-findings
  kind: phase_verification
  gates_subject: phase-26
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "cargo clippy --all-targets (+persist): only pre-existing sarif.rs manual_contains (HEAD line 108), zero new"
```
