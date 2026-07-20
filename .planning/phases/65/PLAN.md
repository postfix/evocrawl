# Phase 65 — PLAN (Foundation, honesty spine & module scaffold)

**Goal:** Land all shared v11 substrate (BUILD-21). Mirrors v9 P53 / v10 P60. Grounded centerpiece
symbols (verified at HEAD, cited). Splits cleanly into three sub-plans executed in order.

## Sub-plan A — feature + module + budgets + honest_status delegate + carrier

### A1. `Cargo.toml` — the `bizlogic` feature
Add after the `authvuln` feature def (`Cargo.toml:198`), mirroring it:
```toml
bizlogic = ["inject", "proto", "proto-openapi", "proto-soap"]
```
Feature-COMPOSITION only — no `dep:` edges (oas3/quick-xml already optional under proto-openapi/
proto-soap). `default = ["jstier2"]` is untouched ⇒ default graph byte-unchanged. Verified precedent:
`authvuln = ["inject","proto","dep:base64","dep:cookie","dep:sha2","dep:ring"]` (the dep edges are
authvuln-specific; bizlogic needs NONE — it reuses inject/proto/proto-openapi/proto-soap only).

### A2. `src/capability.rs` — ADD `honest_status` (the delegate target)
The module is gated `#[cfg(any(feature="proto",feature="inject"))]` (`lib.rs:55-56`) ⇒ the fn compiles
exactly when `CapabilityStatus` does; NO new cfg attribute on the fn. Add (body lifted verbatim from
`authvuln/coverage.rs:25-42`):
```rust
/// The canonical honest-status decision — the ONE shared impl (v9 AUTHVULN-03 + v11 bizlogic).
/// Precedence (most-informative gate first): precondition_absent ⇒ Unavailable;
/// destructive_gated_off ⇒ PolicyBlocked; observational ⇒ Degraded; fired_hit ⇒ Supported;
/// else NotObserved. Never a false-clean; never an omitted row.
pub fn honest_status(precondition_absent, destructive_gated_off, observational, fired_hit: bool)
    -> CapabilityStatus { ... }
```
Keep the authvuln cfg-coverage marker `honest_status` valid (default ⇒ capability.rs absent ⇒ marker
absent; authvuln ⇒ present). **One impl.**

### A3. `src/detect/authvuln/coverage.rs` — DELEGATE (thin re-export)
Replace the body of `pub fn honest_status` with `crate::capability::honest_status(...)` (one-line
delegate). All existing call sites (`super::coverage::honest_status`, the six families) resolve
unchanged. Keep the `#[cfg(test)]` precedence/string-discipline tests — they now exercise the delegate
and ARE the byte-identity guarantee (status ⇒ wire label).

### A4. `src/surface.rs` — the carrier type (proto-gated, the honesty spine)
Add (mirroring `RestOperation`'s `#[cfg(feature="proto")]` + Eq-only fields):
- `pub enum InvariantSource { Declared, SpecDerived }` — NO trace-inferred variant (type-level
  anti-inference; BIZLOGIC-08's firing guard lands P66 atop this).
- `pub enum InvariantKind { NumericBounds, NonNegative, EnumOrRole, CrossField }` — the four families.
- `pub struct DeclaredInvariant { method, path, field: String, kind: InvariantKind, source:
  InvariantSource }` — the carrier. P66 (BIZLOGIC-01/02/03) populates it; P65 ships the carrier only.

### A5. `src/report.rs` — the additive `declared_invariants` field
On `AttackSurface` (after `asyncapi_channels`, `report.rs:323`), mirroring the other proto fields:
```rust
#[cfg(feature = "proto")]
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub declared_invariants: Vec<crate::surface::DeclaredInvariant>,
```
Byte-stable (default ⇒ field absent; proto-on + empty ⇒ omitted). Also add the init line to the
`from_report` constructor (`report.rs:384`) and the `sample()` test helper (`report.rs:601`) — both
gated `#[cfg(feature="proto")]`.

### A6. `src/detect/bizlogic/` — the four-part module (all `#[cfg(feature="bizlogic")]`)
- `budget.rs` — `BIZLOGIC_FAMILIES = &["numeric-bounds","non-negative","enum-role","cross-field"]`;
  `DEFAULT_PER_FAMILY_PROBES = 64`; `DEFAULT_PER_FAMILY_WITNESSES = 64`; `FamilyBudgets` with per-family
  `FamilyPartition { probes: EnumBudget, witnesses: EnumBudget }` (the `witnesses` partition is the
  [RT:observe-budget-free] option-2 reserved witness budget; call-site rate-limiting, NO new door).
  Accessors: `with_defaults()`, `for_family(family) -> Option<&FamilyPartition>`,
  `probe_budget(family)`, `witness_budget(family)`. Mirrors `authvuln/budget.rs:32-58` (v7/v9 lists
  byte-unchanged — separate struct).
- `coverage.rs` — re-export `inject::coverage::FamilyCoverage`; thin `honest_status` re-export from
  `crate::capability` (bizlogic does NOT pull authvuln).
- `reserved.rs` — `ReservedBizlogicDetector { name, cwe }` impl `Detector`: `candidates()`=∅,
  `run()`=∅, `family_coverage()` ⇒ ONE row `Unavailable` via `crate::capability::honest_status(true,
  false, false, false)` with note "no sourced invariants (declarations/spec) — family Unavailable;
  oracle lands P67/P68". `RESERVED_FAMILY_CWES` = all four (none implemented yet):
  `numeric-bounds`→CWE-1284, `non-negative`→CWE-1284, `enum-role`→CWE-20, `cross-field`→CWE-20
  (CWE-20/1284/681 only; never CWE-840). `reserved_detectors() -> Vec<Box<dyn Detector>>` returns all
  four. Mirrors `authvuln/reserved.rs:22-80`.
- `mod.rs` — `pub mod budget/coverage/reserved`; re-exports; the `#[cfg(feature="test-bypass")] pub
  async fn _bizlogic_bypass_direct_send` grandchild negative control (mirrors `authvuln/mod.rs:53-58`).

### A7. `src/detect/mod.rs` — wire the module
`#[cfg(feature="bizlogic")] pub mod bizlogic;` (after the `authvuln` line, `mod.rs:76`).

### A8. `src/main.rs` — register the four reserved detectors
`#[cfg(feature="bizlogic")] { for d in crate::detect::bizlogic::reserved::reserved_detectors() {
registry.register(d); } }` (mirrors `main.rs:889-891`).

## Sub-plan B — PATH-AWARE sec_regression tripwire + per-module control ([RT:send-monopoly-coverage-tripwire])

### B1. `tests/sec_regression.rs` — make `review03` coverage assertion PATH-AWARE
Replace the basename `BTreeSet` (`sec_regression.rs:286-295`) with a RELATIVE-path set:
`p.strip_prefix(detect_dir)` ⇒ `"idor.rs"`, `"bizlogic/mod.rs"`, `"authvuln/cors.rs"`, etc. Required set
(top-level unchanged + the four bizlogic files as relative paths): `idor.rs`, `harness.rs`, `xss.rs`,
`sarif.rs`, `bizlogic/mod.rs`, `bizlogic/budget.rs`, `bizlogic/coverage.rs`, `bizlogic/reserved.rs`.
This uniquely matches `src/detect/bizlogic/mod.rs` (basenames would match ANY `mod.rs`).

### B2. `tests/sec_regression.rs` — per-module control-existence assertion
Add a per-module check (within review03 or a sibling test): assert at least one scanned file under
`bizlogic/` contains the token `_bizlogic_bypass_direct_send` (per-module control existence, not just
the global `_bypass_direct_send`). Runs on default `cargo test` (reads SOURCE — the cfg-gated control
text is always present on disk).

## Sub-plan C — cfg-coverage gate + cargo-tree + clippy + the ~33 AttackSurface literal update

### C1. `tests/bizlogic_cfg_coverage.rs` — the nm cfg-coverage gate (mirrors authvuln_cfg_coverage.rs)
NOT feature-gated (runs on default `cargo test`). `BIZLOGIC_MARKERS = &["ReservedBizlogicDetector",
"bizlogic_family_partitions"]` — wait, finalize empirically: build default rlib ⇒ assert NONE present;
build `--features bizlogic` rlib ⇒ assert ALL present (negative control, non-vacuous). Hermetic
target-dirs. (The marker set is verified against real `nm` output at execute time; `FamilyBudgets` is
avoided as a marker because authvuln has a same-named type — substring collision — so a distinctive
bizlogic-only symbol is used.)

### C2. cargo-tree before==after
`cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
(captured at HEAD before any edit). bizlogic adds no crate.

### C3. clippy == HEAD baseline (zero new)
`cargo clippy --all-targets` warnings == HEAD count.

### C4. the ~33 AttackSurface literal-construction update ([RT:attacksurface-literal-construction])
Insert `#[cfg(feature = "proto")] declared_invariants: Vec::new(),` as the last field of every
`AttackSurface { … }` literal across `src/report.rs` (2 sites: from_report + sample) + 32 test files
(mechanical sweep, brace-aware insert; verified by `cargo build --tests --all-features --no-run`).

## Verification gates (phase close)
1. `cargo test` (default) green @ 360 + documented delta (bizlogic_cfg_coverage 2 + sec_regression
   per-module assertion; net delta documented).
2. `cargo test --features bizlogic` green (reserved detectors register; honest Unavailable coverage;
   FamilyBudgets partition isolation; honest_status delegate).
3. nm cfg-coverage 2/2 (default clean; `--features bizlogic` non-vacuous).
4. cargo-tree before==after sha256.
5. clippy == HEAD baseline.
6. sec_regression fires under `--features test-bypass` (the `_bizlogic_bypass_direct_send` control is
   detected ⇒ FAIL, proving the grandchild scan catches a bizlogic bypass).
7. honest_status golden-output: authvuln coverage rows byte-identical before/after the delegate.

## Build sequence
A (substrate) → B (tripwire) → C (gates + literal sweep) → verify all 7 gates → SUMMARY + VERIFICATION.
