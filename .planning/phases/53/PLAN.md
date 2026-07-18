---
author: architect
responsible: architect
phase: 53
milestone: v9.0
status: ready
parent_artifacts:
  - .planning/phases/53/CONTEXT.md
---

# Phase 53 — PLAN (Foundation & honesty spine)

## Steps
1. **Cargo.toml (AUTHVULN-01, [RT:dep-graph]).** Add `cookie = {version="0.18.1", optional=true}` (already in
   Cargo.lock). Add feature `authvuln = ["inject","proto","dep:base64","dep:cookie","dep:sha2"]`. Verify
   `cargo tree -e no-dev` default graph + `Cargo.lock` byte-unchanged; `cargo build --features authvuln` links.
2. **`src/detect/authvuln/` module** (mirrors `inject/`), all `#[cfg(feature="authvuln")]` via the parent
   `pub mod authvuln` in `detect/mod.rs`:
   - `budget.rs`: `AUTHVULN_FAMILIES: &[&str] = ["jwt","oauth","session-fixation","csrf","cors","mass-assignment"]`
     + `DEFAULT_PER_FAMILY_PROBES` + `FamilyBudgets` reusing `harness::EnumBudget` (verbatim inject pattern).
   - `coverage.rs`: reuse `inject::coverage::FamilyCoverage` (re-export); add the canonical status mapping
     helper `honest_status(precondition_absent, observational, destructive_gated_off, fired_hit) ->
     CapabilityStatus` + unit tests enforcing the AUTHVULN-03 mapping + string discipline.
   - `reserved.rs`: `ReservedAuthvulnDetector{name,cwe}` impl `Detector` (candidates=∅, run=∅,
     `family_coverage` ⇒ `NotObserved` honest note); `RESERVED_FAMILY_CWES` (6 pairs) + `reserved_detectors()`.
   - `mod.rs`: `pub mod {budget,coverage,reserved}`; `pub use` the two; the
     `#[cfg(feature="test-bypass")] pub async fn _authvuln_bypass_direct_send(url:&str)` grandchild control
     (EXACT `#[cfg(feature = "test-bypass")]` attr line).
   - `detect/mod.rs`: `#[cfg(feature="authvuln")] pub mod authvuln;` + a `#[cfg(feature="authvuln")]` re-import
     for the registry if needed. Detector `family_coverage` default trait method is already `inject`-gated
     (authvuln⇒inject) so no trait change.
3. **retain_headers additive (AUTHVULN-02, [RT:hdr]).** Replace the fn-local `const RETAINED` with a
   whole-const cfg pair: `#[cfg(not(feature="authvuln"))] const RETAINED: &[&str] = &[location,set-cookie,
   content-type,content-length];` and `#[cfg(feature="authvuln")] const RETAINED: &[&str] = &[…4 default…,
   access-control-allow-origin,access-control-allow-credentials,vary];`. Zero other line changes.
4. **JWT baseline-token accessor ([RT:jwt-token]).** `#[cfg(feature="authvuln")] impl AuthContext { pub fn
   baseline_bearer_token(&self) -> Option<String> }` (Auth::Bearer→clone; Auth::OAuth2→oauth_token cell read,
   non-empty; else None) in `src/auth.rs`; `#[cfg(feature="authvuln")]` passthrough on `Identity` in harness.rs.
   Doc: in-process only, never in output (SEC-02).
5. **main.rs registration.** After the `#[cfg(feature="oast")]` block, add `#[cfg(feature="authvuln")] {
   for d in crate::detect::authvuln::reserved::reserved_detectors() { registry.register(d); } }`.
6. **Local gates:**
   - `tests/authvuln_cfg_coverage.rs` (mirror `inject_cfg_coverage.rs`): `AUTHVULN_MARKERS`
     (`ReservedAuthvulnDetector`, `reserved_detectors`, `baseline_bearer_token`, `AUTHVULN_FAMILIES`,
     `_authvuln_bypass_direct_send`); default rlib has none; `--features authvuln` rlib has them (negative
     control). Net-free `cargo build`+`nm`.
   - `tests/banned_dep_gate.rs`: add `build17_authvuln_graph_carries_no_banned_dependency_class` (`--features
     authvuln` graph banned-class-clean AND adds no crate vs default).
   - `tests/authvuln_send_monopoly.rs`: assert `src/detect/authvuln/` is walked (recursive scan grounding); the
     `_authvuln_bypass_direct_send` control present; under `test-bypass` it FIRES (grandchild proof).
   - Net-free `tests/authvuln_scaffold.rs`: 6 reserved detectors `--scan`-selectable, honest `NotObserved`
     coverage, deterministic bounded per-family budgets with no cross-family/inject/oast starvation.

## Acceptance (observable)
- `cargo build` (default) + `cargo build --features authvuln` + `cargo test` (default) + `cargo test --features
  authvuln` all green; default `-e no-dev` graph + `Cargo.lock` byte-unchanged (no new crate).
- nm cfg-coverage: default rlib has NO authvuln-only symbol; `--features authvuln` rlib HAS them (control not
  vacuous). retain_headers behavior test asserts BOTH directions exactly.
- banned-dep BUILD-17 green on the authvuln graph; send-monopoly `review03` green (default) + FIRES under
  `--features test-bypass` incl. the `authvuln/` grandchild control.
- 6 reserved detectors `--scan`-selectable, report honest `NotObserved`; canonical coverage mapping +
  budget-isolation tests green. JWT baseline-token accessor exists (cfg authvuln), absent from all output.
