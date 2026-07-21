# Phase 74 — Code Review Gate

Independent code review of the v13.0 discovery **substrate** (types + traits + pure
functions). Reviewer role: `anvil-code-reviewer`.

## Scope reviewed

- `src/evo/discover.rs` — `OpReveal`/`OpRevealMap` trait + `NoOpRevealMap`/`StaticOpRevealMap`
  stubs, `parse_op_ref`/`parse_bindings`/`parse_simple_json_object`/`parse_key_value`/`unquote`,
  `dependency_ordered_op`, `producer_before_consumer_holds`, `realize_invoke` (schema-blind).
- `src/evo/mod.rs:35-36` — `#[cfg(feature = "discover")] pub mod discover;` (module gating).
- `src/evo/gene.rs` — `Action::Invoke` submit-class variant (per SUMMARY, DISCOVER-04).
- `src/protocol/mod.rs:151-242` — `DiscoveryProvenance` / `RecoveredOperation` (DISCOVER-06 type guard).

## Findings

- **cfg-gating: correct.** The module is `#[cfg(feature = "discover")]`; every new
  `RecoveredOperation` field (`provenance`, `inferred_schema`, `evidence_status`) is
  `#[cfg(feature = "discover")]` + `#[serde(default, …)]`, so a `proto`-only reader tolerates
  records and the default build is byte-neutral. Verified `cargo check` (default) EXIT=0 and
  `cargo check --features discover` EXIT=0.
- **No panics / unwraps on external data.** `grep unwrap|expect|panic!|[0]|unreachable!` over
  `discover.rs` returns ZERO matches. All parse helpers use `?` / `let-else` / `.ok()` and
  return empty/None on malformed input (`parse_simple_json_object`, `parse_key_value`, `unquote`).
- **Send monopoly held.** `realize_invoke` rides `adapter.synthesize` → `adapter.execute(&msg, harness)`
  verbatim (discover.rs:468-469); no direct client. The `#[cfg(feature="test-bypass")]`
  negative control `_discover_bypass_direct_send` is correctly gated (never in prod/regular-test builds).
- **Honesty: no `TraceInferred` variant** on `DiscoveryProvenance` (protocol/mod.rs:165) — the
  RT-07 anti-inference guard is a compile-time closed enum.
- **Purity/determinism:** `dependency_ordered_op` is RNG-free and order-preserving; the P74
  stub `realize_invoke` builds a schema-blind `RecoveredOperation` with honest defaults
  (`reachable:false`, `provenance:Observed`, `evidence_status:Unconfirmed`).

No material defects. Substrate is additive and honest.

## Records

```yaml
gate_result:
  record_author: anvil-code-reviewer
  accountable_owner: engineer
  id: p74-codereview-v13
  kind: implementation_gate
  gates_subject: phase-74
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  no_material_findings: true
  method:
    - "read src/evo/discover.rs (OpRevealMap trait, parse_* helpers, realize_invoke, dependency_ordered_op)"
    - "verified module gating src/evo/mod.rs:35-36 (#[cfg(feature=discover)] pub mod discover)"
    - "grep unwrap/expect/panic!/index/unreachable over discover.rs => 0 matches (no panics on external data)"
    - "reviewed src/protocol/mod.rs:151-242 DiscoveryProvenance/RecoveredOperation (no TraceInferred, serde defaults for cross-feature compat)"
    - "cargo check (default) EXIT=0; cargo check --features discover EXIT=0"
```
