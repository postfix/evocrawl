# Phase 76 — Code Review Gate

Independent code review of the **active-probe reachability** spine (DISCOVER-03/06/07, SEC-15,
RT-13) + the reserved discovery-budget partition. Reviewer role: `anvil-code-reviewer`.

## Scope reviewed

- `src/evo/discover.rs:825-1123` — `DiscoveryBudget`/`DiscoveryBudgetExhausted`, `ProbeClass`,
  `classify_probe`, `reachability_verdict`/`ReachabilityVerdict`, `mint_discriminator_token`,
  `probe_with_token`, `discover_active`.
- `src/protocol/mod.rs:344-366` — `execute_for_discovery` trait default.
- `src/protocol/openapi.rs:760-798` (`replay_as_metered` route) + `graphql.rs:232`
  (`inject_json_read_metered` route).

## Findings

- **[HIGH — RESOLVED/DISPOSITIONED] budget-partition bypass at the real send path.** During this
  phase the driver caught a real defect (VERIFICATION.md "SC4 GAP-CLOSURE"): `probe_with_token`
  originally called `adapter.execute`, whose real openapi impl routed through `harness.replay_as`
  — gate 4 of which charges the **shared detect budget**. So every real discovery probe
  decremented BOTH `DiscoveryBudget` and the shared budget ⇒ probing could starve XSS/IDOR
  detection (RT-13 / locked-constraint #7 violation). **Disposition: fixed and verified present
  in current code.** `probe_with_token` now calls `adapter.execute_for_discovery(&msg, harness,
  budget.as_enum_budget())` (discover.rs:1024-1026); the openapi override routes through
  `replay_as_metered(owner, &candidate, budget)` (openapi.rs:786-788) and graphql through
  `inject_json_read_metered(..., budget)` — gate 4 spends from the RESERVED partition only. The
  default `execute_for_discovery` (protocol/mod.rs:358-366) delegates to `execute` but is reached
  only by non-probing/stub adapters and ws (which is `PolicyBlocked` upstream), never by a live
  probe. No further action.
- **Ghost-op prevention correct.** `reachability_verdict` requires ≥2-of-3 full-token
  containment on non-empty bodies (discover.rs:960-975); a single observation yields `Probed`,
  never `Confirmed`. `discover_active` retains ALL ops: passive-only ⇒ `Unconfirmed`/`Inferred`
  kept; non-idempotent ⇒ `PolicyBlocked`; 0-echo ⇒ `Unconfirmed` — never dropped.
- **Destructive gate honest.** `classify_probe` gates on **read-only safe method** (GET/HEAD/
  OPTIONS/TRACE, GraphQL `query`), NOT HTTP-idempotent; PUT/DELETE ⇒ `Mutating`; unknown ⇒
  `Unknown` ⇒ `PolicyBlocked` (conservative). No false `Confirmed` path for mutating ops.
- **Overdraw handling.** Non-consuming `is_exhausted()` pre-check before each trial + the actual
  spend inside the metered door ⇒ exactly-one decrement per trial, no double-charge; overdraw ⇒
  `PolicyBlocked` + stop (neutral, no further send). `max==0` ⇒ unlimited.
- **SEC-15 hygiene.** Token is transient (`_disc` binding minted per op via `TaintGen`, checked,
  discarded — never stored on the op ⇒ no token leaks into findings). Budget built fresh per
  `discover_active` call (no cross-sequence carry).
- **Send monopoly held; no unwraps.** Failed/gate-denied send ⇒ `Err(_) => Vec::new()` (honest
  miss). `cargo check --features discover` EXIT=0.

The one real defect surfaced in this phase was root-caused and fixed within the phase; the fix
is present and correct in the reviewed tree. Gate passes with the finding dispositioned RESOLVED.

## Records

```yaml
gate_result:
  record_author: anvil-code-reviewer
  accountable_owner: engineer
  id: p76-codereview-v13
  kind: implementation_gate
  gates_subject: phase-76
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  no_material_findings: false
  method:
    - "read src/evo/discover.rs:825-1123 (DiscoveryBudget, classify_probe, reachability_verdict, discover_active, probe_with_token)"
    - "traced budget routing: probe_with_token -> execute_for_discovery -> replay_as_metered/inject_json_read_metered (openapi.rs:786-788, graphql.rs:232)"
    - "confirmed default execute_for_discovery (protocol/mod.rs:358-366) delegates to execute but is only reached by non-probing/stub/ws(PolicyBlocked) adapters"
    - "verified ghost-op prevention: reachability_verdict >=2-of-3 full-token containment; discover_active retains all ops (Unconfirmed/PolicyBlocked/Inferred)"
    - "confirmed classify_probe gates read-only-safe-method (not HTTP-idempotent); unknown => PolicyBlocked"
    - "cargo check --features discover EXIT=0"
```

```yaml
finding:
  record_author: anvil-code-reviewer
  accountable_owner: engineer
  id: p76-f1-budget-partition-bypass
  subject_ref: src/evo/discover.rs
  finder: anvil-code-reviewer
  kind: implementation_defect
  severity: high
  statement: "Discovery probe once charged the shared detect budget via adapter.execute -> replay_as (RT-13 starvation risk). RESOLVED before ship: probe_with_token -> execute_for_discovery -> replay_as_metered(...,budget) (src/evo/discover.rs:1024-1026, src/protocol/openapi.rs:786-788); the reserved partition is the only budget charged at the live probe path. Verified present in the reviewed tree."
  disposition: resolved
```
