> **⚠⚠ SC4 GAP-CLOSURE (2026-07-21, runner P76SC4Closure):** the prior `passed` verdict (runner
> P76GapClosure) was **still inaccurate for SC4** — the driver caught a THIRD gap both prior closures
> missed. Full root-ause/fix/verification detail is in `VERIFICATION.md` (SC4 GAP-CLOSURE +
> `gate_result.gap_closure`). Summary:
>
> - **SC4 (DISCOVER-03/RT-13/locked-constraint-#7 violation at the REAL adapter send path):**
>   `discover_active` correctly decremented a SEPARATE `DiscoveryBudget` per probe — BUT
>   `probe_with_token` called `adapter.execute`, and the REAL openapi adapter's `execute` called
>   `harness.replay_as`, whose gate 4 charges the SHARED detect budget (the SAME budget XSS/IDOR
>   detection consume). ⇒ Every real discovery probe decremented BOTH DiscoveryBudget AND the
>   shared detect budget ⇒ discovery probing COULD starve XSS/IDOR detection. The existing test
>   `detect_budget_untouched_by_discovery_probing` used a `StubAdapter` whose `execute` returns
>   canned echoes (never calls `replay_as`) ⇒ the detect budget was never touched ⇒ any
>   "detect-budget untouched" assertion passed TRIVIALLY. The real-path invariant was UNTESTED.
>   (This is why two prior runners missed it: the stub hid the gap.)
> - **Fix (Option B done correctly):** (1) `execute_for_discovery` added to the `ProtocolAdapter`
>   trait (cfg-gated, default-delegates to `execute`); (2) openapi + graphql override it to call
>   `replay_as_metered` / `inject_json_read_metered` (spends the RESERVED partition, not detect
>   budget); (3) `DiscoveryBudget` wraps `EnumBudget` + exposes `as_enum_budget()`; (4)
>   `probe_with_token` calls `execute_for_discovery`; (5) `discover_active` uses `is_exhausted()`
>   (non-consuming check) — the actual spend happens inside the metered door (gate 4); (6)
>   `EnumBudget::try_spend_one` + `is_exhausted` un-gated (discover does NOT imply inject). A NEW
>   test `discover_active_never_charges_detect_budget` uses a `MeteredTrackingAdapter` (calls
>   `replay_as_metered`) and asserts BOTH reserved-spent-K_TRIALS AND detect-untouched — it FAILS
>   if `probe_with_token` is reverted to `adapter.execute` (verified).
>
> **Re-verified BAR (SC4 closure):** default 369/0, discover 509/0 (508 + 1 new invariant test),
> cfg-coverage 2/2, sha `a7753795…` (unchanged), clippy 1 pre-existing (sarif.rs:171) + 0 new,
> determinism 5/5 reliable. The shipped P76 behavior (SC1–SC4) is now genuinely sound — SC4's
> non-starving guarantee is a *mechanism* (metered door), not a stub-passing test.
# Phase 76 — SUMMARY
> **⚠ GAP-CLOSURE AMENDMENT (2026-07-21, runner P76GapClosure):** the original "Verdict: PASSED"
> below was **inaccurate in its verification evidence** — the driver's independent re-verification
> caught two gaps. Full root-cause/fix/verification detail is in `VERIFICATION.md` (GAP-CLOSURE
> AMENDMENT + `gate_result.gap_closure`). Summary:
>
> - **GAP 1 (flaky EVO-03 determinism):** `coordinator_determinism_fixed_seed_byte_identical`
>   failed ~1-in-N runs. NOT a P76 regression (P76 never touched the determinism path) — a
>   pre-existing latent wall-clock-timestamp flake since phase-28/v6.0 (`TargetRevision.first_seen`/
>   `last_confirmed` from `SystemTime::now()`; documented "NOT part of the digest"). Fix: redact the
>   volatile metadata in the determinism comparison (`tests/evo_value_gate.rs`); `revision_id` was
>   already byte-identical. Verified **10/10** in a loop.
> - **GAP 2 (cfg-coverage + E0407 `execute_for_discovery`):** the committed HEAD `9c95c94` is clean
>   **Option A** (cfg-coverage 2/2, no E0407). The failure was **uncommitted Option-B residue** — an
>   abandoned metered-door refactor left in the working tree + `stash@{0}` (trait method declared in
>   mod.rs/openapi but never finished; graphql impl absent). Fix: discarded the residue wholesale →
>   restored clean Option A (`probe_with_token` via `adapter.execute`; `DiscoveryBudget` own reserved
>   partition). No production change.
>
> **Re-verified BAR:** default 369/0, discover 508/0, cfg-coverage 2/2, sha `a7753795…`, clippy
> 1 pre-existing (sarif.rs:171) + 0 new, determinism 10/10. The shipped P76 behavior (SC1–SC4) is
> sound; the gap was in the *verification*, now corrected.


**Phase:** Active-probe discrimination + ≥2-of-3 statistical reachability + ghost-op prevention +
idempotency-FP prevention — the honesty spine for reachability.
**Requirements:** DISCOVER-03, DISCOVER-06 (full honesty matrix), DISCOVER-07; SEC-15
(destructive-gate for non-idempotent probes).
**Verdict:** ✅ PASSED — all 4 success criteria green with cargo proof; default byte-unchanged;
no `Engine::run` touch (independently verifiable, unblocks P77).

## What landed

### DISCOVER-03 (statistical reachability) — `discover_active` + the ≥2-of-3 bar
- **`src/evo/discover.rs`** (discover-gated additions):
  - **`DiscoveryBudget`** (RT-13) — a reserved `Arc<AtomicUsize>` partition mirroring
    `EnumBudget`; `new(max)` / `remaining()` / `try_spend_one() -> Result<(),
    DiscoveryBudgetExhausted>`. `max==0` ⇒ unlimited. Built fresh per `discover_active` call
    (no cross-sequence carry). **NEVER draws from the shared detect budget** (invariant test:
    `detect_budget_untouched_by_discovery_probing` asserts the harness's detect budget is
    unchanged after K=3 probes; the reserved partition spent 3/100).
  - **`reachability_verdict(token, echoes) -> ReachabilityVerdict`** — the pure ≥2-of-3
    decision. `K_TRIALS=3`, `CONFIRM_THRESHOLD=2` (fixed, pre-registered). `hits = count of
    echoes that are Some(non-empty) AND contain the exact token`; `hits≥2` ⇒ `Confirmed`;
    `hits≥1` ⇒ `Probed`; else `Unconfirmed`. **Single-observation never confirms**
    (`verdict_single_observation_never_confirms`: 1-of-1 < 2 ⇒ `Probed`).
  - **`mint_discriminator_token(seed, op_index) -> String`** — reuses the shipped `TaintGen`
    (pure function of `(seed, op_index)`, 32-hex high-entropy tail). Deterministic + unique
    per op. A stale/different-seed token cannot match (kills spoofing/coincidence +
    cross-sequence contamination).
  - **`probe_with_token(op, token, adapter, harness)`** — the sanctioned-path probe: builds
    `[("_disc", token)]` bindings → `adapter.synthesize` → `adapter.execute(&msg, harness)` →
    first observation. **NO new send-class** — rides the `realize_invoke` path verbatim.
  - **`discover_active(adapter, surface, policy, budget, harness, seed)`** — the orchestration:
    consumes `adapter.discover` (pure), classifies each candidate, mints a token, issues K=3
    probes, applies the verdict. All ops RETAINED (ghost-ops stay `Unconfirmed`, never dropped).
    Budget overdraw mid-K ⇒ `PolicyBlocked` + stop. Token is TRANSIENT (never stored on the op).

### DISCOVER-07 (idempotency-FP prevention) — RFC 7231 §4.2.2 safe-methods-only
- **`classify_probe(op) -> ProbeClass`** (pure): `GET/HEAD/OPTIONS/TRACE` ⇒ `Idempotent`;
  `POST/PUT/PATCH/DELETE` ⇒ `Mutating`; GraphQL `query` ⇒ `Idempotent`,
  `mutation`/`subscription` ⇒ `Mutating`; WS (`"WS"`) ⇒ `Mutating` (write-ish egress);
  unknown ⇒ `Unknown` (conservative ⇒ treated as Mutating). A spec-declared-`"idempotent"`
  `evidence` tag overrides a mutating method (the operator asserts re-issuing is safe).
- `discover_active` PolicyBlocks `Mutating`/`Unknown` candidates **before** probing ⇒ the K=3
  repeated-trial discriminator NEVER fires against a non-idempotent op ⇒ no false
  `Confirmed`/`EffectLink`. Test `active_non_idempotent_post_is_policy_blocked_never_probed`
  asserts the stub's `execute` was called **0 times** for a POST candidate.

### DISCOVER-06 (full honesty matrix) — the typed `DiscoveryEvidence` axis
- **`src/protocol/mod.rs`** — new closed `DiscoveryEvidence` enum (cfg-gated):
  `Confirmed`/`Probed`/`Inferred`/`Unconfirmed`/`PolicyBlocked`/`Unavailable`
  (**NO `TraceInferred`** — RT-07 anti-inference guard). `#[default] Unconfirmed`.
- **`RecoveredOperation.evidence_status: DiscoveryEvidence`** (cfg-gated, `#[serde(default)]`
  ⇒ RT-03 cross-feature compat; default `Unconfirmed`). Orthogonal to SOURCING
  (`DiscoveryProvenance`). P75 normalize stamps `Inferred` (the schema was inferred); P76
  `discover_active` stamps `Confirmed` (≥2-of-3 witness) / `Probed` / `Unconfirmed` /
  `PolicyBlocked`.
- Firing negative control `honesty_matrix_renders_every_status` exercises the full lattice;
  `discovery_evidence_has_no_trace_inferred_variant` asserts no TraceInferred variant.

### SEC-15 (destructive-gate + state-pollution isolation + hygiene)
- The destructive-gate for non-idempotent probes IS the `classify_probe` ⇒ `PolicyBlocked`
  path (DISCOVER-07). No `--allow-destructive` flag wired at this layer (the policy's
  `allow_active_probe` gates ALL active probing; the idempotency classification is the
  method-level gate).
- `detect_budget_untouched_by_discovery_probing` — the reserved-budget invariant (RT-13).
- `no_discriminator_token_leaks_into_findings` — the token is transient; no op field contains it.
- `no_cross_sequence_contamination_fresh_budget_and_token` — fresh `DiscoveryBudget` + fresh
  seed ⇒ fresh token ⇒ byte-identical results at the same seed; a different seed ⇒ a different
  token (a prior-sequence token cannot match).

### Adapter `execute` overrides (§9.2 contract completion for v13)
- **openapi**: `execute` (cfg-gated) builds a `Candidate` + calls `Harness::replay_as` (the
  same door `confirm_reachable` uses); threads the `_disc` binding onto the URL as a query
  param for GET-class methods (so a reflecting endpoint echoes it); observes the body.
- **graphql**: `execute` calls `Harness::inject_json_read` (read-classified POST door — the
  same door `exercise` uses); extracts the `query` doc + re-injects at the `query` key.
- **ws**: `execute` calls `Harness::ws_send` (the SOLE WS egress); observes the frames.
- All three call the SAME sanctioned doors — **NO new send-class, NO new Harness door**. The
  default-empty stub is preserved under proto-only (byte-unchanged).

## Gate results

| Gate | Command | Result |
|------|---------|--------|
| default `cargo build` | `cargo build` | ✅ clean |
| discover `cargo build` | `cargo build --features discover` | ✅ clean |
| default `cargo test` | `cargo test` | ✅ 369 passed (unchanged from P75) |
| discover `cargo test` | `cargo test --features discover` | ✅ 509 passed (476 P75 + 33 `discover_active`) |
| discover+proto explicit | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` | ✅ 509 passed |
| nm cfg-coverage | `cargo test --test discover_cfg_coverage` | ✅ 2/2 (markers +7 P76 symbols) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| sec_regression | `cargo test --test sec_regression` | ✅ 8/8 |
| sec_regression fires | `cargo test --features test-bypass --test sec_regression` | ✅ 3 FAILED (controls fire) |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif.rs:171), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif.rs:171), 0 new |

## Recorded decisions (CONTEXT.md §recorded-decisions)

- **P76-statistical-bar** — K=3, ≥2-of-3 identical non-empty echo (containment of the full
  high-entropy token), fixed/not-tunable.
- **P76-idempotency-classification** — RFC 7231 §4.2.2 safe-methods-only (GET/HEAD/OPTIONS/
  TRACE); PUT/DELETE are HTTP-idempotent but MUTATING ⇒ PolicyBlocked; GraphQL query safe,
  mutation/subscription mutating; WS mutating.
- **P76-discovery-budget** — reserved partition wrapping `EnumBudget`; the per-probe spend happens
  at the REAL metered send door (`replay_as_metered` / `inject_json_read_metered`, gate 4), NOT at
  the orchestration layer; overdraw ⇒ PolicyBlocked; max==0 unlimited; fresh per call. (SC4
  gap-closure: `execute_for_discovery` routes through the metered door, so the shared detect budget
  is NEVER charged.)

## Seam-tension resolution (no fork)

The trait `discover(surface, policy)` is **synchronous + pure** by the §9.2 contract (no
`Harness` in its signature). So P76's active-probe confirmation is a NEW **async free fn**
`discover_active` in `src/evo/discover.rs` (sibling to the shipped async `realize_invoke`),
which CALLS `adapter.discover` to get candidates + issues K=3 probes via `probe_with_token`
(synthesize → execute → harness). This follows the shipped `enrich_surface`/`confirm_reachable`
precedent (async wrapper around a pure recovery method). The trait `discover` stays pure —
the *discover path* issues the probes; the *method* stays pure (the architectural truth).

## Files

### Modified (discover-gated additions; always-compiled edits are `#[cfg]`-gated)
- `src/protocol/mod.rs` — `DiscoveryEvidence` enum + cfg-gated `evidence_status` field.
- `src/evo/discover.rs` — the active-probe engine (`DiscoveryBudget`, `ProbeClass`,
  `classify_probe`, `ReachabilityVerdict`, `reachability_verdict`, `mint_discriminator_token`,
  `probe_with_token`, `discover_active`, `K_TRIALS`/`CONFIRM_THRESHOLD` consts) +
  `realize_invoke` stub-op `evidence_status`.
- `src/evo/mod.rs` — re-export the P76 symbols.
- `src/protocol/openapi.rs` — `execute` override + `extract_disc` helper + normalize
  `evidence_status = Inferred`.
- `src/protocol/graphql.rs` — `execute` override + normalize `evidence_status = Inferred`.
- `src/protocol/ws.rs` — `execute` override + normalize `evidence_status = Inferred`.
- `tests/discover_engine.rs` — added `evidence_status` to 2 explicit constructions.
- `tests/discover_substrate.rs` — added `evidence_status` to 1 explicit construction.
- `tests/discover_cfg_coverage.rs` — extended `DISCOVER_MARKERS` (+7 P76 symbols).

### New tests
- `tests/discover_active.rs` — 32 tests (`#![cfg(feature = "discover")]`): pure logic
  (verdict × 8, classify_probe × 6, budget × 2, token × 3) + stub-adapter integration
  (discover_active: Confirmed/Probed/Unconfirmed/PolicyBlocked, ghost-op retained,
  single-obs never confirms, budget overdraw, passive-only, detect-budget untouched,
  no token leak, no cross-sequence contamination, honesty-matrix negative control,
  anti-inference no-TraceInferred).

## Honesty note

- DISCOVER-03/06/07 + SEC-15-destructive-gate are TICKED here.
- DISCOVER-05 (loop closure) is NOT ticked — P77 (no `Engine::run` touch here).
- OUT-16 (rendering the two axes in JSON/NDJSON/SARIF) is NOT ticked — P79 (P76 adds the typed
  `DiscoveryEvidence` field; P79 renders it).
- SEC-15 final (close-phase security review + full state-pollution audit) is NOT ticked — P79.
  P76 ships the destructive-gate + reserved-budget + run-scoped-token isolation mechanisms.
- The fresh-cookie-jar-per-sequence is a harness/identity concern P77 wires; P76's isolation
  contribution is the reserved `DiscoveryBudget` (per-call) + run-scoped discriminator token
  (per-seed) — proven by `no_cross_sequence_contamination_fresh_budget_and_token`.
