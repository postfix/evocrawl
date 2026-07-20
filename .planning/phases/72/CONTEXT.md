---
phase: 72
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
milestone: v12.0
requirements: [MULTISTEP-05, MULTISTEP-06]
---

# Phase 72 — Context (Discuss)

## Goal

The second real oracle family: **source-to-sink chains** — deterministic-sentinel
plant→observe→correlate over the P70 `TaintChainRegistry`, generalized to non-XSS sinks.
Replaces the 5 P70 reserved `chain-*` detectors with REAL oracles delivering MULTISTEP-05/06.

## Substrate consumed (P70 shipped d118be0, P71 shipped MULTISTEP-01/03/04/07)

- `src/detect/multistep/reserved.rs` — `TaintChainRegistry` (`DashMap<String, PendingChain>`
  + take-on-correlate dedup), `ChainToken { marker }` (NOT `MintedToken`), `PendingChain`
  (fully-generic correlation record carrying family/kind/cwe/confidence/sink_url/note),
  `drain_and_correlate_chains` (NEW synchronous function — observes via a caller closure,
  NO async, NO `Collaborator`), `ChainCorrelation { marker, sink_url, evidence }`.
- `src/detect/multistep/budget.rs` — `FamilyBudgets` with ALL 6 partitions pre-registered
  (each has a reserved `witness_budget` for `Harness::observe` readbacks — no new Harness door).
- `src/detect/multistep/coverage.rs` — `FamilyCoverage` + shared `honest_status`.
- `src/surface.rs` — `DeclaredFlow { id, source, steps, variants }` + `Step { id, order,
  method, url, field, body, privileged, prerequisites, auth_transition, witness }` +
  `WitnessSpec { readback_url }` (P71 populated all of this).
- `Harness::inject` / `Harness::inject_as` — the EXISTING probe door (FormField/JsonBody locus
  → `inject_as_gated`, gate chain inherited). P72 plants via THIS door — NOT `replay_flow`
  (auth-transition-only per [RT:replay-flow-not-generalizable]; P72 rides the baseline-
  authenticated `self.identity`).
- `Harness::observe` — the GET-only readback door (rate-limited by the reserved `witness_budget`,
  spent at the call site before observe — no new Harness door, [RT:observe-budget-free] option 2).
- `crate::evo::default_executor::TaintGen` — the shipped run-scoped marker minter
  (`mint_markers(seed)` / `next_marker(source)` — splitmix64, 32-hex high-entropy tail).
  P72 reuses `TaintGen` verbatim (standing invariant: "Chain sentinels + workflow probe markers
  reuse `TaintGen::mint_markers` verbatim").

## Design forks resolved

### [FORK:chain-plant-destructive] — RESOLVED

**Planting at a mutating source is `PolicyBlocked` without `--allow-destructive`.** A source-
to-sink chain plants a sentinel at a source endpoint via `Harness::inject`. When the source
endpoint uses a mutating method (POST/PUT/PATCH/DELETE), the plant is intrinsically state-
changing — exactly like the P71 workflow privileged-step probes and the v9 mass-assignment
acceptance probe. The EXISTING gate 2 (method gate, `harness.rs:408-418`) enforces this: without
`allow_destructive`, a destructive-method plant returns `HarnessError::MethodDenied` neutrally
(no request leaves, budget intact), and the family honestly reports `PolicyBlocked`.

**GET/read-only sources fire regardless.** A chain sourced from a GET endpoint (e.g. a URL
parameter echoed into a stored field via a GET-triggered side effect) is read-safe and fires
without `--allow-destructive`. The gate 2 check is method-based: `GET` passes, `POST`/`PUT`/
`PATCH`/`DELETE` needs the flag.

This is the mass-assignment precedent verbatim (v9 P57): the write is destructive-gated by
construction; the oracle never bypasses the gate; `PolicyBlocked` is the honest status for a
family whose probes are all gated off. `gate_result: chain_plant_destructive_resolved`.

### [FORK:storedxss-dedup] — RESOLVED by [RT:storedxss-double-report-real]

**`chain-xss` is DROPPED.** The v2 `xss.rs` stored-XSS detector already does plant→observe for
XSS (CWE-79) and emits `Finding { kind: "xss", cwe: 79, confidence: Firm }`. The chain registry's
XSS-class correlation is an INTERNAL delegation, NOT a separate finding. P72 ships 5 chain
detectors: `chain-sqli`/`chain-cmdi`/`chain-ssrf`/`chain-redirect`/`chain-authz`. The P70
reserved detector set already dropped `chain-xss` (6 families, not 7). No action beyond NOT
creating a `chain-xss` detector.

### Per-sink execution witness (generalizes v8 `ConfidenceRule::ByProtocol`)

Each sink class has its OWN execution witness for Firm — this is the v8 `ConfidenceRule::ByProtocol`
generalization (SSRF: HTTP callback ⇒ Firm, DNS-only ⇒ Tentative; generalized to: each class has
its own Firm signal). Reflection-only (marker surfaced but no execution witness) ⇒ **Degraded**.

| Class | CWE | Plant payload | Execution witness (Firm) | Reflection-only |
|-------|-----|--------------|--------------------------|-----------------|
| chain-sqli | 89 | `marker'` (syntax break) | DBMS error regex match in sink response (v7 `SQL_ERRORS` corpus) | Degraded |
| chain-cmdi | 78 | `;echo m{r1}$(({a}*{b}))m{r2}` (arithmetic canary, seeded operands) | `m{r1}{product}m{r2}` in sink response (shell computed the product) | Degraded |
| chain-ssrf | 918 | `http://127.0.0.1:{port}/{marker}` (URL the server fetches) | HTTP callback log shows the marker (v8 OAST callback, net-free mock) | Degraded |
| chain-redirect | 601 | `evoredir{marker}.invalid` (off-origin canary host, RFC 6761) | sink `Location` header host == canary (v7 `retain_headers`) | Degraded |
| chain-authz | 639 | `marker` (as an object reference / comment body) | marker surfaces in a privileged/admin context (v5+v2 IDOR privilege boundary) | Degraded |

### Sink-class declaration

The flow model's `WitnessSpec` is extended with an optional `sink_class: Option<String>` (values:
`"sqli"` | `"cmdi"` | `"ssrf"` | `"redirect"` | `"authz"`). When present, the corresponding
`chain-*` detector checks its per-class execution witness at the sink. When absent, only marker
reflection is checked (Degraded). This is an additive field on a `multistep`-gated type —
byte-unchanged default.

## Send-monopoly (SEC-14)

- **Plant probes**: `Harness::inject` (FormField/JsonBody locus → `inject_as_gated`, the EXISTING
  door) with the baseline-authenticated identity — NOT `replay_flow`.
- **Sink observations**: `Harness::observe` (GET readback), rate-limited by `witness_budget`
  (spent at the call site — no new Harness door).
- **Registry correlation**: `drain_and_correlate_chains` (synchronous, NO async, NO
  `Collaborator` — a caller-supplied closure does the observe).
- **ZERO new `reqwest`/`.send`/`.execute` tokens** in the multistep tree (the PATH-AWARE
  `sec_regression.rs` scan covers it by construction; the `_multistep_bypass_direct_send`
  grandchild control proves it empirically).

## Determinism (BUILD-24)

- Markers minted via `TaintGen::new(seed)` with a class-specific deterministic seed (mirrors
  `sqli.rs`'s `DEFAULT_SEED = 0x5351_4C49`). High-entropy (32-hex splitmix64 tail) + unguessable.
- The run-scoped property: `TaintGen(seed_A)` markers ≠ `TaintGen(seed_B)` markers — a stale
  prior-run marker (different seed) never matches the current registry (kills stale-taint FP).
- `AtomicUsize` probe counter for uniqueness within a run.
- Net-free in-process fixture server (plant at A, observe at B).
