# v6.0 Roadmap Red-Team — independent pre-mortem

_Independent adversarial pre-mortem of `.planning/ROADMAP.md` (v6.0 Protocol reconstruction), 2026-07-17.
Author: independent red-team (did not author the roadmap). Full transcript: `history://RoadmapRedTeam-2`._

## Verdict: **SHIP-WITH-CHANGES**

Grounding accurate on every big structural fact (gate order, `Locus`, no JSON/WS door today, scan scope,
feature conventions — all verified against shipped code). Requirement coverage is a clean **100% 1:1 map**
(all 20 reqs, each to one phase, no orphan/overlap/gap). Risk-first ordering fundamentally sound. Two
blockers + six majors + five minors are concrete and fixable in the roadmap/plan before P33 — they refine,
they do not invalidate the milestone shape. **ALL folded** (see `[RT:…]` tags in ROADMAP.md).

## Blockers (folded)

- **B1 — `AttackSurface` derives `Eq`, but `serde_json::Value` is not `Eq`** (f64) → a `Vec<GraphQLOperation>`
  / `Vec<RestOperation>` field carrying `serde_json::Value` breaks the `derive(Eq)` on feature-on builds
  (hard compile failure, not runtime). **Fold:** store recovered schema/variables/body as **owned `String`**
  (SDL string / canonical JSON string), keeping `AttackSurface: Eq`; add a P33 criterion that
  `cargo build --features proto-graphql,proto-openapi,proto-ws` compiles.
- **B2 — "byte-unchanged default binary" (locked) has no byte-level test, only proxies** (dep-graph +
  behavior). An unconditional trait method (like v5's `coverage()`, which ships in the default binary) added
  the same way would change default codegen while passing every proxy. **Fold:** (1) invariant — every v6
  edit to shared/non-adapter files (Detector trait, `AttackSurface`, `main.rs` registration, `cli.rs`,
  `sarif.rs`) is wholly `#[cfg(any(feature="proto-*"))]`-gated, zero un-gated lines (incl. the trait method
  + its collection loop); (2) P39 adds a byte-hash of the v6 default musl release binary vs the pinned v5
  hash (CI, reproducible build) — else the claim is honestly downgraded to "dep-graph + behavior + output
  unchanged" given the CI-only musl caveat.

## Majors (folded)

- **M-A — send-monopoly scan covers only `src/detect/**` + `src/evo/**`; adapter recovery under
  `src/protocol/**` is scanned by neither, and the `.smtc` spec caps taint sources at 2 (can't add a 3rd)
  and is non-load-bearing.** **Fold:** the load-bearing fix in P33 is to add a `src/protocol/**` recursion
  to the **cargo source-scan** (mirror `scan_evo_file`) OR keep all adapter+recovery code under
  `src/detect/**`; the `.smtc` extension is dropped as load-bearing (best-effort only). P33 asserts
  `src/protocol` coverage.
- **M-B — reqwest is a non-optional default dep; if `RequestBuilder::upgrade()` needs an extra reqwest
  feature, adding it to the base line byte-changes the default binary.** **Fold:** enable any extra reqwest
  feature feature-conditionally via `proto-ws = ["dep:reqwest-websocket", "reqwest/<feature>"]`; P37
  criterion: `upgrade()` compiles under the **unchanged base** reqwest feature set.
- **M-C — the P33 WS-bypass negative control only catches the `reqwest-websocket` fork** (token `reqwest`);
  a `tokio-tungstenite` `connect_async` bypass slips the token scan. **Fold:** P33 states the token list is
  reqwest-tuned; P37 (conditional on the WS-client fork) extends the scan tokens to the chosen client's
  connect/send surface and proves the negative control fires on that bypass shape.
- **M-D — WS JS-discovery via the `qjs.rs` shim depends on `jstier4_qjs` (OFF by default).** **Fold:** P37
  provides a `proto-ws`-only **static** discovery path (parse `ws://|wss://` literals via the always-on
  `jstier2` oxc analysis); the dynamic-shim clause is scoped to `--features proto-ws,jstier4_qjs`.
- **M-E — P35 (5 reqs, 4 subsystems) and P36 (introspection + 5-mechanism fallback ladder + exercise +
  4-authz) are the overloaded risk peaks vs light P33/P38/P39.** **Fold:** P35 and P36 flagged as milestone
  risk peaks, to be planned as **multiple sub-plans** each (anvil phases carry >1 PLAN); sub-work sequenced
  explicitly in the phase notes.
- **M-F — `oas3 yaml-spec` supply-chain unchecked: `serde_yml`/`serde_yaml` are pure-Rust so they pass the
  `*-sys` banned-dep gate yet violate the supply-chain rule (RUSTSEC-2025-0068 / archived).** **Fold:** P35
  adds a criterion asserting `cargo tree --features proto-openapi` contains neither `serde_yml` nor
  `serde_yaml`.

## Minors (folded)

- **m1** — P35 (GET-only) does not hard-depend on P34's JSON door; only P36 does. Ordering note softened.
- **m2** — P33's per-adapter banned-dep scans pass vacuously (oas3/reqwest-websocket aren't deps until
  P35/P37). P33 SC reworded: P33 establishes the MECHANISM + a synthetic bad-TLS negative control; the real
  risky-graph scans are at P35/P37/P39.
- **m3** — `CapabilityStatus` is a genuinely new 7-status enum; "reuse `CoverageStatus`" clarified to mean
  reuse the **rendering / SARIF-PropertyBag / coverage-table plumbing**, not the enum type.
- **m4** — added explicit criteria: GraphQL batch/alias/complexity handling (P36); the four WS auth carriers
  (P37 — `reqwest-websocket` automates cookie+header; `?access_token=`/first-message scoped honestly).
- **m5** — REQUIREMENTS.md traceability table filled (was a stub).

## Pitfall ownership: all C1–C3 / H1–H4 / M1–M4 have a phase owner (verified)

C1/C2 → P33+BUILD-11+P39; C3 → P33 SC4 + P37 SC4 (with M-A scan-gap + M-C token-gap folds); H1 → P37 SC2;
H2 → P36 SC2 + P38 SC3; H3 → P35 SC3; H4 → P35 SC5 + P34 SC2; M1 → P36 (+m4 batch/alias); M2 → P37 (+m4
carriers); M3 → P39 + BUILD-12; M4 → P38 + P33 SC2.

## Risk-first assessment (confirmed)

- **SEND-04 in P33 before WS in P37: SOUND.** The guard is written adversarially before the first
  non-reqwest egress; WS discover/normalize is passive (no send); the real WS egress is confined to
  `harness.rs` (the sanctioned sender, exempt from the scan). Caveats folded: M-A (scan must reach
  `src/protocol/**`), M-C (token list fork-dependent).
- **JSON door in P34: CORRECTLY PLACED.** Verified absent today (`build_request` has no JSON arm); landing
  it as its own phase isolates the highest-novelty send-path change with its destructive-gate + neutral-
  denial semantics. Hard dependency for P36, weaker for P35 (m1).
- **Phase independence:** each phase is independently verifiable against in-process fixtures, consistent
  with the net-free/seeded-RNG determinism discipline.
