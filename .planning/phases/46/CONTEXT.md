---
author: architect
responsible: architect
phase: 46
milestone: v8.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/research/v8/SUMMARY.md
---

# Phase 46 — CONTEXT (OAST foundation & deferred-confirmation spine)

## Phase contract — what this phase establishes

Land ALL shared OAST substrate so families 47–51 become pure additive `Detector` impls and the
default single-static-musl binary is provably (locally) byte-unchanged. **No family oracle logic and
NO crypto** — the `MockCollaborator` test double carries every test.

Deliverables: the `oast = ["inject"]` dep-free umbrella feature (+ declared `oast-interactsh`/
`oast-listener`, dep edges deferred to P48); a new top-level `src/oast/` module with an object-safe
`Collaborator` trait + `MockCollaborator`; the deferred plant→harvest→correlate infra
(`PendingRegistry` + `PendingProbe` + `drain_and_correlate()` invoked AFTER `run_scan` in `main.rs`
with `run_scan` byte-identical); the injectable `Clock`/RTT seam; the `oast`-gated budget partition;
the register-always OOB lifecycle + honest coverage reconciliation; the operator-configurable bounded
poll window; the local cfg-coverage + banned-dep byte-unchanged gates; the dedicated `src/oast/`
source-scan carve-out gate + firing negative control.

## The {P}{Q} bar (precondition → postcondition)

- **{P}** (HEAD, verified): default `cargo build`/`cargo test` green (v7 close: 346 default). `inject`
  is an OFF-by-default dep-free umbrella; `Detector` = `name`/`candidates`/`run`/`coverage`/
  `#[cfg(inject)] family_coverage`; `ScanReport.family_coverage` (`inject`-gated, skip-if-empty)
  filled by `run_scan`; `main.rs:710-716` P38 post-scan-attach precedent; `FamilyBudgets`/
  `INJECT_FAMILIES` (7 v7 names); `CapabilityStatus` 7-status lattice; `sarif::rule_for` auto-derives
  rules from `kind`+`cwe`; `to_sarif`/`write_ndjson` already render `family_coverage`.
- **{Q}** (after this phase): with the OFF-by-default `oast` feature, `cargo build --features oast`
  (and `oast-interactsh`/`oast-listener`) compile; default `cargo tree -e no-dev` graph unchanged +
  no new crate; a local cfg-coverage gate proves the default rlib carries no `oast`-only symbols; the
  default test suite passes unchanged; a net-free deterministic test proves the full
  register-always → plant → drain → reconcile lifecycle via `MockCollaborator` + a mock OOB detector
  fixture; `run_scan` is unchanged (post-scan-attach test). Families 47–51 need only add a `Detector`
  impl (plant in `run()`, register its family, provisional `family_coverage()`) — no further
  foundation edits.

## Locked constraints (this phase's bar — verify EVERY one)

1. **Default single-static-musl binary BYTE-UNCHANGED.** All OAST substrate behind OFF-by-default
   features (`oast`/`oast-interactsh`/`oast-listener`). ZERO new crate (P46 reuses in-tree
   `dashmap`/`rand_chacha`/`serde_json`/`tokio`). No C/`*-sys`/OpenSSL/aws-lc/native-tls. Every edit
   to an always-compiled file (`main.rs` drain call + CLI poll flags, `Cargo.toml`, `lib.rs`) is
   wholly `#[cfg(feature="oast")]`-gated with ZERO un-gated lines. Local proof = cfg-coverage gate +
   default-graph-unchanged + unchanged default behavior (binary-hash/`ldd`/reproducible = CI-only).
2. **`run_scan` byte-identical `[RT:arch]`.** The drain is attached AFTER `run_scan` in `main.rs`
   (P38 precedent). The OOB detector holds `Arc<PendingRegistry>` so no new state threads through
   `run_scan`. `run_scan` source is UNCHANGED; a test proves the non-OOB path is unaffected.
3. **Send-monopoly + the ONE audited carve-out `[RT:sec][RT:B1]`.** Every probe still flows through
   `src/detect/harness.rs`; the OOB detectors reuse `harness.inject`/`inject_json[_read]`/`ws_send`
   (zero new `reqwest`/`.send(`/`.execute(` tokens in `src/detect/**`/`src/evo/**`). The collaborator
   outbound lives ONLY in `src/oast/` (P48 `interactsh.rs`) and is covered by a dedicated `src/oast/`
   source-scan gate: `src/oast/` holds NO HTTP-client token outside the sanctioned `interactsh.rs`
   (P46: zero — interactsh lands P48), proven by a firing negative control.
4. **Honest coverage, one canonical mapping `[RT:M5][RT:M7]`.** Register-always: an OOB family
   appears in the coverage table regardless of collaborator availability. `run()` plants + records +
   returns `Ok(vec![])` (no synchronous finding, provisional status); `drain_and_correlate()`
   reconciles by exact key — hit ⇒ `Finding`+`Supported`; planted no-hit ⇒ `NotObserved`; no
   collaborator/feature absent ⇒ `Unavailable` (NEVER `PolicyBlocked`, never omitted, never clean).
   `NotObserved` ≠ `NotPresent`. Reuses `FamilyCoverage` + `CapabilityStatus` verbatim.
5. **Determinism.** Seeded-ChaCha token mint (sync, no net); run-scoped unguessable tokens so a stale
   prior-run interaction never correlates `[RT:H1]`; correlate-then-remove dedup; net-free tests via
   `MockCollaborator` (scripted inbox) + injectable `Clock` (synthetic timings, no real sleeps); the
   drain poll window is operator-configurable + bounded `[RT:m4]` so a scan terminates with no
   callback (`interval=0` in tests).

## Locked design decisions (derived, not forked)

- **Module layout `[RT:m2]` (authoritative, NOT `STACK.md`):** `oast` dep-free umbrella; `src/oast/`
  = `mod.rs` (trait + shared types + the `_oast_bypass_direct_send` test-bypass control) + `pending.rs`
  (`PendingRegistry`/`PendingProbe`/`ConfidenceRule`) + `drain.rs` (`drain_and_correlate`/`PollConfig`)
  + `clock.rs` (`Clock`/`SystemClock`/`MockClock`) + `mock.rs` (`MockCollaborator`). Crypto only under
  `oast-interactsh` (P48 `interactsh.rs`); listener under `oast-listener` (P48).
- **`Collaborator` trait (object-safe):** `domain()` (sync) + `mint()` (SYNC deterministic, no net,
  returns `MintedToken{token,host}`) + `register`/`poll`/`deregister` (boxed-future async, mirroring
  the `Detector` async pattern) + `status() -> CapabilityStatus`. `Interaction{token,protocol,source,
  raw}`, `InteractionProtocol{Dns,Http}`.
- **Generic, additive drain:** `PendingProbe` carries everything to build a `Finding`
  (kind/severity/cwe/endpoint/param/payload/request/note) + a `ConfidenceRule`
  (`Fixed(Confidence)` for SQLi/cmdi/xxe/rfi; `ByProtocol{http,dns}` for SSRF `[RT:m3]` — confidence
  set at CORRELATION time). The drain builds findings generically — NO family-specific code in the
  drain, so families 47–51 are pure additions.
- **Budget `[RT:M2]`:** `INJECT_FAMILIES` stays byte-unchanged (7 v7 names); a NEW `#[cfg(oast)]
  OAST_FAMILIES` (7 v8 names) extends `FamilyBudgets` partitions ONLY under `oast` (the `inject`-only
  build's `FamilyBudgets` is byte-unchanged).
- **Scan policy `[RT:m5]`:** default-on-`oast` (compiling `oast` IS the opt-in); the 7 v8 detector
  names register under `oast` and are `--scan`-selectable. P46 registers none (no family logic yet).
- **CLI:** P46 adds operator-configurable poll-window flags (`--oast-poll-rounds`,
  `--oast-poll-interval-ms`) which the drain genuinely consumes; `--oast-server`/`--oast-token` are
  deferred to P48 (the client that consumes them). No no-op flags.

## The 8 success criteria — restated as verifiable checks

1. **OFF-by-default `oast=["inject"]` dep-free umbrella; default links no OAST code; feature builds
   compile; default graph identical.** CHECK: `Cargo.toml` `oast=["inject"]`, `oast-interactsh=
   ["oast"]`, `oast-listener=["oast"]`; `cargo build` (default), `--features oast`, `oast-interactsh`,
   `oast-listener` exit 0; default `cargo tree -e no-dev` unchanged + no new crate.
2. **`src/oast/` object-safe `Collaborator` + `MockCollaborator` (seeded-ChaCha mint, scripted
   inbox).** CHECK: trait compiles object-safe (`Box<dyn Collaborator>`); `MockCollaborator.mint()`
   sync deterministic net-free; scripted `poll()` returns the scripted inbox.
3. **`PendingRegistry`(`DashMap`)+`PendingProbe`; `drain_and_correlate()` after `run_scan`;
   `run_scan` byte-identical; exact-key correlation; bounded operator-configurable window; TTL/dedup;
   net-free deterministic drain test.** CHECK: registry keyed by run-scoped token; drain in
   `main.rs` post-`run_scan`; `run_scan` source unchanged (post-scan-attach test); a net-free test
   plants + correlates via `MockCollaborator`; a stale (wrong-run) token does not correlate; a
   duplicate interaction reports once.
4. **OOB lifecycle test-enforced `[RT:M7]`:** register-always; `run()` plants + records + returns
   `Ok(vec![])` provisional; drain reconciles by exact key (hit⇒`Finding`+`Supported`; no-hit⇒
   `NotObserved`; no-collaborator⇒`Unavailable`). CHECK: a mock OOB detector fixture drives the full
   lifecycle through `run_scan`+drain; all three legs asserted.
5. **Injectable `Clock`/RTT seam (fixture-tested, P47-ready); budget extended `oast`-gated.** CHECK:
   `Clock` trait + `SystemClock` + `MockClock` (scripted durations, no real sleep); `OAST_FAMILIES`
   partitions added only under `oast`; net-free no-starvation test (v8 family exhausted ⇒ v7/XSS/IDOR
   partitions intact); `inject`-only `FamilyBudgets` byte-unchanged.
6. **OAST-05 canonical mapping `[RT:M5]`:** OOB families thread honest `CapabilityStatus` via the v7
   `FamilyCoverage` hook (verbatim); no-collaborator⇒`Unavailable` (never `PolicyBlocked`/omitted/
   clean); `NotObserved`≠`NotPresent`. CHECK: string-discipline test on the reconciled rows.
7. **The 7 v8 detector `name()`s register under `oast` + `--scan`-selectable; default-on-`oast`
   policy documented `[RT:m5]`.** CHECK: `OAST_FAMILIES` = the 7 names; `--scan` filter reaches them
   (proven once families land, but the names + budget partitions exist here).
8. **BUILD-15: local cfg-coverage gate green (default rlib no `oast`-only symbols; every
   always-compiled edit wholly `#[cfg]`-gated); banned-dep matrix extended to `oast`/`oast-interactsh`/
   `oast-listener` graphs PASS; dedicated `src/oast/` source-scan gate + firing negative control
   `[RT:B1]`.** CHECK: `tests/oast_cfg_coverage.rs` (nm symbol diff + negative control);
   `banned_dep_gate.rs` extended (3 graphs clean + no new crate); `tests/oast_send_monopoly.rs` scans
   `src/oast/` (no HTTP-client token outside `interactsh.rs`) + fires under `--features test-bypass`.

## Grounded seams (HEAD, verified)

- `src/detect/mod.rs:80-114` Detector trait (+`family_coverage`); `:165-197` ScanReport
  (`family_coverage` inject-gated); `:298-377` run_scan (DO NOT EDIT); `:277-287` NDJSON family_cov.
- `src/detect/harness.rs:326-348` inject door; `:444-542` inject_json[_read]; `:544` ws_send;
  `:202-217` HarnessResult; `:257-285` EnumBudget/`try_spend_one`.
- `src/detect/inject/budget.rs:14-22` INJECT_FAMILIES; `:38-60` FamilyBudgets::{new,for_family}.
- `src/detect/inject/coverage.rs` FamilyCoverage(family,status,note); `src/capability.rs:26-75`
  CapabilityStatus.
- `src/detect/findings.rs:118-137` Finding; `:24-34` ReproducibleRequest; `:5-21` Severity/Confidence.
- `src/detect/candidate.rs:16-70` Locus/Candidate; `CandidateExtractor::extract`.
- `src/main.rs:665-716` registry + `--scan` filter + P38 post-scan-attach (drain site is here);
  `:231-316` Scan-arm fields (gated-field precedent `#[cfg(feature="proto-openapi")] openapi_spec`).
- `src/cli.rs:282+` `Command::Scan` (gated-field precedent).
- `src/lib.rs:55-56` `#[cfg(any(proto,inject))] pub mod capability` (module-decl precedent).
- `src/detect/sarif.rs:63-77` rule_for; `:217-223`/`tests` family_coverage already rendered.
- `tests/inject_cfg_coverage.rs` (cfg-cov template); `tests/banned_dep_gate.rs:155-185` (inject-graph
  template); `tests/sec_regression.rs:271,402,528` (source-scan carve-out templates).

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G46-context
  kind: design_gate
  gates_subject: phase-46
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked; risk-peak foundation, no design fork (module layout ratified [RT:m2]); 8 SCs restated as verifiable checks; run_scan-byte-identical design confirmed (post-scan-attach, detector holds Arc<PendingRegistry>)."
```
