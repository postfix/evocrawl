---
author: architect
responsible: architect
phase: 46
milestone: v8.0
status: active
parent_artifacts:
  - .planning/phases/46/CONTEXT.md
---

# Phase 46 — PLAN (OAST foundation & deferred-confirmation spine)

Risk peak → sub-plans A–F. A–D are the prerequisite substrate (module + trait + registry + drain);
E–F are the gates. All new logic lives in the new `oast`-gated `src/oast/` tree + an `oast`-gated
extension of `src/detect/inject/budget.rs`; always-compiled edits (`Cargo.toml`, `lib.rs`, `main.rs`,
`cli.rs`) are wholly `#[cfg]`-gated.

## Sub-plan A — feature scaffold + module wiring  (SC1)

- `Cargo.toml`: add `oast = ["inject"]`, `oast-interactsh = ["oast"]`, `oast-listener = ["oast"]`
  (dep edges deferred to P48; comment says so). `default = ["jstier2"]` untouched.
- `src/lib.rs`: `#[cfg(feature="oast")] pub mod oast;` (after the `capability` decl).
- `src/oast/mod.rs`: `pub mod pending; pub mod drain; pub mod clock; pub mod mock;` + re-exports;
  the `Collaborator` trait + shared types (`MintedToken`, `Interaction`, `InteractionProtocol`) + the
  `#[cfg(all(oast,test-bypass))] _oast_bypass_direct_send` source-scan negative control.

## Sub-plan B — Collaborator trait + MockCollaborator + Clock seam  (SC2, SC5)

- `src/oast/mod.rs`: `Collaborator` object-safe trait — `domain()`, `mint()->MintedToken` (sync,
  seeded, no net), `register`/`poll`/`deregister` (boxed-future async, Detector pattern),
  `status()->CapabilityStatus`. `MintedToken{token,host}`, `Interaction{token,protocol,source,raw}`,
  `InteractionProtocol{Dns,Http}`.
- `src/oast/mock.rs`: `MockCollaborator` — `domain`, seeded-`ChaCha8Rng` + run-nonce mint
  (run-scoped unguessable token → host `<token>.<domain>`), scripted inbox (`Mutex<VecDeque<...>>` or
  a scripted `Vec<Interaction>`); `status()==Supported`. Constructors: `new(domain, seed)` +
  `with_interactions(...)`.
- `src/oast/clock.rs`: `Clock` trait (`now()->Duration` monotonic), `SystemClock` (real, `Instant`
  base), `MockClock` (scripted `VecDeque<Duration>`, no real sleep). Fixture-tested.

## Sub-plan C — PendingRegistry + PendingProbe + ConfidenceRule  (SC3, SC4, SC6)

- `src/oast/pending.rs`: `PendingProbe { token, family, kind, severity, cwe, confidence:
  ConfidenceRule, endpoint, param, payload, request: ReproducibleRequest, note }`;
  `ConfidenceRule{ Fixed(Confidence), ByProtocol{http,dns} }`; `PendingRegistry { pending:
  DashMap<String,PendingProbe>, families: DashMap<String,bool> }` with `register_family(name)`
  (register-always), `record(probe)` (insert + mark planted), `take(token)->Option<PendingProbe>`
  (correlate+dedup), `registered_families()`.

## Sub-plan D — drain_and_correlate + PollConfig  (SC3, SC4, SC6, SC7)

- `src/oast/drain.rs`: `PollConfig{ rounds: usize, interval: Duration }`;
  `pub async fn drain_and_correlate(report: &mut ScanReport, registry: &PendingRegistry,
  collaborator: Option<&dyn Collaborator>, poll: &PollConfig) -> anyhow::Result<()>`:
  1. collaborator None / `status()!=Supported` ⇒ reconcile every registered OOB family ⇒
     `Unavailable`; return (no poll).
  2. else poll ≤`rounds` (bounded; `tokio::time::sleep(interval)` between; `interval=0` in tests);
     each interaction: `registry.take(token)` ⇒ build `Finding` (confidence from `ConfidenceRule` +
     `interaction.protocol`), append to `report.findings`, mark family hit; stop early when pending
     empty. Stale/wrong-run tokens don't match (run-scoped) ⇒ ignored; taken tokens can't re-report.
  3. reconcile `report.family_coverage`: drop rows whose family ∈ registered OOB set, push reconciled
     rows (hit⇒Supported; planted no-hit⇒NotObserved; not-planted⇒NotObserved). Generic — no
     family-specific code.

## Sub-plan E — budget extension + main.rs/cli.rs wiring  (SC5, SC7, SC3)

- `src/detect/inject/budget.rs`: `#[cfg(feature="oast")] pub const OAST_FAMILIES: &[&str] = &[
  "sqli-blind-time","cmdi-blind-time","sqli-blind-oob","cmdi-blind-oob","ssrf","xxe-oob","rfi"];`
  `FamilyBudgets::new` extends partitions with `OAST_FAMILIES` under `#[cfg(feature="oast")]` (the
  `inject`-only build's partition list is byte-unchanged).
- `src/cli.rs`: `#[cfg(feature="oast")] --oast-poll-rounds` (default 3) + `--oast-poll-interval-ms`
  (default 0 — CI/interactive operators raise it) on `Command::Scan`.
- `src/main.rs`: `#[cfg(feature="oast")]` construct `Arc<PendingRegistry>` near registry build (so
  P47+ detectors clone it) + `collaborator: Option<Box<dyn Collaborator>> = None` (real client P48);
  after `run_scan` (P38 site) call `drain_and_correlate(&mut report, &oast_pending,
  oast_collaborator.as_deref(), &poll)`. `run_scan` UNCHANGED.

## Sub-plan F — gates + lifecycle test  (SC8, SC3, SC4)

- `tests/oast_cfg_coverage.rs`: default rlib `nm` ⇒ `OAST_MARKERS` (`PendingRegistry`/
  `drain_and_correlate`/`MockCollaborator`/`MintedToken`/`MockClock`) absent; negative control
  `--features oast` ⇒ present (non-vacuous).
- `tests/banned_dep_gate.rs`: add `--features oast`/`oast-interactsh`/`oast-listener` graph tests
  (banned class absent + no new crate vs default).
- `tests/oast_send_monopoly.rs`: scan `src/oast/**` — no HTTP-client token (`reqwest`/`.send(`/
  `.execute(`) outside the sanctioned `interactsh.rs` (P46: none); fireable under `--features
  test-bypass` via `_oast_bypass_direct_send`.
- `tests/oast_scaffold.rs` (net-free, `#[cfg(feature="oast")]`): (a) a `MockOobDetector` fixture
  holds `Arc<PendingRegistry>`, registers its family, plants a token'd probe in `run()`, returns
  `Ok(vec![])`; run through `run_scan`+`drain_and_correlate` — hit⇒Finding+Supported;
  MockCollaborator empty-inbox⇒NotObserved; None collaborator⇒Unavailable; (b) stale-token +
  dedup; (c) budget no-starvation; (d) run_scan-unchanged post-scan-attach behavior.

## Verification (maps to the 8 SCs)

SC1 Cargo.toml + 4 builds + tree-diff; SC2 trait object-safety + Mock determinism; SC3 registry +
drain + run_scan-unchanged + stale/dedup; SC4 lifecycle 3 legs; SC5 Clock fixture + budget
no-starvation + inject-only byte-unchanged; SC6 canonical mapping string discipline; SC7 OAST_FAMILIES
names + `--scan`; SC8 cfg-coverage + banned-dep matrix + src/oast/ source-scan + negative control.
All: default suite unchanged; `--features oast`/`oast-interactsh`/`oast-listener` build+test green;
`cargo clippy` clean; detect/evo send-monopoly source-scan green (no new token).
