---
author: architect
responsible: architect
phase: 19
phase_type: implementation
status: planned
parent_artifacts: .planning/phases/19/CONTEXT.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 19 Plan — Opt-in Tier-5 browser sidecar (chromiumoxide)

Engine DECIDED (chromiumoxide, co-driver). cargo is ground truth (SMTC LSP down). The DEFAULT
`evocrawl` musl binary graph MUST stay browser/OpenSSL/`*-sys`-free — that is the load-bearing gate.
Cargo.toml/lock WILL change (workspace + sidecar deps) — expected; verify via `cargo tree -p evocrawl`.

## Step 1 — Workspace restructure (root Cargo.toml, sidecar/Cargo.toml)
- Make the root a workspace ROOT that keeps the `evocrawl` package AND lists a new member:
  `[workspace] members = ["sidecar"]` (+ `resolver = "2"`/edition-appropriate). The `evocrawl`
  package does NOT gain any dependency on the sidecar crate.
- Create `sidecar/Cargo.toml` = package `evocrawl-sidecar` (binary), edition 2024, its OWN
  `[dependencies]`: `chromiumoxide` 0.9.1 (**default-features=false or without the `fetcher`** — no
  rustls/native-tls/zip; assume user-provided Chrome), `tokio`, `serde`/`serde_json`, `anyhow`,
  `futures`. Targets gnu (a browser is required anyway).
- Acceptance: `cargo build -p evocrawl` (default) clean + `cargo build -p evocrawl-sidecar` builds;
  `cargo tree -p evocrawl --target x86_64-unknown-linux-musl` contains NO chromiumoxide/openssl/
  native-tls/`*-sys`.

## Step 2 — IPC protocol (shared shapes, core + sidecar)
- Define the JSON-over-stdio message shapes (line-delimited). Request: a `Sequence` (genes) + target
  URL + policy (scope/destructive/rate). Response: a `SequenceOutcome`-equivalent enriched with
  faithful signals (executed-XSS confirmation, MutationObserver-revealed elements, DOM final state).
- Put the shared serde types where BOTH crates can use them WITHOUT the core gaining a browser dep:
  either duplicate the small DTOs in each crate, or a tiny `evocrawl-sidecar-proto` dep-free crate.
  Prefer a dep-free proto crate the core MAY depend on (pure serde) — it carries NO browser code.
- Acceptance: round-trip serde test of the protocol messages.

## Step 3 — `SidecarExecutor` IPC client in the CORE crate (src/evo/)
- New `src/evo/sidecar_executor.rs`: `SidecarExecutor` holds a spawned child (`tokio::process`) running
  the sidecar binary; implements the async `Executor` trait by writing a request line to the child
  stdin and reading a response line from stdout, mapping to `SequenceOutcome`. **NO browser dep** —
  serde_json + tokio process only (musl-clean).
- Overrides `observed_reveal()` (from P17) with the sidecar's real MutationObserver-derived reveal map.
- Graceful: sidecar spawn failure / crash ⇒ error surfaced; the coordinator falls back to the default
  path (or aborts the evo run cleanly) — never a panic.
- Acceptance: a unit/integration test with a STUB sidecar binary (a tiny echo script, NOT Chrome) proves
  the IPC client speaks the protocol + maps outcomes — deterministic, in the cargo gate.

## Step 4 — `--sidecar` wiring (src/cli.rs, src/main.rs, src/crawl.rs)
- `--sidecar` (opt `--sidecar-bin <path>` / env for the binary) on `crawl`. When set, the coordinator
  builds `SidecarExecutor` instead of `DefaultExecutor`; when absent, unchanged default path.
- Sidecar egress policy: pass scope/destructive/rate to the sidecar; the sidecar enforces them via CDP
  Fetch/Network interception before the browser navigates/submits (criterion 3). Document that browser
  requests don't flow through the core `Harness` (separate egress path) — the CDP interception is the
  equivalent gate.
- Acceptance: `--help` shows `--sidecar`; default path (no flag) is byte-identical.

## Step 5 — The `evocrawl-sidecar` binary (sidecar/src/main.rs)
- Reads JSON request lines from stdin; for each: launch/attach to Chrome via chromiumoxide (CDP), open
  the target, execute the gene sequence as faithful DOM actions (click/typeText/select/JS events),
  observe MutationObserver-revealed elements, detect **execution-confirmed XSS** (a payload that
  actually executes — e.g. a sentinel `window.__xss` set by injected script / a dialog opened), and
  write the JSON response line. Enforce scope/destructive/rate via CDP request interception.
- Acceptance: the sidecar binary builds + runs; the execution-XSS proof lands in Step 6.

## Step 6 — Execution-XSS acceptance (feature-gated / ignored-by-default integration test)
- A JS-heavy in-crate fixture (a page that renders user input into the DOM via JS so a payload
  EXECUTES, not just reflects) the default path can only mark `structural`. With the sidecar, evo
  drives the DOM sequence and confirms EXECUTION (`xss: execution` fidelity label, reserved in P18).
- This test uses the REAL installed Chrome ⇒ **non-deterministic ⇒ `#[ignore]` / behind a `sidecar`
  cargo feature**, run explicitly (`cargo test --features sidecar -- --ignored`). NOT in the default
  deterministic gate. Record REAL output in SUMMARY.
- Also demonstrate real MutationObserver dependency tracking on a multi-step DOM reveal (the sidecar's
  faithful version of the P17 nodt win).

## Step 7 — Isolation CI gate + negative control (tests/ or scripts/, CI)
- A gate check: `cargo tree -p evocrawl --target x86_64-unknown-linux-musl` (default features) has NONE
  of chromiumoxide/thirtyfour/fantoccini/headless_chrome/openssl/native-tls/`hyper-tls`/`*-sys`; +
  real `ldd` of the default musl binary = "not a dynamic executable". Extend the existing v2 dep-gate.
- **Negative control:** temporarily adding a browser dep to the DEFAULT `evocrawl` graph makes the gate
  FAIL — prove it fires (a scripted check or a documented, reverted experiment). Mirror the
  send-monopoly negative-control discipline.
- Acceptance: gate passes on the real tree; the negative control is shown to fire.

## Step 8 — Standing invariants (DEFAULT build)
- `cargo test -p evocrawl` (default) green — 206 baseline + any deterministic new (stub-sidecar IPC,
  proto round-trip); zero regressions; evo-off + default path byte-identical.
- evo send-monopoly source-scan + spec pass on the core; bypass fires under test-bypass.
- Default musl `ldd`-clean; `cargo tree -p evocrawl` browser/OpenSSL/`*-sys`-free.
- `cargo build -p evocrawl-sidecar` builds (gnu).

## Verification (phase gate)
All of Step 8 + every ROADMAP Phase-19 criterion: SidecarExecutor implements the Executor trait
(stub-IPC deterministic test); execution-confirmed XSS via the real sidecar (out-of-band, REAL
output); isolation gate + negative control fireable; sidecar egress policy enforced. Report REAL
output incl. the execution-XSS confirmation and the `cargo tree -p evocrawl` cleanliness.

## Non-goals (P20)
Full release determinism suite + hardened spec + reproducible release + final docs + MILESTONE-AUDIT
+ security review.
