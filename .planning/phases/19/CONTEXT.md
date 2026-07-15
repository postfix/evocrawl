---
author: architect
responsible: architect
phase: 19
phase_type: implementation
status: planned
hard_bar: true
security_relevant: true
design_fork: true
parent_artifacts: .planning/ROADMAP.md, .planning/phases/18/SUMMARY.md
---

# Phase 19 Context — Opt-in Tier-5 browser sidecar

## Requirements
EVO-10 (separate-crate out-of-process `SidecarExecutor`: faithful DOM-interaction genes +
MutationObserver dependency tracking + execution-confirmed XSS), BUILD-06 (hard CI gate keeps the
default musl build browser/OpenSSL-free, with a negative control).

## What this phase delivers
The differentiator and the faithful path to the paper — a real browser, out-of-process, **opt-in**,
that unlocks DOM-interaction genes + execution-confirmed XSS without touching the default binary.
Closes the SPA gap P18's Juice Shop run exposed (Angular exposes no HTML forms to the no-browser
crawler). May slip without blocking the milestone — but the co-driver chose to SHIP it this milestone.

## RESOLVED DESIGN FORK (co-driver decision 2026-07-15)
**Engine = `chromiumoxide` 0.9.1**, ship this milestone. CDP over `ws://127.0.0.1`, tokio-native,
**built WITHOUT the fetcher** (uses a user-provided Chrome — `google-chrome`/`chromium` are installed
in this environment). Rejected: thirtyfour (extra chromedriver process, WebDriver higher-level);
fantoccini (default pulls OpenSSL); headless_chrome (sync, thin CDP); WPE/Servo (heavy external
engines). Rationale in `.planning/phases/19/CONTEXT.md` Records + the discussion.

## The verifiable bar (ROADMAP Phase 19 success criteria)
1. A `SidecarExecutor` (IPC to a **separate `evocrawl-sidecar` crate** browser worker) implements the
   **same `Executor` trait**; with `--sidecar`, evo drives faithful DOM-interaction genes
   (click/typeText/JS events), real MutationObserver-based dependency tracking, and
   **execution-confirmed XSS** on a JS-heavy fixture the default path can only mark `structural` (EVO-10).
2. **Isolation invariant (hard CI gate):** the default `x86_64-unknown-linux-musl` build with default
   features is `ldd`-clean ("not a dynamic executable") AND `cargo tree -p evocrawl` shows **zero**
   browser/OpenSSL/native-tls/`*-sys` in the default graph; the sidecar crate is a physically-disjoint
   dependency graph the default binary never lists; a **negative control** (temporarily add a browser
   dep to the default graph) makes CI fail (BUILD-06, RT:MAJOR-9).
3. Sidecar egress respects scope/rate/destructive policy — client-side instrumentation is ours (CDP
   Fetch/Network interception enforces scope + destructive-URL + rate before the browser navigates/submits).
4. Standing invariants hold for the DEFAULT build.

## Settled contracts (architect — do not relitigate)
- **Shape = separate workspace member `evocrawl-sidecar`** (its OWN `[dependencies]` incl.
  chromiumoxide). The root `evocrawl` package becomes a workspace ROOT that lists the sidecar as a
  member but **NEVER depends on it** — the two dependency graphs are physically disjoint. `cargo build
  -p evocrawl --target x86_64-unknown-linux-musl` cannot pull the browser crate.
- **`SidecarExecutor` lives in the CORE crate** as a thin IPC client (serde_json + tokio child
  process over stdio) implementing the async `Executor` trait — it holds **NO browser dependency**
  (pure-Rust, musl-clean). It spawns the `evocrawl-sidecar` binary (path via `--sidecar`/env) and
  exchanges JSON. Chrome/CDP lives ONLY in the sidecar crate.
- **IPC = JSON-over-stdio (line-delimited)**, `serde_json` both ends (already a dep). No ports, no TLS.
  Data path: `core (musl, static) ⇄ JSON/stdio ⇄ sidecar (gnu) ⇄ CDP ws://localhost ⇄ Chrome`.
- **`--sidecar` flag** selects `SidecarExecutor` over `DefaultExecutor` in the coordinator; sidecar
  absent/failed ⇒ the default path still runs (graceful).
- **ISOLATION-INVARIANT SHIFT (important):** unlike P15-18, this phase CHANGES `Cargo.toml` (workspace)
  and GROWS `Cargo.lock` (sidecar deps) — that is EXPECTED and correct. The invariant is NOT
  "Cargo.lock unchanged"; it is **"the default `evocrawl` binary graph stays browser/OpenSSL/`*-sys`-
  free"**, verified by `cargo tree -p evocrawl --target musl` + real `ldd`, and the negative control.
- **Live-browser acceptance is NON-DETERMINISTIC → out-of-band / feature-gated**, NEVER in the
  deterministic `cargo test` gate (co-driver agreed). The deterministic gate stays the in-process
  fixture suite. The sidecar's execution-XSS test is a feature-gated/ignored-by-default integration
  test run explicitly (uses the installed Chrome).

## Locked standing invariants (verified for the DEFAULT build)
Default `evocrawl` musl binary `ldd`-clean; rustls-only; `cargo tree -p evocrawl` browser/OpenSSL/
native-tls/`*-sys`-free; evo send-monopoly source-scan + spec still pass on the core; seeded
determinism of the default path unchanged; two-pass seam preserved.

## Baseline (entering Phase 19)
Landed through P18 (`6df3a47`): async `Executor` trait (SidecarExecutor implements it); `DefaultExecutor`;
five-proxy fitness; ESM-in-coordinator with `--evo`; enriched surface + evo-only XSS/IDOR findings;
fidelity vocabulary with `xss: structural|execution` (P18 reserved `execution` for THIS phase);
206 tests. Environment: google-chrome + chromium installed; both musl/gnu targets; podman vx-juiceshop.
SMTC LSP down — cargo authoritative.

## External validation (out-of-band)
The JS-heavy fixture (in-crate) is the primary execution-XSS proof. Juice Shop (podman, SPA) MAY be
used out-of-band to demonstrate the sidecar reaching SPA forms the no-browser path missed in P18.
Any Python helper via `uv`/`uvx`.

## Non-goals (P20)
Full release determinism suite + hardened send-monopoly spec + reproducible static musl release +
final docs sweep + MILESTONE-AUDIT + security review (P20).

## Records

```yaml
gate_result:
  kind: design_gate
  id: gate/p19-sidecar-engine
  gates_subject: .planning/phases/19/CONTEXT.md
  evaluator: co-driver
  verdict: pass
  status: accepted
  method: [architect-recommendation, co-driver-decision]
  decision: "Sidecar engine = chromiumoxide 0.9.1 (CDP, no fetcher), separate evocrawl-sidecar crate, JSON-over-stdio; ship this milestone."
  rejected_alternatives:
    - {alternative: "thirtyfour (WebDriver)", reason: "extra chromedriver process; WebDriver higher-level for execution-XSS/DOM-mutation"}
    - {alternative: "fantoccini", reason: "default features pull OpenSSL"}
    - {alternative: "headless_chrome", reason: "sync model mismatches tokio; thinner CDP"}
    - {alternative: "WPE-WebKit / Servo", reason: "heavy external engines; no embeddable API; overkill"}
    - {alternative: "defer P19 to v3.1", reason: "co-driver chose to ship; Chrome available so acceptance is provable now"}
  record_author: architect
  accountable_owner: architect
```
