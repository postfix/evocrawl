---
author: architect
responsible: architect
phase: 15
phase_type: implementation
status: planned
parent_artifacts: .planning/phases/15/CONTEXT.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 15 Plan — Default executor, guarded multi-field egress & harness extensions

Ordered so the crate compiles at each step. cargo (build/test/clippy) + real `ldd` are the
ground truth (SMTC LSP is down this session — see CONTEXT).

## Step 1 — `Executor` async migration (src/evo/execute.rs, src/evo/mod.rs)
Match the `detect::Detector` boxed-future convention EXACTLY (no `async-trait`).
- `execute.rs`: add `use std::{future::Future, pin::Pin};`. Change the trait to:
  ```rust
  pub trait Executor: Send {
      fn evaluate<'a>(&'a mut self, seq: &'a Sequence)
          -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>>;
  }
  ```
- `EchoExecutor::evaluate`: wrap the existing body in `Box::pin(async move { … })` (unchanged
  logic, still pure/deterministic).
- `mod.rs`: make `Engine::evaluate` and `Engine::run` `async`, awaiting each
  `executor.evaluate(s).await` in a **sequential loop** (preserves determinism; the `&mut` borrow
  forbids concurrency anyway). Keep the sorted-generation barrier after each evaluate pass.
- Migrate the P14 unit + determinism tests that call `run`/`evaluate` to `#[tokio::test]` +
  `.await` (execute.rs tests, mod.rs `run_once`/determinism/shape tests). `tokio` `macros`+`rt`
  are already default features.
- **Acceptance:** `cargo test` green; the determinism regression still asserts byte-identical
  `RunLog` across two seeded runs.

## Step 2 — `HarnessResult` retention (src/detect/harness.rs)
Additive, backward-compatible. All 3 construction sites are in this file.
- Extend the struct:
  ```rust
  pub struct HarnessResult {
      pub status: u16,
      pub body: String,
      pub request: ReproducibleRequest,
      /// Retained response headers (lowercased name → value): location, set-cookie,
      /// content-type, content-length. Empty when absent. (RT:BLOCKER-1)
      pub headers: Vec<(String, String)>,
      /// Final request URL after any followed redirects; with redirect(none) this is the
      /// request URL, and a 3xx keeps its `location` in `headers`. (RT:BLOCKER-1)
      pub final_url: String,
  }
  ```
- Add a small private helper `retain_headers(&reqwest::Response) -> Vec<(String,String)>` that
  filters the 4 named headers (case-insensitive), and capture `response.url().to_string()`
  **before** `read_capped_body` consumes the response, in all 3 sites (`inject_as`, `replay_as`,
  `observe`) + the new Step-3 method.
- **Acceptance:** existing detect tests still pass (they read only status/body/request); a new
  unit test drives a fixture returning a 302 + Set-Cookie and asserts `headers`+`final_url` retained.

## Step 3 — Shared multi-field submit method (src/detect/harness.rs)
SHARE the gate module + gate order; NEW API surface (settled contract).
```rust
pub async fn submit_form_multi(
    &self,
    identity: &Identity,
    url: &str,
    method: &str,                 // upper-cased by caller; typically POST
    fields: &[(String, String)],  // ALL fields filled at once (multi-locus)
) -> Result<HarnessResult, HarnessError>
```
- Gate order IDENTICAL to `inject_as`: scope(1) → method(2) → destructive-URL(3) → budget(4) →
  rate(5). Method gate denies POST/PUT/PATCH/DELETE unless `config.allow_destructive`. Budget
  decrement stays at gate 4 (so a method/scope/destructive denial sends NO request AND leaves
  budget untouched — the neutral guarantee).
- Build: GET → `identity.client.get(url).query(fields)`; POST → `identity.client.post(url).form(fields)`.
  Send via `identity.auth_ctx.send(rb, &url)`. Return the extended `HarnessResult` (Step 2).
- **Acceptance:** unit tests — scope refusal, destructive-URL denial, default POST denial (each
  `Err`, no send, budget unchanged); an allowed multi-field POST fills every field.

## Step 4 — surface::Input value/placeholder attrs (src/surface.rs, src/extract.rs)
Additive faithfulness for EVO-04 value heuristics.
- Add to `Input`: `#[serde(default)] pub value: Option<String>`, `#[serde(default)] pub
  placeholder: Option<String>`. Update the 3 literal sites (extract.rs:121 populate from scraped
  `value`/`placeholder` attrs; extract.rs test + report.rs test → `value: None, placeholder: None`).
- **Acceptance:** surface round-trips (serde back-compat: old JSON without the fields deserializes
  via `default`); extract test still green.

## Step 5 — `DefaultExecutor` (new src/evo/default_executor.rs, registered in src/evo/mod.rs)
- `EvoEgressConfig { submit_forms: bool, max_requests: usize }` (from CLI, Step 6).
- `DefaultExecutor { harness: Arc<Harness>, forms: Vec<surface::Form>, value_gen: ValueGen }`.
  Its `Harness` is built with an evo-specific `ScanConfig` where `allow_destructive =
  submit_forms` and `budget_max = max_requests` (the evo sub-ceiling), reusing scope +
  destructive_blocklist + a `HostRateLimiter`.
- **Gene building** (`fn genes_from(forms, captures) -> Vec<Gene>`): a `TypeText`/`Select` gene per
  form `Input` (value from heuristics), a trailing `Submit` gene per form. Tier-4 `qjs::
  CapturedRequest`s (passed as `&[CapturedRequest]`, empty when the `jstier4_qjs` feature is off)
  add extra submittable-endpoint genes. Feature-gate the qjs path behind `#[cfg(feature =
  "jstier4_qjs")]` at the call boundary; the core stays feature-agnostic (takes a slice).
- **Value heuristics (EVO-04, unique per-input tags):** for each input, pick by precedence
  existing `value` → `placeholder`-typed guess → name/kind class → generic tag. Classes: email
  (`esm{n}@example.com`), url (`http://example.com/esm{n}`), number (`{n}`), else `esm{n}` — where
  `{n}` is a **unique monotonically-increasing tag per input** (the canary seed P16 reuses).
- **`Executor::evaluate`**: translate the `Sequence` into one multi-field form submit — collect
  `TypeText`/`Select` gene values into `fields`, and when a `Submit` gene is present call
  `harness.submit_form_multi(&identity, url, method, &fields).await`.
  - On `Ok(res)`: build `SequenceOutcome` from raw signals (`applied_genes` = filled count,
    `submitted = true`, `revealed` = [] for now (real reveal-map is P16), `invalid_genes` =
    value-less genes). Retain `res.headers`/`final_url` internally for P16 (do NOT compute fitness).
  - On `Err(_)` (ANY gate denial): return `SequenceOutcome::default()` — **fully NEUTRAL**
    (submitted=false, revealed=[], applied=0, invalid=0): nothing to reward/penalize, never enters
    a reveal-map (RT:BLOCKER-3).
- **Acceptance (integration test, in-process fixture server like tests/common):**
  1. allowed run (`submit_forms=true`) against a multi-field form fixture → request sent with all
     fields, `submitted=true`;
  2. **negative control**: destructive form (blocklisted URL) OR `submit_forms=false` POST →
     NO request reaches the fixture (assert server hit-count unchanged) AND outcome ==
     `SequenceOutcome::default()`.

## Step 6 — CLI flags + ceilings header (src/cli.rs, src/main.rs)
- Add `--evo-submit-forms` (bool, default false) and `--evo-max-requests <N>` (default e.g. 0 =
  unlimited, mirroring detect budget semantics) to the arg struct + config (figment).
- A `log_run_ceilings(detect_budget, evo_max_requests)` path emits BOTH ceilings in the run
  header (criterion 5). Evo is not wired into a live command yet (P17/P18) — the flags populate
  `EvoEgressConfig` and the header function is unit-tested for emitting both numbers.
- **Acceptance:** `--help` shows both flags; a test asserts the header string contains both ceilings.

## Step 7 — Evo send-monopoly SMTC spec + negative control (.smtc/analyzers/send-monopoly.yaml, src/evo/execute.rs)
- Extend `send-monopoly.yaml` sources to include evo egress: add `"evo"` and `"Executor"` to
  `sources` (keep `detect`/`Detector`). Update the description to note evo:: is covered from P15.
- **Negative control** (mirrors `detect::harness::_bypass_direct_send`): add, behind the existing
  `test-bypass` feature, an evo function that calls `reqwest` `.send()` directly (e.g.
  `src/evo/execute.rs::_evo_bypass_direct_send`), to prove the spec fires on an evo bypass.
- Run `smtc spec run --root . --name send-monopoly` (structural). Record the result honestly: if
  the taint engine is degraded with the LSP, the **negative-control build + a Rust-level assertion
  that evo egress only calls harness** is the load-bearing proof. Also add a source-grep test (like
  the existing REVIEW-03 style, if present) asserting no `reqwest`/`.send(`/`.execute(` under
  `src/evo/` except the `#[cfg(feature="test-bypass")]` control.
- **Acceptance:** spec passes on normal build; `--features test-bypass` makes the monopoly check
  (spec or the grep test) FAIL.

## Verification (phase gate — all must hold)
- `cargo build` + `cargo build --features jstier4_qjs` clean.
- `cargo clippy --lib --tests` — zero NEW warnings in `src/evo/` + touched detect/surface code.
- `cargo test` (default) green, zero regressions vs the 160 baseline; new evo egress + harness +
  surface tests pass.
- Negative-control: `cargo build --features test-bypass` compiles the bypass; the monopoly
  check fails with it (proven fireable).
- **Single static musl**: `cargo zigbuild --release --target x86_64-unknown-linux-musl` (or
  `cargo build --release --target x86_64-unknown-linux-musl` if zig absent) → `ldd` = "not a
  dynamic executable"; `cargo tree -e no-dev` shows ZERO new OpenSSL/native-tls/`*-sys`/browser deps.
- Determinism regression still byte-identical.

## Non-goals (reaffirmed)
No fitness proxies/calibration (P16), no reveal-map build-up/gene elimination (P16), no crawl
coordinator wiring (P17), no enriched surface into detect (P17), no sidecar (P19).
