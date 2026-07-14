# Phase 7 — Context: Analysis ladder — bounded QuickJS (Tier 4)

## Goal (RENDER-04 / RENDER-05)
Add **Tier 4** to the cost-graduated analysis ladder: an *instrumented JS **logic** engine*
(NOT a browser) that executes page JavaScript — request construction, route registration,
simple event handlers, validation, DOM-lite shims, API-response processing, state reducers —
under **enforced memory + stack + interrupt(time) limits**, captures the URLs/requests/routes
the logic constructs, and feeds them (scope-normalized) into the crawl surface + frontier.
The default build stays a single static musl binary; `--features jstier4_qjs` stays static too.

## Inherited base (read, verified on disk)
- **`src/qjs.rs`** (feature `jstier4_qjs`) — the Phase-1 *proven* bound spike: `run_with_time_limit`
  (installs `set_interrupt_handler`, kills `while(true){}`) and `run_with_stack_limit`
  (`set_max_stack_size`, bounds deep recursion). `BoundedOutcome::{Completed,Bounded(String)}`.
  These functions + their `tests/qjs_bound.rs` watchdog tests MUST keep working (Phase-1 evidence).
- **`src/ladder.rs`** — the Phase-6 ladder framework:
  - `trait Tier { fn id()->TierId; fn analyze(&ResponseCtx,&mut Discovered)->Signals }`.
  - `ResponseCtx{url,status,content_type,body}` + `is_html()/is_javascript()`.
  - `Discovered{links,forms,endpoints,scripts}` blackboard; helpers `record_discovered`,
    `looks_like_url`, `substitute_placeholders`; `push_link/push_endpoint` dedup.
  - `Signals` (is_javascript/has_scripts/script_bytes/spa_markers/route_manifest/data_endpoints/
    unresolved_routes) accumulate + `merge`.
  - `EscalationPolicy::justifies(next,&Signals)`; `Ladder::new(cfg)` assembles Tier1(HtmlTier),
    Tier2(`#[cfg(jstier2)]` StaticJsTier), Tier3(HandlersTier); `Ladder::run` = cheapest-first,
    escalate-only-when-justified; per-tier toggles in `LadderConfig`.
  - **Tier 2 drains `acc.scripts` via `std::mem::take`** → Tier 4 cannot rely on it; must re-extract
    inline scripts from the HTML body itself.
- **`src/crawl.rs`** — builds `Arc<Ladder>` once; runs `ladder.run(rctx)` inside `spawn_blocking`
  (CPU-bound + sync — exactly the QuickJS execution model); ladder links → frontier via the existing
  scope/destructive/depth `enqueue_candidate`; `endpoints` → report → `AttackSurface`.
- **`src/config.rs` / `src/cli.rs`** — `tier{1,2,3}_enabled` + `escalate_min_script_bytes` config
  (figment-layered) + `--no-tier{1,2,3}` CLI. Mirror for tier4.

## STACK-jstier.md constraints (verified)
- rquickjs **0.12.1**, features **`loader,futures,parallel`** — already in Cargo.toml, `optional`,
  gated by `jstier4_qjs`. **NEVER** enable `rust-alloc`/`allocator` (silently NO-OPs
  `set_memory_limit`). Confirmed absent.
- `set_memory_limit(usize)` (0=unlimited → always pass real value), `set_max_stack_size(usize)`
  (default 256 KiB), `set_interrupt_handler(Some(Box<dyn FnMut()->bool+Send>))` (returning `true`
  raises an *uncatchable* exception → unwinds to Rust). QuickJS C links statically via `cc`
  (pre-generated bindings, no libclang, no runtime `.so`). Pair the interrupt time cap with the
  outer `spawn_blocking` as defence-in-depth.
- Toolchain verified: rustc/cargo **1.96.0**; `cargo-zigbuild` + `zig` present (host has no
  `musl-gcc`; Phase 1/6 already built musl via zigbuild). rquickjs 0.12.1 ships pre-generated
  bindings for `x86_64-unknown-linux-musl` (no `bindgen`).

## rquickjs 0.12.1 API surface (verified in local crate source)
- `Runtime::new()`, `set_memory_limit`, `set_max_stack_size`, `set_interrupt_handler`.
- `Context::full(&rt)`, `ctx.with(|ctx| …)`, `ctx.eval::<V,S>` / `eval_with_options` (default
  `global:true, strict:true, promise:false`) — will eval user JS with **`strict:false`** (browser
  `<script>` is sloppy).
- `ctx.globals() -> Object`; `Object::set/get`; `Function::new(ctx, closure)` where a plain
  `Fn(A..)->R` (arity ≤ 8) implements `IntoJsFunc` — used for the instrumented **host sinks**.
- Capture strategy: **Rust host callbacks** (`__ev_req(kind,method,url,body)`,
  `__ev_route(kind,path)`) push into `Arc<Mutex<Vec<…>>>` — captures incrementally in Rust so a
  post-bound (OOM/interrupt) JS read is never required; robust under hostile input.

## Escalation rule for Tier 4 (derived)
Tier 4 executes JS only when **executable JS is present**: `justifies(Qjs) = is_javascript ||
has_scripts`. A pure-HTML page (no `<script>`) never invokes it (SC4 "not on every page"); a
scripted page / JS bundle does. Bounds protect against hostile scripts on the pages that do escalate.

## Success criteria (ROADMAP Phase 7)
1. Feature-gated (`jstier4_qjs`); default build stays single static musl; feature build also static (`ldd` clean).
2. Enforced memory + stack + interrupt limits demonstrably bound a hostile/looping script (killed, not the crawler); `rust-alloc`/`allocator` NOT enabled — verified.
3. On a page whose endpoints are reachable only via client-side request-construction JS, Tier 4 discovers requests Tiers 1-3 miss, feeding them to the surface + frontier.
4. QuickJS runs only when the ladder escalates to it (justified), not on every page.

## Standing invariants (verify at end)
default + `--features jstier4_qjs` musl builds BOTH fully static (`file`/`ldd`); rustls-only
(Cargo.lock grep clean); single reqwest 0.13; deterministic network-free tests.
