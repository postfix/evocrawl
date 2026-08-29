---
author: architect
responsible: engineer
phase: 113
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSPA-01, DOMSPA-02, DOMSPA-03, SEC-21, OUT-22]
---

# Phase 113 — PLAN (executable; file:line anchors verified against disk 2026-07-24)

## CDP / chromiumoxide surface used (all pre-generated in `chromiumoxide_cdp-0.9.1`; ZERO new crate)
- `Browser::start_incognito_context()` / `quit_incognito_context()` — `browser/mod.rs:327,347`
  (wrap `Target.createBrowserContext` / `disposeBrowserContext`). `new_page` opens in the active
  context — `browser/mod.rs:382-397`.
- `Page::evaluate_function(fn)` — awaits the returned Promise (`page.rs:1165-1218`, doc: "This will
  wait until the promise resolves") — the event-driven settle await path.
- Existing: `Page::evaluate_on_new_document`, `Page::evaluate_expression`, `Fetch.*`
  (`ContinueRequestParams`/`FailRequestParams`), `Page::event_listener::<EventRequestPaused>`.

## SC1 — SPA route reveal → frontier (DOMSPA-01)
- **proto (`proto/src/lib.rs`):** add `SidecarResponse.spa_routes: Vec<String>` with
  `#[serde(default, skip_serializing_if = "Vec::is_empty")]`, inserted after `taint_flows` (`:176`),
  before `error` (`:177`).
- **sidecar `INIT_SCRIPT` (`main.rs:35-179`):** add `spa_routes: []` to the `st` init object
  (`:38`); add `recordRoute()` (pushes `location.href`, dedup) + wrap `history.pushState` /
  `history.replaceState` and `addEventListener('hashchange'|'popstate', recordRoute)`.
- **sidecar `run` (`main.rs:262-371`):** after `read_flows` (`:348`), set
  `resp.spa_routes = filter_scope(read_spa_routes(&page).await, &policy.allowed_hosts);` — the SAME
  existing gate (`filter_scope`, `:577-597`). New helper `read_spa_routes` (mirrors `read_reveals`).
- **core `absorb` (`sidecar_executor.rs:319-324`):** after the `discovered_urls` merge loop, add a
  dedup-merge of `resp.spa_routes` into `self.discovered_urls`.
- **Navigation stays in-page:** no new `page.goto`. Routes are frontier data only.

## SC2 — open shadow-root sinks + closed-root honesty (DOMSPA-02)
- **`INIT_SCRIPT`:** refactor the observer callback into a shared `onMutations(muts)` (records nodes
  + updates `st.lastMutation`); `observeTree(target)` helper. Hook `Element.prototype.attachShadow`:
  call original, get the returned root; on `mode:'closed'` → `recordCap('shadow-dom','NotObserved',
  <reason>)` and DO NOT walk; else `observeTree(root)` (observers don't pierce shadow boundaries).
- Shared-prototype sink hooks already on `Element.prototype` fire mode-agnostically — NO change to
  the sink hook set (that is P114). Closed-root sink writes are still observed via those hooks.

## SC3 — capability-status+reason wire channel (OUT-22)
- **proto:** new `pub struct WireCapability { family: String, status: String, reason: String }`
  (`#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]`); add
  `SidecarResponse.capabilities: Vec<WireCapability>` with
  `#[serde(default, skip_serializing_if = "Vec::is_empty")]`, after `spa_routes`.
- **`INIT_SCRIPT`:** `capabilities: []` in `st`; `recordCap(family,status,reason)` (dedup).
- **sidecar `run`:** new `read_capabilities(&page)` (JSON-decode `st.capabilities`); set
  `resp.capabilities` = recorded rows (+ a `settle`/`Degraded` row if the settle cap was hit).
- **core `SidecarExecutor`:** add field `capabilities: Vec<proto::WireCapability>` (init `Vec::new()`
  in `spawn`, `:130-144`); in `absorb` accumulate deduped; add `pub fn capabilities(&self) ->
  &[proto::WireCapability]` accessor (for P118).

## SC4 — event-driven bounded settle (DOMSPA-03)
- **`INIT_SCRIPT`:** `nowTs()` (performance.now fallback Date.now); `st.lastMutation = nowTs()`
  updated in `onMutations`; `window.__evocrawl_settle(quietMs, capMs)` → Promise resolving `'quiet'`
  when `now - lastMutation >= quietMs`, or `'cap'` when `now - start >= capMs`; a
  `Promise.resolve().then(...)` microtask drain before resolving.
- **sidecar (`main.rs:599-602`):** rewrite `settle` → `async fn settle(page: &Page) -> bool`
  returning whether the hard cap was hit; consts `SETTLE_QUIET_MS=32`, `SETTLE_CAP_MS=400`; uses
  `page.evaluate_function("() => (window.__evocrawl_settle ? window.__evocrawl_settle(32,400) :
  Promise.resolve('quiet'))")`; on Err falls back to a 120 ms sleep, returns false.
- **`run`:** thread `let mut settle_capped = settle(&page).await;` (nav, `:304`),
  `settle_capped |= settle(&page).await;` per gene (`:316`) + final (`:339`); feeds SC3's settle row.

## SC5 — per-sequence incognito isolation (SEC-21 ✎I-M5) — DEC-113-1
- **sidecar `run` (`main.rs:262-371`):** before `new_page`, `let incognito =
  self.browser.start_incognito_context().await.is_ok();`; after `page.close()` (`:369`), `if
  incognito { let _ = self.browser.quit_incognito_context().await; }`. `run` is `&mut self` so
  `self.browser` is mutably reachable; the `&mut Self` from `start_incognito_context` is dropped by
  `.is_ok()` before the shared `new_page` borrow.

## SC6 — tests + gates (BUILD-37/38, SEC-21)
- **DEFAULT pure-Rust set-membership tests** (`sidecar_executor.rs` `mod tests`, via the existing
  net-free `cat_executor` stand-in, `#[tokio::test]`): (a) `absorb` folds `spa_routes` into
  `discovered_urls` deduped (HashSet membership, never order); (b) `absorb` accumulates the
  capability channel deduped across evals. **+2 to the default count (403→405).**
- **`url_allowed` denial unit tests** (`sidecar/src/main.rs` `mod tests`, net-free — pure fn): a
  pushState-triggered off-scope `fetch` is DENIED; a web-component-internal request is scope+method
  gated (off-scope GET denied, in-scope destructive POST denied). Run via `cargo test -p
  evocrawl-sidecar` (NOT in the root default gate — non-virtual workspace, no default-members).
- **Real-Chrome `#[cfg(feature="sidecar")]`+`#[ignore]`** E2E (`tests/dom_xss_spa_reach.rs`, NEW):
  SPA-route reveal + open-shadow sink + closed-shadow `NotObserved` capability + per-eval isolation
  (a `windowName`/storage source seeded in eval 1 does not leak a flow into eval 2) — set-membership,
  NOT in the default gate. Compiles under `--features sidecar,dom-xss`.
- **Gates:** `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff Cargo.lock` empty;
  `git diff proto/Cargo.toml sidecar/Cargo.toml Cargo.toml` shows NO new dep; default
  `SidecarResponse` JSON has no `spa_routes`/`capabilities` keys (skip-if-empty — proto round-trip
  test); default `cargo test` = 405/0; `cargo build --features dom-xss` + `cargo test --features
  dom-xss` green; `cargo build -p evocrawl-sidecar` compiles; `cargo test --features
  dom-xss,sidecar -- --list` shows the new `#[ignore]` test; clippy 0 new.

## Verification commands (exact) — see VERIFICATION.md for pasted output
```
cargo tree -e no-dev | sha256sum
git diff --stat Cargo.lock
git diff proto/Cargo.toml sidecar/Cargo.toml Cargo.toml
cargo test 2>&1 | grep 'test result' | awk '{p+=$4;f+=$6}END{print p" passed "f" failed"}'
cargo build --features dom-xss && cargo test --features dom-xss 2>&1 | grep -c 'test result: ok'
cargo build -p evocrawl-sidecar
cargo test -p evocrawl-sidecar 2>&1 | grep 'test result'
cargo test --features dom-xss,sidecar --test dom_xss_spa_reach -- --list
cargo clippy 2>&1 | grep -c warning ; cargo clippy --features dom-xss 2>&1 | grep -c warning
```
