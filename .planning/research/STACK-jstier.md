# STACK-jstier.md — JavaScript-Handling Tiers (2 static analysis · 4 bounded QuickJS · 5 render feasibility)

> Scope: crate choices for the JS tiers of the cost-graduated analysis ladder in a **single statically-linked `x86_64-unknown-linux-musl` async (tokio) security crawler**.
> Non-goals (sibling tasks, already researched): HTTP client, HTML parser (scraper/lol_html), auth, crawl frontier, build/packaging.
> Constraints driving every choice: **single static musl binary** (a bundled C lib is OK *iff* it links statically via `cc` at build and needs **no runtime `.so`**), **tokio-async or `spawn_blocking`-friendly**, **hard-bounded execution at Tier 4**, **current source-verified versions only**.
> All versions read directly from the **crates.io sparse index (`index.crates.io`) on 2026-07-14**, cross-checked against **docs.rs** for API surface. Not from memory.

---

## TL;DR recommendations

| Tier | Pick | Version | One-line why |
|---|---|---|---|
| **2 — static JS analysis** | **`oxc_parser` (+ `oxc_ast`, `oxc_allocator`, `oxc_ast_visit`)** | **0.140.0** | Fastest maintained Rust JS/TS parser; pure-Rust musl-clean; arena AST + `Visit` trait ideal for harvesting `fetch`/XHR/axios/URL literals + route tables. |
| **2 — fallback** | **`regex`** (already in tree via reqwest/tokio) | 1.11.x | For minified/inline one-liners or truncated bundles where a full parse is overkill or fails — heuristic pass only. |
| **4 — bounded QuickJS** | **`rquickjs`** (features `loader`, `futures`, `parallel`) | **0.12.1** | Only binding exposing **all three** enforced limits (`set_memory_limit`, `set_max_stack_size`, `set_interrupt_handler`) + GC control + ES modules + async; QuickJS C compiles statically into musl via `cc`, no runtime `.so`. |
| **5 — render + taint** | *(deferred v2)* Servo *or* webkit2gtk-rs | — | Neither is a static single musl binary; both are v2. |

**Static-musl verdict, per tier:**
- **Tier 2 (oxc / swc / boa):** ✅ 100% pure Rust, zero C, zero runtime `.so`. **Tier 2 (tree-sitter):** ✅ static but pulls C (grammar + runtime) compiled by `cc` — self-contained, no runtime `.so`.
- **Tier 4 (rquickjs):** ✅ QuickJS C is compiled statically by `cc` at build; pre-generated bindings mean **no libclang/bindgen at build** and **no runtime shared lib**. Needs only a C cross-compiler.
- **Tier 5 (Servo / WebKitGTK):** ❌ **Not achievable as a static single binary.** WebKitGTK dynamically links system `.so`s (GTK/GLib/WebKit); Servo needs nightly + a Chromium-class build. Deferred.

---

## 1. Tier 2 — Static JavaScript analysis (parse, DON'T execute)

Goal: from inline `<script>` bodies and bundled `.js`, statically extract **endpoints/routes/request templates** — `fetch(...)`, `XMLHttpRequest.open(...)`, `axios.get/post(...)`, `$.ajax(...)`, URL string literals + template literals, and client-router route tables (React Router `<Route path>`, `createBrowserRouter([...])`, Vue Router `routes:[...]`, `app.get('/x')`-style tables). No execution.

### Candidates

| crate | version | role | fit (static-musl + AST-walk ergonomics) | alternative rejected |
|---|---|---|---|---|
| **oxc_parser** (+ `oxc_ast`, `oxc_allocator`, `oxc_ast_visit`) | **0.140.0** (2026-07-14, MSRV **1.95.0**) | Fastest Rust JS/TS/JSX parser; produces a typed, arena-allocated AST | **Pure Rust, musl-clean, zero C.** Deps are all pure-Rust (`bitflags`, `memchr`, `num-bigint/traits`, `rustc-hash`, `seq-macro`, `cow-utils`, `oxc_*`). Arena (`oxc_allocator::Allocator`) → one bump-alloc per file, freed wholesale; parse in `spawn_blocking`. `oxc_ast_visit::Visit`/`walk_*` gives a zero-boilerplate typed visitor to match `CallExpression` callee shapes + `StringLiteral`/`TemplateLiteral`. **MIT.** | — (this is the primary) |
| swc_ecma_parser | **41.1.2** (2026-06-08) | Battle-tested parser at the heart of the `swc` toolchain | Pure Rust, musl-clean, **but heavy**: pulls the whole `swc_common` (source-map/interner/`Globals` thread-local) + `swc_atoms` + `swc_ecma_ast` + `swc_ecma_visit` graph. Ergonomics require a `SourceMap`/`Handler` + `Globals` scope even to parse one string. **Apache-2.0.** | **Rejected as primary:** correct + maintained, but the ceremony and dep weight beat only make sense if you were *also* transforming/emitting JS. For read-only extraction oxc is faster and far leaner. |
| boa_parser | **0.21.1** (2026-03-29, MSRV 1.88) | Parser front-end of the **Boa** JS *engine* | Pure Rust, musl-clean (`bitflags`, `boa_ast`, `boa_interner`, `regress`, `icu_properties`, `rustc-hash`). **Unlicense OR MIT.** But the AST is tuned for feeding Boa's interpreter (interner-heavy `Sym` identifiers), so walking it to string-match calls is clumsier and slower than oxc. | **Rejected:** you'd adopt an engine's parser without the engine; oxc is purpose-built as a standalone parser and is faster. |
| tree-sitter + tree-sitter-javascript | tree-sitter **0.26.11** (2026-07-12, MSRV 1.77) · grammar **0.25.0** (2025-09-01) | Incremental GLR parser producing an untyped CST; query language (`.scm` S-expressions) | **Static but C-backed:** both build a C runtime + C grammar via a `cc` build-script → links statically, **no runtime `.so`** (musl-OK, needs a C cross-compiler). Strength: **error-tolerant** — parses truncated/obfuscated/partial bundles that oxc rejects; `Query` captures (e.g. `(call_expression function: (identifier) @f (#eq? @f "fetch"))`) are a clean way to pattern-match sinks. Weakness: **untyped CST** (no semantic node types, no scope) → more manual node-kind matching; two extra C deps. **MIT.** | **Rejected as primary; keep as optional resilience path:** ideal only for messy/minified real-world bundles where a strict parser fails. Adds C build surface oxc avoids. |
| regex-heuristic fallback (`regex`) | `regex` 1.11.x (pure Rust, already transitive) | Pattern-scan for `fetch\(|\.open\(|axios\.|['"]/[\w/.-]+['"]` etc. without parsing | Pure Rust, musl-clean, zero AST cost. Fast, but **no structure** → false positives (URLs in comments/strings that aren't requests), can't resolve `` `/api/${x}` `` templates or associate a route with its handler. | Not a competitor to a parser — a **degraded-mode** complement. |

### Recommendation
**Primary: `oxc_parser` 0.140** — fastest, actively maintained (released the day of this research), pure-Rust musl-clean, and its typed `Visit` AST is the most ergonomic surface for walking to `CallExpression` callees (`fetch`, `axios.get`, `XMLHttpRequest.prototype.open`, `$.ajax`), collecting `StringLiteral`/`TemplateLiteral` URL operands, and scraping route-table array/object literals.

**When the regex fallback suffices:** use it (not a parser) when (a) the input is a **minified/inline one-liner or a truncated/streamed chunk** where you only need a cheap "does this file even mention `fetch`/`/api/`?" pre-filter before deciding to parse, or (b) `oxc_parser` returns fatal syntax errors on obfuscated/exotic bundles — fall back to a regex sweep for URL-shaped literals rather than dropping the file. For structured extraction where correctness matters, always prefer the oxc AST. **`tree-sitter-javascript` is the middle option** if error-tolerant parsing of hostile/partial bundles becomes a recurring need — adopt it *only then*, accepting the extra C build surface.

**Confidence: HIGH** on versions/maintenance and musl-cleanliness (dep lists read from the index). **MEDIUM** on "oxc AST is the most ergonomic" — a defensible engineering judgment, not a measured fact; validate with a spike over a handful of real bundles.

**Note (oxc MSRV):** oxc_parser 0.140 requires **Rust 1.95.0** (bumped 2026-07-14) — the highest MSRV in the JS stack. Confirm the pinned toolchain (packaging sibling). If 1.95 is too new, oxc 0.139 (MSRV 1.94) / 0.137 are drop-in older pins.

---

## 2. Tier 4 — Bounded QuickJS execution (instrumented logic sandbox)

Goal: embed an **instrumented, sandboxed JS *logic* engine** (NOT a browser) to run request-construction, route registration, simple event handlers, validation logic, basic DOM shims, API-response processing, and simple state reducers — under **hard memory + stack + interrupt(time) limits** + ES modules, driven from a tokio `spawn_blocking` pool.

### Candidates

| crate | version | role | fit (static-musl + enforced bounds) | alternative rejected |
|---|---|---|---|---|
| **rquickjs** | **0.12.1** (2026-07-06, MSRV **1.87**) | High-level, safe Rust bindings to QuickJS (Bellard) / quickjs-ng | **Exposes every bound we need** (`Runtime::set_memory_limit`, `set_max_stack_size`, `set_interrupt_handler`) + `set_gc_threshold`/`run_gc`/`memory_usage` for instrumentation. ES modules via the **`loader`** feature (`set_loader`, custom `Resolver`/`Loader`). Async via **`futures`** (`AsyncRuntime`/`AsyncContext`) and **`parallel`** (makes `Runtime: Send` so it moves into `spawn_blocking`). C engine (`rquickjs-sys` 0.12.1) is compiled by **`cc`** at build with **pre-generated bindings** (bindgen is opt-in via the `bindgen` feature) → **static, no libclang at build, no runtime `.so`.** **MIT.** | — (this is the pick) |
| quickjs_runtime | **0.15.7** (2025-09-17) | Hirofa's higher-level event-loop runtime over `hirofa-quickjs-sys` | Also `cc`-static (musl-OK), and it can select Bellard or **quickjs-ng**. **But wrong shape for a bounded sandbox:** it's an event-loop/worker-thread abstraction that pulls **tokio (`rt`,`rt-multi-thread`)**, `flume`, `rand`, `lru`, `string_cache`, and—if the `typescript` default feature is on—**the entire swc stack** (dozens of pinned `swc_*` crates). Heavyweight; limit-setting is less direct than rquickjs's flat `Runtime` API. | **Rejected:** too much runtime/dep surface for a "run this snippet under hard caps" job; disable `typescript` and you still get an event-loop model you don't want here. |
| quick-js / quickjs-rs (`quick-js`) | **0.4.1** (2021-03-15) | Thin wrapper over `libquickjs-sys` | `cc`-static in principle, **but ABANDONED** (last release 2021-03) and its `Context`-centric API does **not** ergonomically surface `set_max_stack_size` / interrupt-handler / memory-limit control. | **Rejected: unmaintained (~5 yr stale)** and missing the instrumentation surface. Do not adopt. |

### QuickJS static-musl confirmation
`rquickjs-sys` 0.12.1's only build dep is **`cc`** (with `bindgen` *optional*, gated behind the `bindgen`/`update-bindings` features and used solely to regenerate the checked-in bindings). Therefore the QuickJS C source is **compiled into the binary statically at build time**; the default build needs **no libclang** and produces **no runtime `.so` dependency**. This holds for `x86_64-unknown-linux-musl` given a C cross-compiler (the packaging sibling's concern). ✅ **Single-static-binary goal met at Tier 4.**

### Exact rquickjs limit-setting API (verified against docs.rs, rquickjs-core 0.12.1 `runtime/base.rs`)

Confirmed signatures on `rquickjs::Runtime`:
- `pub fn set_memory_limit(&self, limit: usize)` — *"Set a limit on the max amount of memory the runtime will use. Setting the limit to 0 is equivalent to unlimited memory. Note that is a Noop when a custom allocator is being used, as is the case for the `rust-alloc` or `allocator` features."*
- `pub fn set_max_stack_size(&self, limit: usize)` — *"Set a limit on the max size of stack the runtime will use. The default values is 256x1024 bytes."*
- `pub fn set_interrupt_handler(&self, handler: Option<Box<dyn FnMut() -> bool + Send>>)` — *"Set a closure which is regularly called by the engine when it is executing code. If the provided closure returns `true` the interpreter will raise an uncatchable exception and return control flow to the caller."*
- `pub fn set_gc_threshold(&self, threshold: usize)`, `pub fn run_gc(&self)`, `pub fn memory_usage(&self) -> JSMemoryUsage` — instrumentation.

```rust
use std::time::{Duration, Instant};
use rquickjs::{Runtime, Context};

// Sync sandbox (drive from tokio::task::spawn_blocking).
let rt = Runtime::new()?;                     // do NOT enable "rust-alloc"/"allocator": that NO-OPs set_memory_limit

// 1) HARD MEMORY CAP — bytes. 0 = unlimited (so always pass a real value).
rt.set_memory_limit(16 * 1024 * 1024);        // e.g. 16 MiB ceiling; alloc past it fails inside JS

// 2) HARD STACK CAP — bytes (default 256 KiB). Bound recursion / deep call chains.
rt.set_max_stack_size(512 * 1024);            // e.g. 512 KiB

// 3) INTERRUPT / TIMEOUT — returning true raises an *uncatchable* exception and unwinds to Rust.
let deadline = Instant::now() + Duration::from_millis(50);
rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));  // wall-clock time budget

// (optional) tune GC pressure / inspect usage for instrumentation
rt.set_gc_threshold(4 * 1024 * 1024);
let _usage = rt.memory_usage();

let ctx = Context::full(&rt)?;                 // ES modules available with the "loader" feature via rt.set_loader(..)
ctx.with(|ctx| {
    // ctx.eval(...) / Module::evaluate(...) runs under all three caps above.
});
```

Recommended `Cargo.toml`:
```toml
rquickjs = { version = "0.12", default-features = false, features = [
  "loader",     # ES module resolver/loader (set_loader / Resolver / Loader)
  "futures",    # AsyncRuntime/AsyncContext for async host functions
  "parallel",   # Runtime: Send + Sync  -> move into a spawn_blocking pool
  # do NOT enable "rust-alloc" or "allocator": either NO-OPs set_memory_limit (see docs note)
] }
```
> **Async pattern:** run each bounded snippet on `tokio::task::spawn_blocking` (JS execution is CPU-bound and synchronous under the interrupt handler). Use `parallel` so the `Runtime`/`Context` can be owned by the blocking task; reach for the `futures`/`AsyncContext` API only if you need host functions that themselves `.await`.

### Recommendation
**`rquickjs` 0.12.1.** It is the only binding of the three that exposes **all three enforced limits** plus GC/usage instrumentation and ES-module support, is **actively maintained** (released 2026-07-06), and its C engine links **statically into a musl binary with no runtime `.so`**. Reject `quick-js` (unmaintained, no limit surface) and `quickjs_runtime` (event-loop/dep-heavy, wrong shape for a hard-bounded logic sandbox).

**Confidence: HIGH** — every limit signature verified verbatim from docs.rs for 0.12.1; static-`cc` build confirmed from the `rquickjs-sys` index record.
**Caveat:** the memory limit is a **NO-OP if `rust-alloc`/`allocator` is enabled** — keep the default libc allocator so `set_memory_limit` is enforced. The interrupt handler is polled by the engine "regularly," so the time cap is *near*-wall-clock, not cycle-exact — pair it with the outer `spawn_blocking` timeout as defence-in-depth.

---

## 3. Tier 5 — Full render + taint analysis (feasibility only, DEFERRED to v2)

Goal (v2): full DOM rendering + runtime taint analysis. Two routes evaluated for embedding from Rust; both fail the single-static-musl constraint.

| option | maturity (2026) | static single musl binary? | build weight |
|---|---|---|---|
| **Servo** (embed via its WebView API) | Reviving under Igalia/Linux Foundation Europe; ~79% Web Platform Tests (end-2024) and improving; **embedding still typically needs Rust nightly** (as of early 2025) and the API is not yet stable. | **❌ No.** Modular Rust crates, but the engine pulls **SpiderMonkey + Stylo + WebRender** (C/C++/asm); a self-contained static musl build is not a supported target. | **Very heavy** — a browser-engine build; hours, large toolchain, GPU/graphics stack. |
| **webkit2gtk-rs** (drive system WebKitGTK) | Mature bindings, but rendering quality/perf on Linux is inconsistent (known text-rendering/crash complaints). | **❌ No — architecturally impossible.** Dynamically links system **WebKitGTK + GTK+ + GLib** `.so`s; requires those dev/runtime libs installed on every host. | Light Rust side, but **hard runtime dependency** on a large system stack — the opposite of a self-contained binary. |

**Conclusion:** Tier 5 is **correctly deferred to v2.** Neither embedding a browser engine (Servo) nor binding a system webview (WebKitGTK) can coexist with the "single static musl binary" invariant that tiers 1–4 uphold. If/when Tier 5 ships, it will be a **separate, dynamically-linked (or containerized) sidecar**, not part of the static crawler binary. Revisit once Servo's embedding API stabilizes off-nightly and offers a linkable target.

**Confidence: HIGH** on the static-binary verdict (both routes depend on non-static system/graphics stacks); **MEDIUM** on Servo's exact 2026 embedding stability (fast-moving; re-check at v2 planning).

---

## 4. Feature-flag + dependency layout

Keep tiers behind Cargo features so a lean build (Tier 1–2 only) doesn't pull the QuickJS C toolchain, and Tier 4 is opt-in.

```toml
[dependencies]
# --- Tier 2: static JS analysis (pure Rust, always on) ---
oxc_allocator  = "0.140"
oxc_parser     = "0.140"
oxc_ast        = "0.140"
oxc_ast_visit  = "0.140"
regex          = "1.11"                     # heuristic fallback (already transitive; pin explicitly)

# --- Tier 2 optional: error-tolerant CST for hostile/partial bundles (C via cc, static) ---
tree-sitter            = { version = "0.26", optional = true }
tree-sitter-javascript = { version = "0.25", optional = true }

# --- Tier 4: bounded QuickJS logic sandbox (C via cc, static; opt-in) ---
rquickjs = { version = "0.12", default-features = false, features = [
  "loader", "futures", "parallel",
], optional = true }
# NB: never enable rquickjs "rust-alloc"/"allocator" — it NO-OPs set_memory_limit.

[features]
default        = ["jstier2"]                # Tier 2 static analysis on by default
jstier2        = []                         # oxc + regex (pure Rust)
jstier2_ts     = ["dep:tree-sitter", "dep:tree-sitter-javascript"]  # error-tolerant CST path
jstier4_qjs    = ["dep:rquickjs"]           # bounded QuickJS execution (adds C build via cc)
# Tier 5 (Servo/WebKitGTK) intentionally absent — deferred to v2, cannot be a static musl feature.
```

**Layout rationale**
- **Tiers 1–3 stay pure-Rust musl-clean.** `jstier4_qjs` is the only feature that introduces C (`cc`) into the JS path; gate it so a minimal build (extract-only) needs no C compiler beyond what TLS already requires.
- `oxc_*` crates are **version-locked in lockstep** (all `0.140`) — they share an internal ABI and MUST move together; bump them as a set.
- Run **both Tier 2 parsing and Tier 4 execution off the async executor** via `tokio::task::spawn_blocking` (CPU-bound + synchronous under the interrupt handler); the `parallel` feature makes the rquickjs `Runtime` `Send` for the pool.
- The `bindgen` feature of `rquickjs-sys` stays **off** → build uses checked-in bindings, so **no libclang** is needed for the musl cross-build.

### Version + license summary (index-verified 2026-07-14)
| crate | version | date | MSRV | license | musl / C |
|---|---|---|---|---|---|
| oxc_parser / oxc_ast / oxc_allocator / oxc_ast_visit | 0.140.0 | 2026-07-14 | 1.95.0 | MIT | pure Rust ✅ |
| swc_ecma_parser (rejected) | 41.1.2 | 2026-06-08 | — | Apache-2.0 | pure Rust ✅ (heavy dep tree) |
| boa_parser (rejected) | 0.21.1 | 2026-03-29 | 1.88.0 | Unlicense OR MIT | pure Rust ✅ |
| tree-sitter (optional) | 0.26.11 | 2026-07-12 | 1.77 | MIT | C via `cc`, static, no runtime `.so` |
| tree-sitter-javascript (optional) | 0.25.0 | 2025-09-01 | — | MIT | C via `cc`, static |
| **rquickjs** | **0.12.1** | 2026-07-06 | 1.87 | MIT | QuickJS C via `cc`, static, no runtime `.so` |
| rquickjs-sys | 0.12.1 | 2026-07-06 | — | MIT | `cc` build; bindgen optional (off) |
| quickjs_runtime (rejected) | 0.15.7 | 2025-09-17 | — | MIT | `cc`-static but dep-heavy/event-loop |
| quick-js / quickjs-rs (rejected) | 0.4.1 | 2021-03-15 | — | MIT | **UNMAINTAINED (2021)** |

### Per-section confidence
| section | confidence | note |
|---|---|---|
| 1 · Tier 2 parser choice (oxc) | **HIGH** versions/maintenance/musl; **MEDIUM** "most ergonomic AST" (judgment — spike to confirm) |
| 2 · Tier 4 QuickJS (rquickjs) | **HIGH** — limit API verified verbatim on docs.rs 0.12.1; static-`cc` confirmed from index |
| 3 · Tier 5 feasibility | **HIGH** on "not a static binary"; **MEDIUM** on Servo's exact 2026 embedding stability |
| 4 · feature/dep layout | **HIGH** — standard gating; versions index-verified |

### Flags to re-confirm before locking
1. **oxc MSRV 1.95.0** (2026-07-14) — newest in the whole crawler stack; verify the pinned toolchain, or pin oxc 0.139 (MSRV 1.94) / 0.137.
2. **rquickjs `rust-alloc`/`allocator` must stay OFF** — otherwise `set_memory_limit` silently NO-OPs (documented). Add a build-time assert/test that a >limit allocation actually throws.
3. **QuickJS musl cross-build** — smoke-build `--target x86_64-unknown-linux-musl` early to confirm `cc` links the QuickJS C statically with no `.so` (musl C toolchain = packaging sibling).
4. **tree-sitter is opt-in only** — enabling `jstier2_ts` adds a C grammar+runtime build; don't pull it into the default (pure-Rust) profile unless error-tolerant parsing is actually needed.
