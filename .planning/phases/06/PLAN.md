# Phase 6 — Plan: Analysis ladder (framework + static JS, Tiers 1–3)

## Design overview
A **cost-graduated ladder** runs on every fetched response body (HTML or JS), cheapest tier first,
escalating to the next tier only when a justification rule fires. Each tier implements a `Tier`
trait; the `Ladder` owns the ordered tiers, per-tier enable toggles, and the escalation policy.
The ladder replaces the direct `extract_page` call in `crawl::fetch_one` — Tier 1 IS the existing
HTML extraction, now behind the trait. Discovered links flow to the frontier (scope-filtered) and,
together with explicitly-recorded discovered endpoints, into the attack surface.

```
response(body, url, content-type)
  └─> Ladder::run
        Tier1 HtmlTier      (always if enabled)  -> links, forms, scripts[], signals(scripts/spa/manifest)
        [escalate? is_js || scripts>=thresh || spa_markers || unresolved_routes]
        Tier2 StaticJsTier  (jstier2 feature)     -> oxc parse inline+bundle JS -> endpoints/links (+regex fallback)
        [escalate? spa_markers || route_manifest || data_endpoints]
        Tier3 HandlersTier                         -> deterministic pattern handlers -> synthesized endpoints
  outcome{ discovered{links,forms,endpoints}, tiers_run, signals }
```

## Files

### NEW `src/ladder.rs`
- `ResponseCtx { url: Url, status: u16, content_type: String, body: String }` — one response.
- `TierId { Html, StaticJs, Handlers }` (Copy, Eq, Serialize) with `label()`.
- `Signals { is_javascript, has_scripts, script_bytes, spa_markers, route_manifest, data_endpoints,
  unresolved_routes }` + `merge(&mut self, other)`.
- `Discovered { links: Vec<Normalized>, forms: Vec<Form>, endpoints: Vec<DiscoveredEndpoint>,
  scripts: Vec<JsChunk> }` — the shared blackboard; `scripts` is inter-tier scratch (Tier1 fills,
  Tier2 consumes), never serialized. Dedup helpers for links/endpoints.
- `JsChunk { source: String, origin: String }` — an inline script body (origin="inline#N") that
  Tier2 will parse.
- `trait Tier: Send+Sync { fn id(&self)->TierId; fn analyze(&self,&ResponseCtx,&mut Discovered)->Signals; }`
- `EscalationPolicy { escalate_min_script_bytes: usize }` + `justifies(next: TierId, &Signals)->bool`.
- `Ladder { tiers: Vec<(TierId,bool,Box<dyn Tier>)>, policy }` with `LadderConfig` builder from
  crawl opts (toggles + threshold). `run(&self,&ResponseCtx)->LadderOutcome{discovered,tiers_run,signals}`:
  runs Tier1 if enabled; for each higher tier run iff enabled AND policy.justifies(next, accumulated
  signals). Pure HTML → no scripts/markers → Tier2/3 never run (SC-1). Tiers accumulate signals so a
  route table found in Tier2 can justify Tier3.

### NEW `src/handlers.rs` (Tier 3)
- `HandlersTier` implementing `Tier`. Re-parses the HTML (only runs on escalation, so cost ok) and
  applies deterministic handlers recognizing ≥1 client-side pattern:
  1. **JSON route manifest**: `<script type="application/json" id="__ROUTES__"|data-routes|...>` whose
     body is a JSON array of route objects (`{"path":"/x", ...}`) or a `{ "routes":[...] }` object, or
     a plain array of path strings → synthesize a GET endpoint per path.
  2. **data-endpoint attribute convention**: any element carrying `data-endpoint`/`data-url`/`data-api`
     → synthesize an endpoint from the attribute value (method from `data-method`, default GET).
  Each synthesized URL is normalized against the page base + scope-agnostic (crawl filters scope on
  enqueue); recorded as `DiscoveredEndpoint{url,method,source:"jstier3:route-manifest"|"...:data-attr"}`
  and, when concrete, also as a frontier `Normalized` link.

### NEW `src/jsanalyze.rs` (Tier 2, `#[cfg(feature="jstier2")]`)
- `StaticJsTier` implementing `Tier`. Gathers JS sources: if the response is JS (`signals`/content-type)
  → the whole body; else → `Discovered.scripts` (inline bodies Tier1 stashed). For each source:
  - `analyze_js(src, base) -> Vec<Discovered endpoint/link>`: oxc parse
    (`SourceType` module+jsx, `parse_regular_expression:false`); if `panicked` or fatal diagnostics →
    **regex fallback** (`regex_urls`). Else walk the AST with a `UrlVisitor` (impl `oxc_ast_visit::Visit`):
    - `visit_string_literal` / `visit_template_literal`: collect URL-shaped literals (start `/`, or
      `http(s)://`, or contains `/api`), templates reconstruct `${…}` → `{param}`.
    - `visit_call_expression`: recognize callee `fetch`, `axios(.get/.post/...)`, `X.open(method,url)`
      (XHR), `$.ajax({url})` → capture the URL arg + HTTP method (provenance/method).
  - Normalize concrete URLs (no `{param}`) against base → `Normalized` link (frontier) + endpoint.
    Templated URLs → substitute `{param}`→`1` for a surface-inventory-observable URL and record as an
    endpoint (source tag) but NOT enqueued (not a real fetchable URL).
- `regex_urls(src)` — degraded scan for `['"]/…['"]`, `fetch(`, `axios.`, `.open(` shapes.
- Sets `Signals.unresolved_routes`/`route_manifest` when it sees route-table-shaped arrays to justify Tier3.

### `src/surface.rs` (extend)
- `DiscoveredEndpoint { url: String, method: String, source: String }` (Serialize/Deserialize/Eq) —
  a tier-synthesized endpoint with provenance. `SurfaceInventory` unchanged.

### `src/extract.rs` (extend, Tier-1 material)
- Extend `PageExtract` with `scripts: Vec<String>` (inline `<script>` bodies, non-empty),
  `script_srcs: Vec<Normalized>` (resolved `<script src>` URLs → enqueued so bundles get fetched),
  and `markers: HtmlMarkers { spa: bool, json_scripts: bool, data_endpoints: bool }` — cheap booleans
  from the same parse. `extract_page` populates them in the single parse pass.

### `src/crawl.rs` (wire the ladder)
- `CrawlOptions`: add `ladder: LadderConfig` (toggles + threshold), built in `from_config`.
- `WorkerCtx`: add `ladder: Arc<Ladder>` (built once in `crawl`).
- `WorkerOutput::Fetched`: add `endpoints: Vec<DiscoveredEndpoint>`.
- `fetch_one`: read body for success responses that are HTML **or JS** (content-type or `.js`/`.mjs`
  path); run `ctx.ladder.run(ResponseCtx{...})` in `spawn_blocking`; return links/forms/endpoints.
  (Non-html/js success and errors unchanged.)
- `CrawlReport`: add `discovered_endpoints: Vec<DiscoveredEndpoint>`. `absorb` records them (deduped);
  Tier links enqueue via the existing `enqueue_candidate` path.

### `src/report.rs` (surface the discovered endpoints)
- `AttackSurface`: add `discovered_endpoints: Vec<DiscoveredEndpoint>`. `from_report` also
  `inv.observe()` each discovered endpoint URL (so JS-only endpoints reach the inventory even if a
  POST-only/unreachable endpoint is never fetched). Summary line + count.

### `src/config.rs` + `src/cli.rs`
- Config fields: `tier1_enabled`(true), `tier2_enabled`(true), `tier3_enabled`(true),
  `escalate_min_script_bytes`(default 1). Overrides + figment merges + CLI flags
  `--no-tier1`/`--no-tier2`/`--no-tier3` and `--escalate-min-script-bytes N`.

### `src/lib.rs`
- `pub mod ladder; pub mod handlers;` and `#[cfg(feature="jstier2")] pub mod jsanalyze;`.

## Tests — `tests/ladder.rs` (deterministic, in-process fixture; same pattern as tests/surface.rs)
- (a) **JS-only discovery (SC-2/SC-4):** page whose endpoints exist ONLY in an inline
  `fetch('/api/ping')` + a route table + a linked `/bundle.js` (`axios.get('/api/widgets')`,
  `fetch('/api/orders')`). Assert those endpoints reach the surface (fetched pages + inventory +
  discovered_endpoints) and that a Tier-1-only run (ladder with Tier2/3 disabled) misses them.
- (b) **Tier-3 pattern (SC-3):** page with a `<script type="application/json" id="__ROUTES__">`
  manifest and a `data-endpoint` element. Assert synthesized endpoints appear.
- (c) **Escalation policy (SC-1):** unit-level `Ladder::run` — a pure-HTML `ResponseCtx` yields
  `tiers_run == [Html]` (no Tier2/3); a script-heavy `ResponseCtx` yields Tier2 (and Tier3) run.
- (d) **Toggles (SC-1):** disabling Tier2 → JS endpoints absent even on the script-heavy page;
  disabling Tier3 → manifest endpoints absent.
- Unit tests in `jsanalyze.rs` (fetch/axios/xhr/template extraction + regex fallback on broken JS)
  and `handlers.rs` (manifest + data-attr parsing) and `ladder.rs` (escalation matrix).

## Verification (VERIFICATION.md)
Each SC → command + result + PASS/FAIL. `cargo test` (default incl. jstier2) green; static-musl
release rebuild `file`/`ldd` clean; `Cargo.lock` tls-clean + single reqwest (grep evidence).

## Risks / decisions
- oxc MSRV 1.95 vs local 1.96 — OK; if a future pin regresses, drop to oxc 0.139 (MSRV 1.94).
- Templated URLs (`/api/u/${id}`) aren't fetchable → recorded as endpoints (surface) only, not enqueued.
- Tier-1 toggle off would starve the crawl of links; allowed for completeness, defaulted on.
- Bundles are discovered as `<script src>` links → fetched by the normal frontier → their JS response
  re-enters the ladder as a JS `ResponseCtx` (is_javascript ⇒ Tier2). No side-channel fetch needed.
