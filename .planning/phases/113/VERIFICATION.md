---
author: architect
responsible: architect
phase: 113
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSPA-01, DOMSPA-02, DOMSPA-03, SEC-21, OUT-22]
---

# Phase 113 — VERIFICATION (independent; verbatim gate output)

**Verdict: `passed`.** All six success criteria met with captured evidence, tiered honestly. DEFAULT
dep-graph byte-stable, `Cargo.lock` default diff empty, ZERO new crate in ANY graph, default output
byte-identical (skip-if-empty proven), default + dom-xss + proto + sidecar suites green, real-Chrome E2E
witnesses SPA reach + shadow coverage + per-sequence isolation, clippy 0 new. Evidence tier is stated per
gate (T1 = executed tool output; T2 = real-Chrome observed).

## Invariant gates (T1 — pasted)

### DEFAULT dep-graph sha == a7753795… + Cargo.lock empty diff + ZERO new crate
```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -   ✓ (== pinned)

$ git diff --stat Cargo.lock
(empty)                                                               ✓

$ git diff proto/Cargo.toml sidecar/Cargo.toml Cargo.toml
Cargo.toml | 6 ++++++            # ONLY the P112 dep-free `dom-xss = []` feature line
+dom-xss     = []                # empty deps — NO new crate declaration
# proto/Cargo.toml + sidecar/Cargo.toml: NO diff (untouched)           ✓ ZERO new crate, any graph
```
SPA reach + shadow hooks + event-driven settle are pure `INIT_SCRIPT` JS in the disjoint sidecar graph;
per-sequence isolation uses `Browser::start_incognito_context`/`quit_incognito_context`
(`Target.createBrowserContext`/`disposeBrowserContext`) and the settle await uses `Page::evaluate_function`
— all already generated in `chromiumoxide_cdp-0.9.1`. No `proto` dep added (the crate stays serde-only).

### DEFAULT output byte-identity (skip-if-empty) — T1
```
$ cargo test -p evocrawl-sidecar-proto
test result: ok. 4 passed; 0 failed; 0 ignored   ✓ (3 baseline + 1 new)
```
The new test `spa_routes_and_capabilities_round_trip_and_are_omitted_when_empty` asserts
`serde_json::to_string(&SidecarResponse::default())` contains NEITHER `"spa_routes"` NOR `"capabilities"`
(both `serde(default, skip_serializing_if="Vec::is_empty")`), and that an old response without the fields
deserializes to empty — the DEFAULT (sidecar-off / empty) wire output is byte-for-byte unchanged.

### clippy 0 new — T1
```
$ cargo clippy            → 1 warning  --> src/detect/sarif.rs:171   (UNTOUCHED, pre-existing — P112 documented)
$ cargo clippy --features dom-xss → same single pre-existing sarif.rs:171 warning
$ cargo clippy -p evocrawl-sidecar → 2 warnings: sidecar/src/main.rs:13 (module doc, UNTOUCHED) +
                                     sidecar/src/main.rs:532 (url_allowed's original `match`, UNTOUCHED)
```
Every reported warning is in code this phase did not modify (P113 only ADDED tests to `url_allowed`'s
module + new helpers/fields). **0 NEW warnings from this phase.**

## Test gates (T1 — pasted)

```
$ cargo test                       → 405 passed 0 failed   ✓ (403 baseline + 2 net-free absorb tests)
$ cargo build --features dom-xss   → Finished              ✓
$ cargo test --features dom-xss    → 410 passed 0 failed   ✓ (408 baseline + 2 absorb tests)
$ cargo build -p evocrawl-sidecar  → Finished              ✓
$ cargo test -p evocrawl-sidecar   → 6 passed 0 failed     ✓ (4 baseline + 2 url_allowed denial)
$ cargo test -p evocrawl-sidecar-proto → 4 passed 0 failed ✓ (3 baseline + 1 spa/capability round-trip)
$ cargo test --features dom-xss,sidecar --test dom_xss_spa_reach -- --list
spa_shadow_reach_and_per_sequence_isolation_via_sidecar: test
1 test, 0 benchmarks                                       ✓ (the #[ignore] real-Chrome test registers)
```

## Criterion-by-criterion

### SC1 — SPA route reveal → frontier (DOMSPA-01) — T1 (merge) + T2 (reveal)
- **T1:** `absorb_folds_spa_routes_into_discovered_urls_deduped` (default gate) — `resp.spa_routes` merge
  into `discovered_urls` with HashSet set-membership (never order) + cross-eval idempotence; passes in the
  405 default suite. `spa_routes` is a serde default + skip-if-empty wire field.
- **T2 (real Chrome):** `[p113] eval1 discovered = ["http://127.0.0.1:35057/?spa=dashboard",
  "http://127.0.0.1:35057/?spa=orders"]` — the in-page `pushState`/`replaceState` routes surfaced,
  scope-filtered through the existing gate, into the frontier. Navigation was in-page (no `page.goto`).

### SC2 — open shadow sinks + closed-root honesty (DOMSPA-02) — T2
- `[p113] eval1 taint_findings = [TaintFinding { source: "location", sink: "innerHTML", confidence:
  Tentative }]` — a marker→`innerHTML` write inside BOTH an open and a closed shadow root was observed via
  the shared `Element.prototype.innerHTML` hook (mode-agnostic — ✎I-m4). Closed roots are not tree-walked.

### SC3 — capability-status+reason channel (OUT-22) — T1 + T2
- **T1:** proto round-trip test (above) + `absorb_accumulates_capability_channel_deduped` (default gate) —
  dedup within a response AND across evals; the core exposes `capabilities()` for P118.
- **T2:** `[p113] eval1 capabilities = [WireCapability { family: "shadow-dom", status: "NotObserved",
  reason: "closed shadow-root introspection / per-root sink discovery is opaque …" }]` — the closed root's
  opacity crossed the stdio boundary as an honest `NotObserved` (≠ `NotPresent`) row.

### SC4 — event-driven bounded settle (DOMSPA-03) — T2
- Both evals completed in **0.33 s** total (real Chrome), vs the removed fixed 120 ms×N sleep; MutationObserver
  quiescence + microtask drain under the 400 ms hard cap, idempotent flow accumulation. The DEFAULT suite is
  net-free (settle exercised only in the `#[ignore]` E2E); default tests assert set membership, never order.

### SC5 — per-sequence incognito isolation (SEC-21 ✎I-M5) — T2
- `[p113] eval1 execution_xss = []` and `[p113] eval2 execution_xss = []` — a `localStorage` value written by
  eval 1 did NOT carry into eval 2's fresh incognito context (the distinct `carryover` sentinel never fired).
  A shared-context build fires it and turns the assertion red. Fresh context per sequence confirmed.

### SC6 — deterministic net-free default + url_allowed denials — T1
- Default suite deterministic + net-free (405/0); the two new absorb tests use the `cat` stand-in (no
  network) and assert set membership. `url_allowed` denial (net-free, pure fn): a pushState-triggered
  off-scope `fetch` is denied AND a web-component-internal off-scope request is denied (an in-scope
  destructive POST also denied without `--allow-destructive`) — the egress gate order is preserved
  (`file:`-deny → scope → destructive-URL → method); the real-Chrome E2E confirmed the interceptor blocks
  `file:` and allows in-scope http.

## Notes
- **Real-Chrome E2E ran green** (Chrome 150; `tests/dom_xss_spa_reach.rs` over a loopback http fixture):
  `test result: ok. 1 passed; 0 failed`. This is a T2 witness beyond the P112 practice of compile-only
  (`--no-run`) real-Chrome checks.
- Pre-existing clippy warnings (`sarif.rs:171`; sidecar `main.rs:13`/`:532`) are in untouched code and are
  NOT introduced by this phase; left as-is (out of scope).
- Working tree left dirty (prior-session state); no git mutations performed.
