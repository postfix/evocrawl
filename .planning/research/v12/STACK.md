# STACK v12 — Dependency Research (workflow bypass + source-to-sink chains)

**Project:** EvoCrawl (Rust DAST crawler)
**Milestone:** v12.0 — multi-step business-logic (workflow bypass + source-to-sink chains)
**Researched:** 2026-07-20
**Confidence:** HIGH

## Executive Summary

**Verdict: ZERO new crates in ANY graph (default or gated).** Every capability v12.0 needs —
(a) a bounded LOGIN-REPLAY door, (b) in-process STORED-TAINT tracking, (c) a deterministic
SENTINEL/marker for planted values — is already achievable with crates **locked in the default
dependency graph and shipped through v11**. This continues the strong prior established at v9/v11
(authvuln, bizlogic both added zero crates) and holds the single-static-musl default binary
byte-unchanged BY CONSTRUCTION (no `feature`-gate even needs a new dep edge; a dep-free
`bizlogic`-style umbrella feature suffices).

The three dimensions are pure *extensions of in-tree substrate*, not new dep classes:

| Dimension | Reuses (in-tree, default graph) | New crate? |
| --- | --- | --- |
| (a) LOGIN-REPLAY door | `reqwest`+`reqwest_cookie_store`+`cookie_store`; `ReproducibleRequest`; the `Harness` gate chain; `Identity::authenticated_with_jar` | **No** |
| (b) STORED-TAINT store | `dashmap` 6.2.1 (the `PendingRegistry` precedent); `serde`; in-tree `Finding`/`ReproducibleRequest` | **No** |
| (c) SENTINEL/marker | `rand`+`rand_chacha` (the `MintedToken` discipline); format-strings (the `EVOXSS`/`EVOSTORED` markers) | **No** |

The only honest design tension is *where* the login-replay door lives (a new `Harness` method vs a
`src/login.rs` helper mirroring `session_fixation_probe`) — that is a phase-discuss fork, not a
stack fork; either choice adds zero crates.

## Key Findings

### (a) LOGIN-REPLAY door — extend the one gated `Harness`, destructive-gated

**Closest precedents (verified in tree):**
- `src/login.rs::session_fixation_probe` (v9, SESSFIX-01) — replays a real GET-login-page → POST
  sequence on a **fresh isolated `reqwest_cookie_store::CookieStore` jar** and snapshots cookies
  pre/post-auth. Lives in **auth infrastructure (`src/login.rs`), deliberately OUTSIDE the detect
  send-monopoly** ("All egress here is this module's, NOT the detect send-monopoly"). Its own
  `reqwest::Client` with `Policy::limited(10)` redirects (login flows depend on the post-login 302).
- `src/login.rs::submit` (v1, AUTH-01) — the shipped form-login capture+reuse the crawl itself uses.
- `src/detect/harness.rs::replay_as` / `replay_as_metered` — verbatim-request replay through the
  full `scope → method → destructive-URL → budget → rate → send` chain; **GET-only** (gate 2 denies
  non-GET unless `allow_destructive`). This is the structural template for a replay door.

**What v12 needs that is NOT yet a door:** replay of a *captured multi-step auth sequence* (each
step a non-GET in general — the login POST itself is non-idempotent) to establish session state on
an isolated identity **before** a probe, returning the session-bearing identity. PROJECT.md scopes
this as "extends the one gated `Harness`, destructive-gated."

**Stack answer — no new crate.** The captured-step representation already exists as
`ReproducibleRequest` (`src/detect/findings.rs`: `method`/`url`/`headers`/`body`/`curl`, serde-derived,
already the redacted-repro shape). A login-replay door is:
1. A sequence type — either `Vec<ReproducibleRequest>` or a new `LoginSequence`/`AuthFlow` serde
   struct (pure in-tree types, mirrors `FormLogin`).
2. A `Harness` method (or `src/login.rs` helper — see fork below) that, per step, runs the SAME
   gate chain as `inject_as` (scope → method → destructive-URL → budget → rate → `auth_ctx.send`)
   via an isolated `Identity`'s client, then returns the identity (its jar now holds the session).

Everything it touches is already in the default graph: `reqwest` 0.13 (cookies+form+multipart
features on by default), `reqwest_cookie_store` 0.10, `cookie_store` 0.22, `scraper` 0.27 (form
parsing, used by `login::parse_form`), `url` 2.5 `form_urlencoded` 1.2. **Destructive-gated by
construction:** non-idempotent steps hit gate 2 and yield `MethodDenied` unless `allow_destructive`
— identical to `inject_as`. No new client, no new transport, no middleware layer.

**Design fork (phase-discuss, NOT a stack fork):** the session-fixation precedent keeps login
egress in `src/login.rs` (auth infra) so the detect send-monopoly source-scan stays literal.
PROJECT.md's "extends the one gated `Harness`" wording favors a new `Harness` method. Both are
zero-crate; the choice only affects which file owns the `reqwest` token. Recommend: the door lives
on `Harness` (send-monopoly stays ONE chokepoint for ALL probe-adjacent egress, including the auth
establishment a probe depends on), with `src/login.rs` reduced to parsing/declaring the sequence.

### (b) STORED-TAINT tracking — a `TaintRegistry` mirroring `PendingRegistry`

**Closest precedents (verified in tree):**
- `src/oast/pending.rs::PendingRegistry` (v8, OAST-04) — `DashMap<String, PendingProbe>` keyed by
  exact correlation token, `Arc`-shared across detectors, `take()`-on-correlate dedup, run-scoped.
  **This is the exact shape a stored-taint store needs**, just keyed by sentinel instead of OOB
  token, and correlated synchronously (sink observation) rather than by a post-scan drain.
- `src/detect/xss.rs::XssDetector::stored_pass` (v2) — plants `EVOSTORED{id:x}z` markers via
  `harness.inject`, tracks each marker → injection point in a **local `Vec`**, then re-observes via
  `harness.observe`. The limitation for v12: the Vec is detector-local, so a tainted value planted
  at a *source* (profile-update) and surfaced at a *sink* on a **later request by another detector**
  cannot correlate.
- `proto/src/lib.rs` `WireTaintMarker`/`WireTaintFlow`/`taint_seed` (v4, TAINT-01..04) — the same
  source→sink model but **client-side DOM taint, sidecar-only** (never in the default binary). v12
  is the **server-side, in-process, non-DOM-sink** analogue (stored input → SSRF/cmdi/authz/redirect
  on a later request).

**Stack answer — no new crate.** A `TaintRegistry` (`DashMap<sentinel, PlantedTaint>`, `Arc`-shared,
mirrors `PendingRegistry`) is the idiomatic Rust shape and reuses `dashmap` 6.2.1 **already in the
default graph** (non-optional — `PendingRegistry` and `crawl` use it). `PlantedTaint` is a pure
serde struct (sentinel, source endpoint/param, planted payload, reproducible request, sink-class
expectations) — all in-tree types. The v2 `stored_pass` local `Vec` is *promoted* to a shared
registry; the v4 sidecar wire types are unchanged (different transport). Synchronous exact-key
correlation (a sink observation `body.contains(&sentinel)` or a sink-class oracle hit) needs no
deferred-drain — simpler than the OOB case. No `arc-swap`, no extra `tokio::sync` primitive:
`PendingRegistry` already proves `Arc<DashMap>` + `parking_lot::Mutex` (both default-graph) suffice.

### (c) deterministic SENTINEL/marker — unify the v2 format-marker + v8 minted-token disciplines

**Closest precedents (verified in tree):**
- `src/detect/xss.rs` — `format!("EVOSTORED{id:x}z")` / `format!("EVOXSS{mid:x}z")`: deterministic
  format-string markers from a probe counter; grep-unique across concurrent runs; materialization
  checked structurally (`<img data-evo=MARKER>`), not by naive `contains`.
- `src/oast/mod.rs::MintedToken` (v8) — run-scoped, unguessable, **deterministic given seed + call
  order**, minted SYNC + net-free from a seeded-ChaCha RNG (`rand_chacha`) + a run nonce
  (`src/oast/{mock,interactsh,listener}.rs::mint`). Chosen explicitly for **reproducible runs**
  (StdRng is documented non-portable; ChaCha is the portable reproducible stream).
- `proto/src/lib.rs::WireTaintMarker` (v4) — `taint_seed: u64`, core-minted seed-derived markers.

**Stack answer — no new crate, and explicitly NOT `uuid`.** A shared in-tree `Sentinel`/`PlantedMarker`
helper unifies the two existing disciplines so v12 source-to-sink sentinels are (1) grep-unique,
(2) run-scoped (stale prior-run sentinel never matches — the `[RT:H1]` property), and (3)
deterministic-given-seed (reproducible scans). It needs only `rand`/`rand_chacha` (default graph)
+ format strings. See "What NOT to add" for why `uuid` is rejected despite being pure-Rust.

## Integration Points (verified against the working tree)

| Extension point | File | Evidence |
| --- | --- | --- |
| New replay door (option A) | `src/detect/harness.rs` | existing doors `inject_as`/`replay_as`/`observe`; gate chain lines 384–428; `Identity::authenticated_with_jar` lines 99–121 |
| New replay helper (option B) | `src/login.rs` | `session_fixation_probe` lines 260–307 (fresh-jar precedent); `submit` lines 65–98 |
| Captured-step type | `src/detect/findings.rs` | `ReproducibleRequest` lines 24–34 (method/url/headers/body/curl) |
| Taint store | new `src/detect/.../taint.rs` mirroring `src/oast/pending.rs` | `PendingRegistry` lines 80–158 (`DashMap`+`Arc` shape) |
| Stored-XSS promotion | `src/detect/xss.rs::stored_pass` | local `Vec<(marker, inj)>` lines 117–200 |
| Sentinel helper | new in-tree module | `MintedToken::mint` (`src/oast/{mock,interactsh,listener}.rs`); `EVOXSS`/`EVOSTORED` format markers (`xss.rs`) |
| Feature umbrella | `Cargo.toml [features]` | `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` (v11 dep-free umbrella precedent) — a `wfbypass`/`chain` umbrella composes `inject`+`proto` + the new module, ZERO dep edges |
| Honest coverage | `src/capability.rs` | `honest_status` + the §9.3 `CapabilityStatus` lattice (v7-relocated, shared by inject/proto/bizlogic) |
| Send-monopoly proof | per-module `_bypass_direct_send` | `bizlogic::_bizlogic_bypass_direct_send` (test-bypass negative-control precedent) |

## What NOT to add (rejected candidates, with reasons)

- **`uuid` (1.24.0, pure-Rust by default).** The obvious "sentinel" crate — and explicitly rejected.
  (1) **Redundant:** v8 `MintedToken` already mints run-scoped + unguessable + deterministic-given-seed
  tokens via `rand_chacha` (default graph); the v2 `EVOXSS`/`EVOSTORED` format markers already give
  grep-unique deterministic markers. (2) **Wrong properties:** `uuid::v4` is random ⇒ breaks
  reproducible runs (the v3 seeded-RNG + v8 deterministic-mint invariants); `v5`/`v8` need a
  namespace we have no reason to introduce. (3) **Violates the strong prior:** it would be a NEW
  default-graph crate unless optional-gated, and even optional it earns nothing the in-tree
  disciplines don't already provide. *Verify-don't-recall: uuid 1.24.0 docs.rs confirms "depends on
  nothing but the Rust standard library" by default — banned-class-clean, just unnecessary.*
- **Any HTTP record/replay crate** (`wiremock`, `http-cache`, `reqwest-retry`, `reqwest-middleware`,
  `surf-history`). `wiremock` is **dev-only** (test fixtures; the repo already uses
  `tokio-tungstenite` as a dev-dep for fixture servers). `reqwest-retry`/`reqwest-middleware` are
  retry/middleware layers, not auth-sequence replay. The login-replay door is a ~3-method `Harness`
  extension reusing the existing client + gate chain; a middleware crate would add default-graph
  weight and an abstraction layer that fights the one-chokepoint invariant.
- **A taint-tracking / dataflow crate.** There is no mainstream Rust HTTP-taint crate; the idiomatic
  shape is an in-process map, and `PendingRegistry` (`DashMap`+`Arc`) is the shipped proof. A
  static-dataflow crate (e.g. `dataflow`/`tarpc`-style) would be massive over-engineering and
  grey-box (the scanner is black-box/read-safe).
- **`arc-swap` / extra `tokio::sync` primitives** for the taint store. `PendingRegistry` proves
  `Arc<DashMap>` + `parking_lot::Mutex` (both default-graph) are sufficient; adding primitives buys
  nothing.
- **`serde_yaml` / `serde_yml`** (RUSTSEC-2025-0068, hard-banned by the banned-dep gate). v12 adds
  **no YAML**; `serde_norway` (v10) covers any future YAML need and is not needed here.
- **`*-sys` / `openssl` / `aws-lc` / `native-tls`** — banned-class, none needed (rustls+ring
  already in default graph via reqwest `rustls-no-provider` + `rustls`/`ring`).
- **A protobuf/gRPC-Web crate** (`tonic`/`prost`/`prost-build`/`protoc`) — already hard-banned at v10
  (co-driver fork: hand-rolled 5-byte framing). v12 sink classes (SSRF/cmdi/authz/redirect) are
  HTTP-text oracles, not protobuf decodes.

## Version Verification (live sources, this session)

| Crate | Role for v12 | Locked | Latest | Pure-Rust / banned-clean | Source |
| --- | --- | --- | --- | --- | --- |
| `dashmap` | taint store (`TaintRegistry`) | 6.2.1 | **6.2.1** | Yes (pure-Rust concurrent map) | docs.rs/dashmap latest |
| `rand` | sentinel RNG | 0.9.5 (direct `= "0.9"`) | 0.9.x current line | Yes (ppv-lite86, no C) | Cargo.toml:56 + lock |
| `rand_chacha` | deterministic portable sentinel stream | 0.9.0 (direct `= "0.9"`) | 0.10.0 (0.9 fine) | Yes ("native Rust implementations") | docs.rs/rand_chacha latest |
| `reqwest` | replay-door transport | 0.13.4 | 0.13.x | rustls-no-provider (no aws-lc/native-tls) | Cargo.toml:58 |
| `reqwest_cookie_store` | isolated session jar | 0.10.0 | 0.10.x | Yes | Cargo.toml:59 |
| `cookie_store` | jar backing store | 0.22.1 | 0.22.x | Yes | Cargo.toml:27 |
| `scraper` | login-form parsing (reuse `login::parse_form`) | 0.27.0 | 0.27.x | Yes (pure-Rust HTML) | Cargo.toml:86 |
| `url` / `form_urlencoded` | URL + body encoding | 2.5.8 / 1.2.2 | current | Yes | Cargo.toml:126 / std-via-url |
| `serde` / `serde_json` | taint/sequence/repro types | 1.0.228 / 1.0.150 | current | Yes | Cargo.toml:87-88 |
| `parking_lot` | taint-store locks (PendingRegistry precedent) | 0.12 | 0.12.x | Yes | Cargo.toml:51 |
| ~~`uuid`~~ | ~~sentinel (REJECTED)~~ | n/a | 1.24.0 | Yes but redundant + non-reproducible v4 | docs.rs/uuid latest |

All "Yes" rows are already in the default (non-optional) graph and shipped through v11 — confirmed
by `Cargo.toml` (no `optional = true` on any of them) and by their existing use in `src/oast/pending.rs`,
`src/login.rs`, `src/detect/xss.rs`, `src/detect/harness.rs`.

## Implications for Roadmap

- **One dep-free umbrella feature** (e.g. `wfbypass = ["inject", "proto"]` and/or `chain = ["inject"]`),
  mirroring `bizlogic`/`authvuln`: composes existing features, declares ZERO `dep:` edges ⇒ default
  graph + binary byte-unchanged by construction; the `nm` cfg-coverage + cargo-tree before==after
  gates prove it locally (v9/v11 precedent).
- **Login-replay door = destructive-gated Harness extension** (or `src/login.rs` helper — design
  fork). Recommend the Harness door so send-monopoly stays one chokepoint for ALL probe-adjacent
  egress; resolve at the workflow-bypass phase's discuss.
- **`TaintRegistry` = `PendingRegistry` clone** (dashmap+Arc); promote the v2 `stored_pass` local
  `Vec` to it; v4 sidecar wire types untouched.
- **`Sentinel` helper** unifies v2 format-markers + v8 minted-token; lives in-tree, no `uuid`.
- All v12 family detectors live inside `src/detect/**` (send-monopoly covered by construction, like
  `bizlogic/**`); each ships its `_bypass_direct_send` firing negative control.

## Research Flags (for phase-discuss/plan)

- **Login-replay door location** (Harness method vs `src/login.rs` helper) — design fork, zero-crate
  either way; affects send-monopoly source-scan literalness. Resolve at workflow-bypass discuss.
- **Captured-sequence representation** (`Vec<ReproducibleRequest>` vs a new `LoginSequence` serde
  type vs extending `FormLogin`) — pick at plan; all are in-tree, zero-crate.
- **Taint correlation timing** — synchronous (sink observed in-run) vs a post-scan drain (the OOB
  model). Stored-taint sinks are observed in-run ⇒ synchronous exact-key match is enough; no drain
  needed. Confirm at plan.
- **Sink-class oracle reuse** — v12 non-XSS sinks (SSRF/cmdi/authz/redirect) overlap the shipped
  v7/v8 inject oracles; confirm whether the chain detector *invokes* those oracles on the tainted
  value or *re-implements* a presence check. Stack-irrelevant either way.

## Confidence Assessment

| Area | Confidence | Notes |
| --- | --- | --- |
| Zero-new-crate verdict | HIGH | Every relied-on crate verified in default graph (`Cargo.toml`) + already shipped through v11; dashmap/rand_chacha versions confirmed live |
| Login-replay (a) | HIGH | `session_fixation_probe` + `replay_as` + `ReproducibleRequest` all verified in tree; door is a composition, not a new capability |
| Stored-taint (b) | HIGH | `PendingRegistry` is the exact structural template; dashmap default-graph confirmed |
| Sentinel (c) | HIGH | `MintedToken::mint` + `EVOXSS`/`EVOSTORED` markers verified; `uuid` rejection grounded against docs.rs |
| What-NOT-to-add | HIGH | Each rejected candidate characterized against live docs (uuid 1.24.0) or the banned-dep gate |

**Overall confidence:** HIGH. The only non-stack decision (door location) is flagged for discuss.

## Sources

### Primary (HIGH confidence, read this session)
- Working tree: `Cargo.toml` (dep table + `[features]`); `src/detect/harness.rs` (gate chain + doors);
  `src/login.rs` (`session_fixation_probe`, `submit`, `FormLogin`); `src/oast/mod.rs` (`MintedToken`,
  `Collaborator`); `src/oast/pending.rs` (`PendingRegistry`); `src/oast/{mock,interactsh,listener}.rs`
  (`mint()`); `src/detect/xss.rs` (`stored_pass`, `EVOXSS`/`EVOSTORED` markers); `src/detect/findings.rs`
  (`ReproducibleRequest`); `proto/src/lib.rs` (`WireTaintMarker`/`WireTaintFlow`/`taint_seed`);
  `src/capability.rs` (`CapabilityStatus`/`honest_status`); `src/detect/bizlogic/mod.rs` (umbrella-feature
  + negative-control precedent)
- `Cargo.lock` — locked versions (dashmap 6.2.1, rand 0.9.5, rand_chacha 0.9.0, reqwest 0.13.4,
  reqwest_cookie_store 0.10.0, cookie_store 0.22.1, scraper 0.27.0, url 2.5.8, form_urlencoded 1.2.2)
- docs.rs live: `dashmap` 6.2.1 (== latest), `rand_chacha` 0.10.0 latest (0.9 fine, pure-Rust),
  `uuid` 1.24.0 latest (pure-Rust default; rejected as redundant + non-reproducible-v4)
- `.planning/research/SUMMARY.md` (v11 zero-new-crate precedent); `.planning/PROJECT.md` (v12 scope +
  deferred race/TOCTOU)

### Secondary (MEDIUM confidence)
- `.planning/research/v10/STACK.md` — per-version STACK format + the v10 "research proposed prost,
  shipped hand-rolled" lesson (research can be overturned at execute; v12's zero-crate verdict is
  lower-risk because it proposes nothing to overturn)

### Gaps
- None material. The login-replay door-location fork is a design (not stack) decision, flagged for discuss.

---
*Research completed: 2026-07-20*
*Ready for roadmap: yes — zero new crates, all integration points verified in tree.*
