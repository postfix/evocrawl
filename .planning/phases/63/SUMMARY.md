---
author: architect
responsible: architect
phase: 63
status: complete
verdict: passed
parent_artifacts: [.planning/ROADMAP.md]
---

# Phase 63 SUMMARY — AsyncAPI

## What shipped

- **AsyncAPI adapter (`src/protocol/asyncapi.rs`).** `AsyncApiAdapter` fills the P60 scaffold:
  - `import` — parses AsyncAPI **3.0** (`operations` → send/receive actions, `channels`/`servers`
    `$ref`-resolution via `ref_leaf`/`resolve_protocol`) **and 2.6** (`publish`/`subscribe`,
    server-name resolution); JSON via `serde_json`, YAML via `serde_norway` — never
    `serde_yaml`/`serde_yml` ([RT:asyncapi-yaml]). Bounded + panic-free. (ASYNCAPI-01)
  - `discover_from_surface` — recovers `ws://`/`wss://` endpoints + `asyncapi.json/.yaml` doc URLs
    from the observed surface. (ASYNCAPI-01)
  - `enrich_surface` — fetches candidate docs through the gated `Harness::observe` read door
    (`looks_like_asyncapi` sniff), folds ws/wss channels into `ws_endpoints` (deduped) and http
    channels into `discovered_endpoints` (POST), records `surface.asyncapi_channels`. (ASYNCAPI-02)
  - `exercise` — a `ws`/`wss` channel round-trips through the **reused** `Harness::ws_send` door
    (`proto-asyncapi` pulls `proto-ws`); an `http` channel via `Harness::inject_json`. Broker
    channels (kafka/mqtt/amqp/nats/… `BROKER_PROTOCOLS`) are **never sent** — no broker transport
    in a black-box crawler. (ASYNCAPI-02)
  - `correlate` — a channel exercised in both directions is a producer→consumer `EffectLink`
    (DEPS-01). (ASYNCAPI-02)
  - **Honest per-binding coverage:** ws = `discovery_only`, broker bindings = first-class
    `Unavailable` (never a faked reach), HTTP-streaming/SSE = `Degraded`. `report_capability`:
    import/discover/execute Supported, mutate PolicyBlocked. (§9.3)
- **CLI + scan wiring.** `--asyncapi-doc <path>` flag (`src/cli.rs`) + `#[cfg(proto-asyncapi)]`
  enrich block 3f in `src/main.rs`.
- **Tests (`tests/asyncapi_integration.rs`, net-free, 8).** 3.0 import w/ ws+kafka honest coverage,
  2.6 publish/subscribe import, YAML-via-serde_norway ([RT:asyncapi-yaml]), pub/sub correlation
  edge, surface discovery, ws round-trip through the reused door (in-process tokio-tungstenite
  echo server), **broker-never-sent firing negative control**, honest capability rows.

## Evidence (gates green)

- `tests/asyncapi_integration` **8/8**; `--features proto-asyncapi` full suite **387/0**; default
  **360/0** (byte-unchanged).
- Send-monopoly: `protocol_send_monopoly_no_direct_reqwest_in_protocol` clean by default; FIRES
  under `--features test-bypass` with `asyncapi.rs:441` `_bypass_direct_send` named among the
  caught controls.
- banned-dep gate **9/9** (`build19_v10_family_graphs…`): proto-asyncapi graph carries
  `serde_norway` (its one declared dep; pure-Rust `unsafe-libyaml-norway`), no `*-sys`/openssl/
  aws-lc/serde_yaml/serde_yml/libxml.
- nm cfg-coverage gate **2/2** (`v10_cfg_coverage`): default rlib carries no v10-only symbols.
- clippy == pre-existing `src/detect/sarif.rs:171` baseline (zero new; doc-list + collapsible-match
  lints fixed at ship).

## Notes

- Resumed from the user-requested mid-P63 pause: 3 pending fixes applied (raw-string delimiter
  `r##…##` for `#/…` `$ref`s, `PageEntry` import path, module-doc clippy lint) + one additional
  collapsible-match lint; then all gates run green.
