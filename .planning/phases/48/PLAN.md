---
author: architect
responsible: architect
phase: 48
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/48/CONTEXT.md
---

# Phase 48 — PLAN (Collaborator clients) — two sub-plans

## 48-a interactsh client (`oast-interactsh`)
- `Cargo.toml`: `oast-interactsh = ["oast","dep:rsa","dep:aes","dep:ctr","dep:sha2","dep:base64",
  "dep:rand_core","reqwest/json"]` (crypto pure-Rust off-default; `reqwest/json` only here so default
  reqwest features unchanged).
- `src/oast/interactsh.rs`: `InteractshClient` impl `Collaborator` — RSA-2048 keygen (`rand_core` 0.6
  `OsRng`), SPKI-PEM public key, base32hex correlation-id + zbase32 nonce mint, register/poll/deregister
  over a DEDICATED origin-locked `reqwest` client (`redirect::Policy::none()`), `decrypt_interactions`
  (RSA-OAEP-SHA256 unwrap + AES-256-CTR, IV=first 16B) — factored pure for the pinned round-trip test.
- Crypto unit tests: pinned round-trip (server-side encrypt ⟺ client decrypt = CTR confirmed),
  garbage-safe, mint format.

## 48-b listener (`oast-listener`)
- `src/oast/listener.rs`: `LocalCollaborator` impl `Collaborator` — hand-rolled DNS responder (tokio UDP:
  parse QNAME + emit a valid A answer) + HTTP/1.1 capture (tokio TCP); capture-only (zero outbound,
  bounded reads); seeded mint; `poll` drains the inbox. No new default-graph crate.
- Unit tests (QNAME parse, valid A answer, Host token); e2e `tests/oast_listener.rs` (capture DNS+HTTP;
  plant→harvest→correlate via drain, SC5 synthetic probe).

## Shared
- `mod.rs`: gated `pub mod interactsh/listener` + re-exports.
- Carve-out gate: `carveout_interactsh_client_is_single_and_origin_locked` (exactly one origin-locked
  client in interactsh.rs; listener zero outbound); existing confined-scan + test-bypass control.
- `cli.rs`: `--oast-server`/`--oast-token` (oast-interactsh), `--oast-listen` (oast-listener).
- `main.rs`: construct+register the collaborator pre-scan (listener precedence; graceful degrade on
  failure → None ⇒ Unavailable); pass to the drain.
- banned-dep matrix already extended (P46) — re-verified clean with crypto deps present.
