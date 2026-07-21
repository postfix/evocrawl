---
author: architect
responsible: architect
phase: 48
milestone: v8.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/48/SUMMARY.md
---

# Phase 48 — VERIFICATION (Collaborator clients)

Verdict: **passed** (7/7 SCs; the live-server leg of SC2 is an honest deferred obligation, proven
instead by a net-free pinned round-trip).

| SC | Evidence |
|----|----------|
| 1 interactsh Collaborator end-to-end; dedicated origin-locked reqwest; crypto only here | `InteractshClient` impls the trait; `carveout_interactsh_client_is_single_and_origin_locked` (exactly-one `reqwest::Client::builder` + `redirect::Policy::none()`); crypto crates only under `oast-interactsh` (cargo tree) |
| 2 DESIGN-FORK CTR confirmed; crypto unit-tested vs pinned keypair+ciphertext; Marvin decision | `decrypt_round_trips_server_ctr_wire` (server-side AES-256-CTR + RSA-OAEP-SHA256 encrypt ⟺ client decrypt) green; `decrypt_skips_garbage_without_panicking`; Marvin allowlist documented in `Cargo.toml`+CONTEXT. **Live-server leg deferred (obligation resolved: net-free discipline, no reachable server).** |
| 3 hand-rolled listener DNS(valid answer)+HTTP capture; no new default-graph crate; capture-only; bounded | `listener::tests` (parse QNAME, valid A answer, Host token) + e2e `listener_captures_dns_and_http_callbacks`; `banned_dep_gate` (oast-listener adds no banned class); carve-out asserts listener zero outbound |
| 4 `src/oast/` carve-out exactly-one origin-locked in interactsh.rs; firing negative control; listener zero outbound | `oast_send_monopoly` (2 tests) PASS; FIRES under `--features oast,test-bypass` (catches `reqwest::Client::new()` in mod.rs control) |
| 5 e2e net-free plant→harvest→correlate via the in-process listener | `plant_harvest_correlate_via_listener` (HTTP callback ⇒ Firm finding + Supported) green |
| 6 banned-dep matrix on oast-interactsh+oast-listener graphs; both OFF ⇒ default byte-unchanged | `build15_*` green (no `*-sys`/openssl/native-tls/aws-lc in either graph); default `cargo tree` adds no crate; `oast_cfg_coverage` green |
| 7 `--features oast,oast-interactsh` + `--features oast,oast-listener` build+test green | all 5 feature combos build; suites green |

## Test evidence (cargo)
- Default: **352 passed / 0 failed** (351 + the new carve-out source-scan test; byte-unchanged behavior).
- `--features oast-interactsh,oast-listener`: **466 passed / 0 failed** (457 + interactsh 3 + listener
  3 units + listener e2e 2 + carve-out 1).
- All 5 feature combos build (`[]`,`oast`,`oast-interactsh`,`oast-listener`,`oast-interactsh,oast-listener`).
- Clippy: no new warnings (only pre-existing v7 `sarif.rs:171 manual_contains`).
- Banned-dep: no `*-sys`/OpenSSL/native-tls/aws-lc in the crypto/listener graphs; RustCrypto pure-Rust.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: qa
  id: G48-verify
  kind: phase_verification
  gates_subject: phase-48
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "7/7 SCs. interactsh CTR/OAEP proven net-free by pinned round-trip; carve-out gate confirms exactly-one origin-locked client + fires under test-bypass; listener capture e2e + plant-harvest-correlate green. Default 352/0, oast-interactsh,oast-listener 466/0. Live-server byte-compat = honest deferred obligation."
```
