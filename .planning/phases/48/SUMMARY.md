---
author: architect
responsible: architect
phase: 48
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/48/CONTEXT.md
  - .planning/phases/48/PLAN.md
---

# Phase 48 — SUMMARY (Collaborator clients: interactsh + listener)

## What shipped

**48-a** `src/oast/interactsh.rs` (`oast-interactsh`) — `InteractshClient` implementing `Collaborator`
end to end against the source-verified interactsh wire: RSA-2048 keygen, base64(SPKI-PEM) public key,
`/register`+`/poll`+`/deregister` over a DEDICATED origin-locked `reqwest` client
(`redirect::Policy::none()`), `decrypt_interactions` = RSA-OAEP(SHA-256) key unwrap + AES-256-CTR data
(IV = first 16 bytes). Crypto crates (`rsa`/`aes`/`ctr`/`sha2`/`base64`/`rand_core`) enter ONLY here,
all pure-Rust, off default; `reqwest/json` enabled only under this feature. DESIGN-FORK confirmed CTR
via a pinned round-trip test (test = server side). `rsa`/Marvin: documented allowlist (we hold the
private key).

**48-b** `src/oast/listener.rs` (`oast-listener`) — `LocalCollaborator`: hand-rolled DNS responder
(tokio UDP, parses QNAME + emits a valid A answer) + HTTP/1.1 capture (tokio TCP), capture-only (zero
outbound, bounded reads), NO new default-graph crate. Full plant→harvest→correlate e2e via the drain.

**Shared:** `mod.rs` gated wiring; `cli.rs` `--oast-server`/`--oast-token`/`--oast-listen`; `main.rs`
constructs+registers the collaborator pre-scan (listener precedence; graceful-degrade to None on
failure ⇒ OOB families Unavailable) and passes it to the drain. Carve-out gate strengthened
(`carveout_interactsh_client_is_single_and_origin_locked`). Banned-dep matrix re-verified clean with
crypto deps present.

## Deviations / honest notes

- **Live-server confirmation deferred (honest).** No reachable/self-hosted interactsh server in the
  sandbox and the test discipline is net-free; the DESIGN-FORK CTR confirmation is proven by a pinned
  round-trip (client decrypt = exact inverse of the documented server encrypt). Live-byte-compat
  against a hosted/self-hosted PD server is a recorded operator/CI obligation (`v8-design-fork-p48`
  resolution). Not fabricated.
- RSA-2048 keygen makes the 3 interactsh unit tests ~20s in debug (unavoidable; correctness over speed).
- `--oast-server`/`--oast-token`/`--oast-listen` are wired for P49 (no OOB family consumes the
  collaborator yet); with no OOB family the drain is a no-op.

## Records

```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p48-to-qa
  from: architect
  to: qa
  artifact: .planning/phases/48/SUMMARY.md
  intent: "P48 collaborator clients complete. interactsh CTR/OAEP proven by pinned round-trip (net-free); listener DNS+HTTP capture e2e green. Carve-out gate confirms exactly-one origin-locked client. Default 352/0; oast-interactsh,oast-listener 466/0. Live-server leg = deferred obligation."
  status: completed
```
