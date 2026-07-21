---
author: architect
responsible: architect
phase: 48
milestone: v8.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/research/v8/STACK.md
  - .planning/phases/46/SUMMARY.md
---

# Phase 48 — CONTEXT (Collaborator clients: external interactsh + opt-in listener)

## Phase contract — TWO sub-plans [RT:M3]

**48-a** the external interactsh `Collaborator` (crypto quarantined behind `oast-interactsh`;
dedicated origin-locked `reqwest`; DESIGN-FORK confirmed). **48-b** the hand-rolled `oast-listener`
`LocalCollaborator` (no new default-graph crate; capture-only). Plus the finalized `src/oast/`
send-monopoly carve-out gate [RT:B1].

## DESIGN-FORK resolution (obligation `v8-design-fork-p48`)

- **AES stream mode = CTR** — source-verified in `projectdiscovery/interactsh` `decryptMessage`
  (`main`): RSA-OAEP(SHA-256)-wrapped **AES-256-CTR**, IV = first 16 bytes of the base64-decoded
  ciphertext. STACK §2.1 corrected the CFB/GCM blog myths. Primary crates: `rsa`(pem)/`aes`/`ctr`
  (+`sha2`/`base64`/`rand_core` 0.6-for-keygen), all pure-Rust off-default.
- **Live-server confirmation:** the sandbox has no reachable/self-hosted interactsh server, and the
  milestone's test discipline is **net-free/deterministic**. So confirmation is by a **pinned-keypair
  round-trip**: the test acts as the server side (RSA-OAEP-wrap + AES-256-CTR-encrypt a known
  interaction) and asserts the client decrypts it. This proves the client is the exact inverse of the
  documented wire encrypt. The remaining live-byte-compat leg is an honest **deferred operator/CI
  obligation** (recorded), NOT fabricated.
- **`rsa`/RUSTSEC-2023-0071 (Marvin):** allowlist-with-rationale — we hold the PRIVATE key and decrypt
  our OWN collaborator's data; no adversary times our RSA op. Crypto never in the default graph; the
  listener + plaintext paths need no `rsa`. Documented, not silent.

## Locked constraints (verify EVERY one)

1. **Default byte-unchanged.** All crypto/listener behind `oast-interactsh`/`oast-listener` (OFF by
   default). Default `cargo tree -e no-dev` graph adds NO crate; cfg-coverage green; every
   always-compiled edit (`main.rs` collaborator construction, CLI flags) wholly `#[cfg]`-gated.
2. **Banned-dep class clean [RT:M4/BUILD-15].** `oast-interactsh` pulls ONLY pure-Rust RustCrypto
   (`rsa`/`num-bigint-dig`/`aes`/`ctr`/`cipher`/`sha2`/… — no `*-sys`/OpenSSL/native-tls/aws-lc);
   `oast-listener` adds no new default-graph crate (hand-rolled tokio UDP/TCP). Banned-dep matrix
   asserts the class absent in both graphs.
3. **Send-monopoly carve-out [RT:B1/M1].** The collaborator outbound is a DEDICATED origin-locked
   `reqwest` client constructed ONLY in `src/oast/interactsh.rs` (same rustls+ring stack, ONE TLS
   stack, `redirect::Policy::none()`, bound to `--oast-server`) — NOT a `Harness` method, NOT a second
   TLS stack. The `src/oast/` source-scan gate asserts EXACTLY ONE HTTP-client construction confined
   to `interactsh.rs`; the listener makes ZERO outbound. Firing negative control fires on a
   rogue/second `reqwest` or a target-URL client in `src/oast/`.
4. **Capture-only listener.** Never fetches/forwards/proxies; records only minted tokens; bounded
   reads; the DNS responder parses the QNAME AND emits a valid DNS answer.
5. **Determinism / net-free.** Every test is net-free: the interactsh client is exercised against an
   in-process fixture server that mimics `/register`+`/poll` (encrypting with the client's registered
   public key); the listener against in-process UDP/TCP clients. Seeded-ChaCha mint.

## Success criteria (from ROADMAP)

1. (48-a) `oast-interactsh` implements `Collaborator` end to end (register/mint/poll/deregister),
   decrypting per the verified wire (RSA-OAEP(SHA-256)/AES-256-CTR); dedicated origin-locked `reqwest`
   in `interactsh.rs`; crypto only here.
2. (48-a) DESIGN-FORK confirmed as CTR; crypto unit-tested against a pinned keypair + known ciphertext;
   `rsa`/Marvin decision applied (documented allowlist).
3. (48-b) `oast-listener` `LocalCollaborator` — hand-rolled DNS responder (tokio UDP, emits a valid
   answer) + HTTP/1.1 capture (tokio TCP); NO new default-graph crate; capture-only; bounded reads.
4. (carve-out) `src/oast/` source-scan asserts exactly one origin-locked `reqwest` confined to
   `interactsh.rs`; firing negative control fires; listener zero outbound.
5. e2e net-free test drives plant→harvest→correlate against the in-process `oast-listener` (a synthetic
   probe; detector-driven e2e is P49).
6. banned-dep matrix extended to `oast-interactsh`+`oast-listener` graphs (class absent); both OFF
   default ⇒ default byte-unchanged (cfg-coverage green).
7. `--features oast,oast-interactsh` and `--features oast,oast-listener` build + test green.

## Grounded seams
- `src/oast/mod.rs` Collaborator trait + MintedToken/Interaction (P46); `src/oast/mock.rs` (mint pattern).
- `tests/common/mod.rs` in-process HTTP fixture (mimic interactsh /register+/poll); `tests/oast_send_monopoly.rs` (carve-out gate to finalize).
- `src/main.rs` oast collaborator construction site (P46 `oast_collaborator = None` → build from `--oast-server`); `src/cli.rs` Scan flags.
- STACK.md §2 interactsh wire; `Cargo.toml` [dependencies] optional-dep + feature pattern.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G48-context
  kind: design_gate
  gates_subject: phase-48
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked; DESIGN-FORK resolved (CTR source-verified; live-server leg deferred as honest net-free-untestable obligation, proven instead by pinned round-trip); two sub-plans (client/listener)."
```
```yaml
obligation:
  record_author: architect
  accountable_owner: architect
  id: v8-design-fork-p48
  subject_ref: phase-48
  statement: "AES mode = CTR (source-verified projectdiscovery/interactsh decryptMessage). Crypto proven by pinned-keypair round-trip (net-free, test = server side). Live-byte-compat against a hosted/self-hosted PD server deferred to operator/CI (no reachable server in sandbox; net-free discipline). rsa/Marvin: documented allowlist-with-rationale (we hold the private key)."
  owner: architect
  created_by: architect
  kind: verification
  severity: medium
  authority_basis: "v8.0 phase-48 design-fork gate"
  status: discharged
```
