# Security Review — v8.0 OAST & blind/out-of-band injection

**VERDICT: passed** — the milestone SEC close gate (no High/Critical) is satisfied.
**High/Critical present? NO** (0 High, 0 Critical, 0 Medium).

Reviewer: architect (driver), adversarial source-grounded pass at HEAD. Honesty note: this pass is
NOT fully independent of authorship (the driver completed P51/P52), so evidence is graded by tier —
the load-bearing verdicts rest on **fireable cargo gates** (authoritative) + a line-level code audit,
NOT on reviewer assertion. SMTC Rust sink-detection is Structural-only here (see below).

Scope: the v8 OAST surface at HEAD — the collaborator (`src/oast/{interactsh,listener}.rs`), the
deferred-confirmation spine (`pending`/`drain`/`clock`/`timing`), the OOB families
(`src/detect/{blind_time,blind_oob}.rs`), the `#[cfg(oast)] Locus::XmlBody` send-plane addition +
its `harness.rs` arm, and their egress/output wiring. Read-only; no code edited during review.

---

## Empirical gate results (authoritative)

| Gate | Command | Result |
|---|---|---|
| Probe send-monopoly (review03, recursive `src/detect/**`+`src/evo/**`) | `cargo test --features oast --test sec_regression` | **PASS** (8/8) |
| Probe send-monopoly fireability | `cargo test --features oast,test-bypass --test sec_regression` | **FIRES / FAILS** (control caught) |
| `src/oast/` carve-out gate (client confined to `interactsh.rs`) | `cargo test --features oast --test oast_send_monopoly` | **PASS** (2/2) |
| Carve-out fireability | `cargo test --features oast,test-bypass --test oast_send_monopoly` | **FIRES / FAILS** (`_oast_bypass_direct_send` caught) |
| cfg-coverage (default rlib has no oast-only symbols) | `cargo test --test oast_cfg_coverage` | **PASS** (2/2) |
| Banned-dep-class matrix | `cargo test --features {oast,oast-interactsh,oast-listener} --test banned_dep_gate` | **PASS** (7/7 each) |
| SMTC forward taint / defense-gaps / missing-guards / unsafe-deser | `smtc_taint_trace` | 0 gaps / 0 missing / 0 unsafe-deser — **tier: Structural** (Rust sink-detection limited; corroborative only) |

---

## Per-area findings

### (a) Scanner-is-not-an-SSRF/exfil-vector — PASS ✅ (SEC-09 core)
- **InteractshClient egress** (`src/oast/interactsh.rs`): the ONE sanctioned HTTP client outside
  `harness.rs`, built with `reqwest::redirect::Policy::none()` (redirects OFF), origin-locked — all
  three ops form URLs ONLY as `format!("{}/…", self.base)` where `self.base` derives from
  `--oast-server`; `correlation_id`/`secret` in the poll query are session-minted (seeded RNG), never
  target-derived. It never constructs a target URL. Same rustls+ring stack, no second TLS provider.
- **LocalCollaborator** (`src/oast/listener.rs`): capture-only — ZERO outbound (no HTTP client in the
  file; the carve-out gate confirms), bounded reads (`MAX_HTTP_BYTES=8KiB`, `MAX_DNS_BYTES=512`),
  responds a fixed 200 / a 127.0.0.1 A-record and NEVER fetches/forwards/proxies the callback.

### (b) Send-monopoly integrity — PASS ✅
Every OOB probe rides `Harness::inject` (the five-gate chain + the sole `identity.auth_ctx.send()`).
The new `Locus::XmlBody` arm lives INSIDE `harness.rs` (`post().header("content-type",
"application/xml").body(payload)` through the SAME door) — no new send method, no new token. The
detect/evo source-scan is clean and fires under `test-bypass`; the dedicated `src/oast/` carve-out
gate confines HTTP-client tokens to `interactsh.rs` and also fires under `test-bypass`.

### (c) Read-safe / destructive-gated payloads — PASS ✅
The OOB corpus is read-safe only: OOB SQLi (Oracle `UTL_HTTP`/UNC read forms; `INTO OUTFILE`/
`COPY PROGRAM` NOT in the corpus), OOB cmdi (`nslookup`/`curl` callback; no exfil/`rm`), SSRF (no
cloud-metadata/gopher/rebinding), XXE (fetch-only external entity; no `file://`/exfil), RFI (remote
include of benign content; no webshell). `xxe-oob` is an XML **POST** → method-gated: it fires only
under `--allow-destructive` with **no read-classified bypass** (the one chokepoint is extended, never
bypassed — locked per `research/v8/PITFALLS.md` HIGH), and reports honest `PolicyBlocked` otherwise
(`tests/xxe_rfi.rs::xxe_method_gated_without_allow_destructive`).

### (d) Correlation safety (stale-token / cross-run) — PASS ✅
Tokens are run-scoped + unguessable (seeded per-session mint); correlation is exact-key; a stale
prior-run interaction carries a different token and never matches; `PendingRegistry::take` removes on
correlate so a duplicate interaction reports at most once (`[RT:H1]`).

### (e) Honest coverage (no false-clean) — PASS ✅
The canonical `[RT:M5]` drain mapping never emits a silent clean: no reachable collaborator ⇒
`Unavailable`; planted-no-callback ⇒ `NotObserved`; hit ⇒ `Supported`; policy-disabled probe ⇒
`PolicyBlocked`. This review confirmed the previously-latent method-gated-XXE case (was a misleading
`NotObserved` "no injectable loci") is now `PolicyBlocked` (fixed in `feat(52)` 96281d0).

### (f) Crypto (interactsh) — PASS ✅ (Info)
RSA-2048-OAEP(SHA-256) key-wrap + AES-256-CTR data decrypt, proven by a pinned round-trip vector
(P48). The crypto crates (`rsa`/`aes`/`ctr`) are gated OFF the default graph (banned-dep matrix
clean). The `rsa`/RUSTSEC-2023-0071 (Marvin) allowlist-with-rationale decision stands: crypto never
enters the default graph and the plaintext-collaborator + listener paths need no `rsa`. Carried Info
(not blocking); the live-server crypto-interop leg remains honestly deferred (obligation
`v8-design-fork-p48`, resolved).

---

## Findings routed UP
- **None High/Critical/Medium.** One robustness/honesty item was FOUND and FIXED during the close
  (method-gated XXE → `PolicyBlocked`, `feat(52)`), so it is closed, not routed.
- **Info (carried):** the interactsh live-server crypto-interop leg is deferred (net-free pinned
  vector proves the algorithm; a real interactsh handshake is untested) — honest, tracked, non-blocking.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: security-engineer
  id: G-security-review-v8
  kind: security_review
  gates_subject: v8.0
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "0 High / 0 Critical / 0 Medium. Scanner-not-a-vector confirmed (origin-locked redirect-off client confined to interactsh.rs; capture-only listener). Send-monopoly + oast carve-out fire under test-bypass. Read-safe corpus; XXE method-gated (no bypass) with honest PolicyBlocked. Correlation stale-token-safe. Banned-dep matrix clean. SMTC Rust taint Structural-only (cargo gates authoritative). 1 Info carried (deferred live-server crypto interop)."
```
