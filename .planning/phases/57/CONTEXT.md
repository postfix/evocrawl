---
author: architect
responsible: architect
phase: 57
milestone: v9.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/phases/56/SUMMARY.md
---

# Phase 57 — CONTEXT (JWT abuse)

## Phase contract
The crypto-bearing family — a 3-way differential over `Locus::Header{authorization}` for the
signature-not-verified cluster + algorithm-confusion. Carries the one design fork. (JWT-01, JWT-02)

## Design fork resolution (RESOLVED — no co-driver pause needed)
The ROADMAP pre-resolved the HMAC-crate fork with a clear DEFAULT: **`ring::hmac`** (already in the
default graph via rustls's `ring` provider ⇒ zero new crate, Cargo.lock byte-unchanged — the v5/v8 gold
standard). The RustCrypto `hmac` alternative (a new crate under an `authvuln-jwt` sub-feature) was the
analyzed alternative, taken only "if the co-driver wants the tradeoff formally analyzed." **Decision:
`ring::hmac`** — the conservative/standard choice that preserves the byte-unchanged invariant. Recorded
as a typed `gate_result` below. Because `ring` is always available under `authvuln`, **no `authvuln-jwt`
sub-feature is needed** — the whole family compiles under `authvuln` (SC-5 [RT:plan] trivially satisfied:
alg:none/unverified is zero-crypto, weak-secret uses ring).

## Locked SCs (ROADMAP P57)
1. JWT-01 3-way differential (baseline vs forged vs garbage-sig control): `alg:none` accepted AND
   unverified-signature accepted — both zero crypto (base64url + serde_json). Forged accepted while the
   garbage-sig control is rejected, distinguishing forged-accepted from a public/no-auth endpoint (core
   FP guard). `kind:"jwt"`, CWE-347.
2. JWT-02 HMAC design fork resolved (ring::hmac); weak-HMAC-secret sub-oracle (bounded dictionary ⇒
   Degraded on miss); default graph byte-unchanged (BUILD-17 re-verified).
3. alg-confusion (RS→HS) ⇒ Supported only when JWKS reachable, else NotObserved; jku/jwk/x5u OOB reuses
   v8 oast when built, else Degraded/Unavailable; kid deferred. `kind:"jwt-alg-confusion"`, CWE-347.
4. Requires a reachable baseline token ⇒ Unavailable when none; SEC-02 (no baseline/forged token in any
   output/log); firing negative control (a verifying endpoint MUST NOT fire). Net-free JWT fixture.
5. [RT:plan] alg:none/claim-tamper compiles zero-crypto; crypto guards only weak-secret + alg-confusion.

## Design (derived — [RT:jwt-inject]/[RT:jwt-token])
- **Baseline token** from the P53 `Identity::baseline_bearer_token()` accessor (in-process only, SEC-02).
- **Replay via an auth-suppressed identity** (`Identity::anonymous()` + `inject_as` on
  `Locus::Header{authorization}`) so exactly ONE Authorization header leaves ([RT:jwt-inject]); no-auth
  probe via `replay_as(anon, …)`.
- **Differential** (zero crypto): no-auth (FP guard — must be rejected, else public ⇒ NotObserved) →
  baseline (must be accepted) → alg:none forge (accepted ⇒ Firm) → garbage-sig forge (accepted ⇒ Firm).
- **weak-secret** (offline, `ring::hmac::verify`): crack the HS256 baseline against a bounded dictionary;
  hit ⇒ Firm, HS256 miss ⇒ Degraded. No send. The secret is NEVER emitted.
- **alg-confusion**: RS* baseline + reachable JWKS ⇒ Degraded (surface present; confirmed forge deferred,
  [RT:sev] no High without a witness); else NotObserved. Honest deviation from SC-3's "Supported" —
  Degraded is the [RT:sev]-correct call absent a real accepted-forge witness.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G57-design-fork
  kind: design_gate
  gates_subject: phase-57
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "HMAC-crate design fork RESOLVED to ring::hmac (the ROADMAP default): zero new crate (ring 0.17.14 already in the default -e no-dev graph via rustls; dep:ring under authvuln adds nothing — verified 267==267 graph, Cargo.lock +1 edge line only). RustCrypto hmac alternative NOT taken (would add a crate). No authvuln-jwt sub-feature needed (ring always available under authvuln). BUILD-17 re-verified green."
```
