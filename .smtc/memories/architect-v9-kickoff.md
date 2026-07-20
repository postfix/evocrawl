---
slug: architect-v9-kickoff
created_at: 2026-07-18T15:51:15Z
modified_at: 2026-07-18T15:51:15Z
---
v9.0 (auth & session-integrity families) KICKOFF — decisions banked 2026-07-18.
SCOPE: 6 black-box families JWT/OAuth2-flow/session-fixation/CSRF/CORS/mass-assignment (co-driver confirmed; secret-in-JS deferred). Phases 53-59, 15 reqs (AUTHVULN/CORS/CSRF/SESSFIX/OAUTH/JWT/MASSASGN + OUT-12/SEC-10/BUILD-17/18).
KEY ARCHITECTURE DECISIONS:
- v9 is SYNCHRONOUS (no OOB/drain/egress module unlike v8) => all oracles under src/detect/authvuln/, inside detect:: send-monopoly scope; NO new carve-out (recursive collect_rs_files covers authvuln/** by construction — verified sec_regression.rs:384-395).
- Feature: authvuln = [inject, proto, dep:base64, dep:cookie, dep:sha2] (NOT dep:-free — red-team MAJOR-A). All pre-locked in Cargo.lock => default byte-unchanged. Add cookie=0.18.1 optional edge. proto included to reuse Locus::JsonBody without exhaustive-match widening (MAJOR-B; that shape broke v8 P51).
- One harness plumbing change: retain_headers feature-gated WHOLE-const additive for CORS ACAO/ACAC/Vary (default 4-name set byte-unchanged; nm gate can't see fn-local const => behavior test load-bearing, [RT:hdr]).
- JWT: alg:none/claim-tamper = ZERO crypto (base64+serde_json); weak-secret/alg-confusion = HMAC. DESIGN FORK (P57): ring::hmac (zero new crate, DEFAULT) vs RustCrypto hmac under authvuln-jwt. JWT MUST inject via auth-suppressed identity (Identity::anonymous()+inject_as) or auth_ctx.send() bearer_auth shadows the forged token (MAJOR-D); P53 adds a cfg-gated baseline-token accessor (Auth::Bearer is private/redacted).
- Session-fixation NEEDS a new pre/post cookie observation seam over login.rs (submit returns only bool + shared jar — MAJOR-C); gates the Firm case, not Degraded-only.
RED-TEAM: anvil-roadmap-red-team pass = SHIP-WITH-CHANGES, 0 blockers, 4 majors folded (.planning/ROADMAP-REDTEAM-v9.md, authoritative in ROADMAP via [RT:] tags).
PROCESS: anvil-cc spawn is a resolution-seam stub (not a real worker driver) — use OMP task tool for workers. roadmap get-phase returns false for un-scaffolded AND shipped phases (helper quirk; discuss-phase reads ROADMAP.md markdown directly). At kickoff set STATE progress.total_phases=0 (derived from phase dirs, not roadmap count) or integrity flags HIGH state-divergence => run 'anvil-cc state reconcile'. Pre-existing: 2 medium gate_result schema-invalid records in v8 MILESTONE-AUDIT.md/SECURITY-REVIEW-v8.md.
NEXT: /anvil-discuss-phase 53 (Foundation & honesty spine).