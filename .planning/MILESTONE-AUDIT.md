---
author: architect
responsible: architect
kind: milestone-audit
milestone: v8.0 — OAST & blind/out-of-band injection
verdict: PASS — v8.0 SHIPPED (phases 46-52; all 16 requirements met; independent-pass security review PASSED, no High/Critical/Medium; the one honesty defect found at close (method-gated XXE mis-reported NotObserved) was FIXED + regression-tested; default binary byte-unchanged, driver-verified). Milestone-close gate presented to the co-driver.
date: 2026-07-18
grounding: HIGH — system re-read from HEAD (e1fe160): the collaborator (interactsh/listener/mock), the pending/drain/clock/timing spine, both OOB detector files, the Locus::XmlBody arm + its harness door, and all v8 registrations — NOT the phase SUMMARYs. Driver-verified at HEAD: default `cargo test` == 352/0 (byte-unchanged by v8); `--features oast` == 475/0; `--features oast-interactsh,oast-listener` == 483/0; `--features inject` (v7 regression) == 430/0. Byte-unchanged default: `oast_cfg_coverage` 2/2 (default rlib has no oast-only symbols) + default count unchanged + `Cargo.lock` unchanged (no new default-graph crate). Send-monopoly: `sec_regression` 8/8 + `oast_send_monopoly` 2/2 under `--features oast`, BOTH FIRE under `--features oast,test-bypass`. Banned-dep matrix clean across oast/oast-interactsh/oast-listener. SMTC Rust taint is Structural-only (cargo gates authoritative). CI-only caveat carried: musl static-link / ldd / binary-hash / reproducible-release legs.
---

# Milestone Audit — EvoCrawl (Rust) v8.0 "OAST & blind/out-of-band injection"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Extend the shipped v7 in-band injection suite with the blind / out-of-band families it deferred by
name — **time-based blind SQLi + cmdi** (collaborator-independent), **OOB-callback blind SQLi + cmdi**,
**SSRF**, **OOB XXE**, and **RFI** — confirmed via an attacker-controlled **collaborator** the target
reaches out to (an external interactsh/Burp-compatible client default + an opt-in feature-gated built-in
DNS/HTTP listener; both off the default binary). Over the v6-recovered protocol surface, through the v2
detect engine + the one gated `Harness`. Under the locked constraints (single-static-musl default
byte-unchanged; ONE gated send chokepoint + ONE audited `src/oast/` carve-out; black-box; read-safe /
non-destructive payloads; honest `CapabilityStatus` coverage; deterministic net-free tests). Risk-first
order: OAST foundation (P46) → time-based blind, collaborator-free (P47) → collaborator clients (P48) →
OOB blind SQLi/cmdi (P49) → SSRF (P50) → OOB XXE + RFI (P51) → honest output + safety + determinism +
close (P52).

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by a re-read of the shipped code from HEAD + driver-run suites + an adversarial
source-grounded security pass (not by trusting the phase SUMMARYs):

- **The OAST spine is real + byte-neutral (P46/P48).** `src/oast/` carries the `Collaborator` trait,
  the run-scoped `MintedToken`, the `PendingRegistry` (register-always + plant + exact-key correlate),
  the deferred `drain_and_correlate`, the injectable `Clock`, the pinned `timing` statistical contract,
  the `InteractshClient` (external, outbound-poll), the `LocalCollaborator` (opt-in capture-only
  listener), and the `MockCollaborator`. All `#[cfg(feature="oast")]`-gated (crypto only under
  `oast-interactsh`); `oast_cfg_coverage` proves the default rlib carries no oast-only symbols and
  `Cargo.lock` is unchanged — the single-static-musl default is byte-unchanged.

- **All seven families ship, each with a real oracle + firing negative control + honest coverage:**
  - `sqli-blind-time` (89) / `cmdi-blind-time` (78) — `blind_time.rs` dose-response differential over the
    injectable `Clock`; SQLite (no primitive) honestly `Unavailable`; uniform-latency control does not
    fire. **(SQLI-02, CMDI-02)**
  - `sqli-blind-oob` (89) / `cmdi-blind-oob` (78) — `blind_oob.rs` generic `OobDetector` mint→plant→drain;
    empty-inbox control ⇒ `NotObserved`; no-collaborator ⇒ `Unavailable`. **(SQLI-03, CMDI-03)**
  - `ssrf` (918) — forgery-prone-param filter; confidence at correlation (HTTP⇒Firm/DNS⇒Tentative);
    metadata/gopher/rebinding out of corpus; reflect-never-fetch control ⇒ NotObserved. **(SSRF-01)**
  - `xxe-oob` (611) — read-safe external/parameter-entity `Locus::XmlBody` POST; method-gated behind
    `--allow-destructive` (no read-classified bypass); honest `PolicyBlocked` otherwise. **(XXE-01)**
  - `rfi` (98) — minted remote include into include/template params; distinct from v7 LFI;
    non-include-param control never plants. **(RFI-01)**

- **One chokepoint + one carve-out (SEC-09).** Every probe rides `Harness::inject` (five-gate chain +
  sole `send()`); the new `Locus::XmlBody` arm is inside `harness.rs`. The ONLY egress client outside
  the harness is the origin-locked, redirect-off `InteractshClient`, confined to `interactsh.rs` and
  guarded by a dedicated `src/oast/` carve-out source-scan that FIRES under `test-bypass`. The listener
  is capture-only (zero outbound, bounded reads). The scanner is not an SSRF/exfil vector.

- **Honest output across all formats (OUT-11).** Each family emits `kind`+severity+CWE (auto-derived
  SARIF rule via `sarif::rule_for`); the per-family `CapabilityStatus` table renders in JSON / NDJSON /
  SARIF; the canonical `[RT:M5]` drain mapping is unit-tested (Unavailable / NotObserved / Supported /
  PolicyBlocked) — never omitted, never a false clean.

- **Deterministic, net-free, dep-clean (BUILD-15/16).** Seeded mint, `MockCollaborator`, injectable
  `Clock`, bounded drain, in-process fixtures, per-family firing negative control. Banned-dep-class
  matrix clean across `oast`/`oast-interactsh`/`oast-listener`; all three feature sets build + test
  green; zero new crates in the default graph.

## Close-phase finding (found by the audit/close, fixed, not routed)
Method-gated XXE (POST without `--allow-destructive`) previously reconciled to `NotObserved`
"no injectable loci observed" — factually wrong (loci existed; the sends were policy-disabled). Fixed
in `feat(52)` (96281d0): the detector marks the family policy-blocked on a gate denial and the drain's
canonical mapping now reports `PolicyBlocked` (shipped WS-oracle precedent), with 2 new drain unit
tests + a strengthened method-gate test. Independent security review PASSED (no High/Critical/Medium;
1 Info carried — deferred live-server crypto interop).

## Requirement coverage (16/16)
OAST-01..05 (P46/P48) · SQLI-02, CMDI-02 (P47) · SQLI-03, CMDI-03 (P49) · SSRF-01 (P50) ·
XXE-01, RFI-01 (P51) · OUT-11, SEC-09, BUILD-16 (P52) · BUILD-15 (P46 feature scaffolding). All met.

## Carried caveats (honest)
- **CI-only:** musl static-link / `ldd` / binary-hash / reproducible-release legs (no local musl
  toolchain) — the local `cargo tree` + banned-dep-class + cfg-coverage halves are green.
- **SMTC Rust sink-detection is Structural-only** — the fireable cargo source-scan gates are the
  load-bearing send-monopoly evidence (as in v5-v7).
- **Info (carried):** interactsh live-server crypto-interop leg deferred (pinned round-trip vector
  proves the algorithm; a real handshake is untested).

## Records
```yaml
gate_result:
  gate: milestone-audit-v8
  evaluator: architect
  verdict: pass
  detail: "v8.0 SHIPPED (phases 46-52; 16/16 reqs). System re-read at HEAD e1fe160: 7 families each with real oracle + firing negative control + honest coverage; one gated chokepoint + one fireable src/oast/ carve-out; default byte-unchanged (cfg-coverage + Cargo.lock unchanged); default 352/0, oast 475/0, combo 483/0, inject 430/0; security review PASSED no High/Critical/Medium (1 close-finding fixed, 1 Info carried)."
  phase: 52
  date: 2026-07-18
```
