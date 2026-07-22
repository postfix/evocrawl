---
author: security-engineer
responsible: security-engineer
milestone: v16.0
phase: v16.0-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/91..95/SUMMARY.md
  - .planning/SECURITY-REVIEW-v15.md
---

# Security Review: EvoCrawl v16.0 — Honest HTTP/2 transport + safe h2 detection

**Verdict: PASSED** — no Critical/High/Medium findings. 3 Informational (bounded rapid-reset resilience
perturbation = the intended gated destructive capability; credential/PII hygiene by construction;
carried token-literal send-monopoly grep + CI-only musl-link note), all non-blocking. Reviewed at HEAD
`85c40aa`.

> **Provenance note.** This review was performed by an **independent security-engineer subagent
> (`SecReviewV16`)** that did NOT build v16.0, against the real code at HEAD `85c40aa` plus a fresh
> security test battery reproduced locally — an actual second-pair-of-eyes pass. Grading is at **HIGH
> confidence (cargo-verified)**: every load-bearing claim rests on source I read plus test/gate/sha
> evidence I reproduced, cited inline. `cargo` is authoritative; no claim rests on the phase SUMMARYs.

## Scope

v16.0 (phases 91–95) adds a real, **off-by-default `h2probe`** HTTP/2 transport and an **honest**
h2-desync detection family (`src/detect/h2desync/**`) whose thesis is that the named malformed-frame
smuggling oracles are **architecturally infeasible** through the one gated well-behaved
reqwest→hyper→h2 client — and are therefore rendered `Unavailable` rather than faked. The default
binary is byte-unchanged (keystone sha `a7753795…`, verified below). Reviewed surface:

- **h2 transport** (`src/fetch.rs`): the `#[cfg(feature="h2probe")]` ALPN advertisement in the shared
  `rustls_config()`; the version-pinned client PAIR (`build_h2_client` / `build_h1_pinned_client`);
  the prior-knowledge client (`build_h2_prior_knowledge_client`). All off-by-default.
- **The one gated chokepoint** (`src/detect/harness.rs`): `inject_as_gated`
  (scope→method→destructive→budget→rate→build→send), the `HarnessResult.version` ground-truth readback,
  the `rapid_reset_burst` primitive, the reserved `RapidResetBudget` / `EnumBudget` metering.
- **The h2desync family**: two shipped read-safe discovery oracles (`hidden-h2` DiscoveryOnly,
  `downgrade` DiscoveryOnly/Degraded), the destructive-gated `rapid-reset` resilience observation
  (Degraded ceiling), and the reserved honest-`Unavailable` detector for every remaining family name
  (`tunnelling`, `h2.CL`, `h2.TE`, `h2-header-injection`, `h2-pseudo-injection`, `continuation-flood`,
  `rapid-reset-vuln-confirm`).
- **Honesty lattice** (`src/capability.rs`), credential/PII hygiene of h2 finding output, per-request
  gate denial, and banned-dep / byte-unchanged-default integrity.

## Methodology & grounding tier

Read the discipline (`skill://anvil-security-review`, noninterference/taint lens), the v15 baseline,
and the whole new surface at HEAD. Enumerated the v16 trust boundaries (a NEW HTTP-version transport;
three NEW off-by-default clients; a NEW `rapid_reset_burst` egress primitive; the h2desync detector
family that keys on target-supplied `version`/status/header deltas; the h2-finding serialization path)
and traced each source→sink for a missing sanitizer or an unmetered/ungated bypass. **Grounding tier:
HIGH (cargo-verified)** — reproduced the load-bearing evidence at HEAD `85c40aa`: the full h2probe suite
(516/0), the send-monopoly + burst-body firing controls under `h2probe,test-bypass`, the four dedicated
h2desync test files, the banned-dep gate + firing controls, and the keystone sha. SMTC LSP was not
required (source + cargo are the authoritative tier here); no load-bearing claim is grep-only.

## Findings

**No Critical, High, or Medium findings.** The `h2probe` feature adds an honest HTTP/2 transport whose
every probe routes through the SAME single gated chokepoint, ships two read-safe discovery oracles + a
bounded destructive-gated resilience observation, and renders every family whose real oracle is
architecturally infeasible as `Unavailable` with a source-cited note — never a false `Supported`. Zero
new default crates land; the default binary is byte-unchanged.

### Security invariants — all upheld (evidence at HEAD 85c40aa)

1. **Single send chokepoint preserved (SEC-18 #1, ENGINE-02) — UPHELD.** Every h2 probe routes through
   `Harness::inject_as` → the private `inject_as_gated` gate chain (`harness.rs:456-532`). The three
   new pinned clients are built in `src/fetch.rs` (OUTSIDE the `detect::` send-monopoly scope) and
   carried into the harness only via `Identity::anonymous_with_client` (`harness.rs:164`), so they ride
   the IDENTICAL chain — an extension of the client set, never a second egress. `rapid_reset_burst`
   (`harness.rs:1489-1531`) issues every send via `inject_as_gated(&self.identity, candidate, "", true,
   Some(budget))` — NO raw h2 codec; the cancel primitive is a future-drop (`select(send, ready(()))`,
   `harness.rs:1507-1514`). A recursive token grep of `src/detect/**` for
   `reqwest::(get|Client)`/`.send(`/`.execute(`/`TcpStream`/`h2::client`/`hyper::`/`.connect(` finds NO
   raw egress in `hidden.rs`/`downgrade.rs`/`rapid_reset.rs`/`reserved.rs` (only doc-comment mentions);
   the ONLY `reqwest::Client::new()` tokens under `detect::` outside `harness.rs` are the
   `#[cfg(feature="test-bypass")]` `_*_bypass_direct_send` controls (incl.
   `h2desync/mod.rs:59-63`). **Reproduced:** `cargo test --features h2probe,test-bypass --test
   sec_regression` FIRES (5 failed / 5 passed): `rapid_reset_burst_body_no_direct_egress` and
   `review03_send_monopoly_no_direct_reqwest_in_detect` (catching `h2desync/mod.rs:60` +
   `harness.rs:1502` `_rapid_reset_bypass`) — proving the guards are not vacuous; clean without bypass.

2. **DANGEROUS (tunnelling) family safe-by-construction / architecturally ABSENT (SEC-18 #2, Branch B)
   — UPHELD.** P91 recorded a typed `gate_result: verdict: infeasible` (the transmit side is walled —
   `tests/h2probe_feasibility.rs`: `contradictory_cl_te_is_walled_on_h2`,
   `crlf_header_value_injection_is_rejected_by_http_crate`, `self_canary_is_observable_only_as_body_bytes`,
   3/0 PASS). Per Branch B, NO tunnelling oracle is built: no code under `src/detect/**` constructs a
   smuggling/queueable-request prefix and no raw `h2` `SendStream`/`send_data`/`send_trailers` framing
   appears in `detect::` — asserted at build time by `tests/h2desync_no_smuggle.rs`
   (`no_smuggling_prefix_in_detect`, 1/0 PASS; fireable — the `_h2desync_smuggle_prefix_control`
   `test-bypass` control at `h2desync/mod.rs:76-80` carries both banned shapes and is counted only under
   `test-bypass`). No h2 code emits a poisoning prefix to a third party. The `rapid_reset_burst` reset
   storm is bounded and self-directed: `k` is hard-capped at `RAPID_RESET_K_CAP = 10`
   (`knobs.rs:14,32-37`; `k_is_hard_capped_at_ten` PASS), single-connection (every branch reuses
   `self.identity`, so reqwest pools the concurrent streams onto ONE connection — `harness.rs:1466-1468`),
   future-drop RST only — NEVER an active flood.

3. **Destructive gating (SEC-18 #3, constraint 3) — UPHELD.** The rapid-reset resilience storm is a
   PERTURBATION and is hard destructive-gated: `if !harness.config.allow_destructive { … return
   Ok(Vec::new()) }` (`rapid_reset.rs:164-167`) fires BEFORE any burst leaves, and `family_coverage`
   reports `PolicyBlocked` (`rapid_reset.rs:249,255-259` via `honest_status(_, policy_blocked=true, …)`).
   **Reproduced:** `tests/h2desync_rapid_reset.rs::policy_blocked_without_allow_destructive` PASS. The
   tunnelling / malformed families never run (reserved no-op, invariant 2), so no destructive path is
   reachable without `--allow-destructive`. The two shipped read-safe oracles (`hidden-h2`, `downgrade`)
   are benign read-classified GETs that pass gate 2 WITHOUT the flag (`hidden.rs:135-138`;
   `downgrade.rs:240-242`), which is correct — they mutate nothing.

4. **Honest statuses — no overclaim (SEC-18 #4) — UPHELD.** `hidden-h2` → `DiscoveryOnly` (surfaced) /
   `NotObserved` (`coverage.rs:28-34`, MINOR-3 pins the single status); `downgrade` →
   `DiscoveryOnly` (divergence survives normalization) / `Degraded` (inconclusive or legs-unobtained,
   never a false clean) / `NotObserved` (`coverage.rs:42-49`, `downgrade.rs:305-326`); `rapid-reset` →
   `Degraded` CEILING with `fired_hit` HARD-WIRED to `false` so the lattice can NEVER yield `Supported`
   (`rapid_reset.rs:243-250`); `tunnelling` / `h2.CL` / `h2.TE` / `h2-header-injection` /
   `h2-pseudo-injection` / `continuation-flood` / `rapid-reset-vuln-confirm` → `Unavailable` via
   `honest_status(precondition_absent=true, …)` (`reserved.rs:124-137`) with source-cited notes
   (`reserved.rs:63-87`: tunnelling cites the P91 infeasible `gate_result` + `h2probe_feasibility.rs`
   wall proof; the malformed families cite the raw-h2-frame-control wall + "a raw codec would be a
   banned second egress"). The malformed-`Unavailable` notes are truthful (verified against the wall
   proof in invariant 2). `passive_dos_fingerprint_ceiling()` returns `NotObserved`, never an active
   flood (`reserved.rs:161-163`). CWE-840 (a PROHIBITED MITRE category) is never assigned — asserted by
   `reserved.rs::cwe_never_840` (only appears in comments + that guard test). **Reproduced:**
   `tests/h2desync_malformed.rs` (`each_malformed_family_renders_unavailable_with_a_sourced_note` +
   2 wall tests, 4/0 PASS); `h2desync_rapid_reset.rs::healthy_origin_real_path_never_confirms_a_vuln`
   PASS. No family renders `Supported`/`Confirmed`/`Firm` where the evidence does not support it.

5. **Credential / PII hygiene (SEC-18 #5) — UPHELD (by construction).** No captured
   secret/cookie/token/auth header reaches any h2 finding output. All three oracles emit `Finding`s
   whose `evidence` is a template of the negotiated `version` string + counts only (`hidden.rs:151-156`;
   `downgrade.rs:277-283`; `rapid_reset.rs:208-216`), truncated to 400 chars; `payload` is
   `String::new()`; and the `request` is built via `ReproducibleRequest::build(method, url, Vec::new(),
   None)` — an EMPTY header vector (`hidden.rs:157-158`; `downgrade.rs:284-289`;
   `rapid_reset.rs:218-223`). No response-body value, no `HarnessResult.headers`, no cookie/token is
   ever copied into a finding. The pinned h2/h1/prior-knowledge identities are all
   `Identity::anonymous_with_client` ⇒ `AuthScope::none()` (`harness.rs:164-166`), so the jar serves no
   cookie and no `Authorization` is attached on any probe.

6. **Per-request gate denial (SEC-18 #6, SEC-01/03/04) — UPHELD.** The gate order in `inject_as_gated`
   is scope(1) → method(2) → destructive-URL(3) → budget(4) → rate(5) → build(6) → send(7)
   (`harness.rs:468-512`): an out-of-scope URL returns `HarnessError::OutOfScope` at gate 1
   (`:469-471`) and a destructive-blocklisted URL returns `DestructiveUrl` at gate 3 (`:486-488`) —
   BOTH before gate 4, so a denied h2 probe spends no budget and issues no request. Every h2 oracle
   send (including each `rapid_reset_burst` branch) flows through this same chain, so the per-request
   gate fully denies an out-of-scope / destructive-blocklisted target before any h2 probe.

7. **Byte-unchanged default + banned deps (SEC-18 #7, BUILD-29) — UPHELD.** The `h2desync` module is
   `#[cfg(feature="h2probe")]`-gated at the parent (`detect/mod.rs:106-107`) and the ALPN /
   `HarnessResult.version` / pinned clients are all `#[cfg(feature="h2probe")]`, so the DEFAULT binary
   neither compiles nor links any of it. **Reproduced:** `cargo tree -e no-dev | sha256sum` ==
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (byte-unchanged vs v10–v15);
   `bash scripts/banned-dep-gate.sh` → PASS — the h2probe graph PERMITS `h2`, adds EXACTLY
   `{fnv, h2, tokio-util}` over default, and carries no `aws-lc`/`*-sys`/`native-tls`/gRPC
   (tonic/prost)/libxml/serde_yaml; both synthetic controls FIRE (the h2probe detector is clean on
   `{h2,fnv,tokio-util}` and FIRES on `aws-lc-sys`+`tonic`; the banned-class detector FIRES on
   `aws-lc-sys`/`native-tls`/`*-sys`). `openssl-probe` is NOT present in these graphs and was not
   flagged (correctly — it is a pure-Rust cert-locator, not OpenSSL FFI). The musl static-PIE
   link + ldd + reproducible-hash leg is CI-only locally (toolchain absent; the gate SKIPS rather than
   faking — Info-03).

### Test evidence summary (reproduced at HEAD 85c40aa)

- `cargo test --features h2probe` → **516 passed / 0 failed** (whole suite; incl. the four h2desync
  test files + sec_regression clean without bypass). Default `cargo test` → **382 / 0**.
- `cargo test --features h2probe,test-bypass --test sec_regression` → the send-monopoly + burst-body
  scans FIRE as designed (5 failed / 5 passed): `rapid_reset_burst_body_no_direct_egress`,
  `race_burst_body_no_direct_egress`, and the recursive `detect`/`evo`/`protocol` scans (catching
  `h2desync/mod.rs:60` + `harness.rs:1502` + every adapter `_bypass_direct_send`) — none is vacuous.
- `cargo test --features h2probe --test h2desync_no_smuggle` → 1/0 (Branch B build-time invariant).
- `cargo test --features h2probe --test h2probe_feasibility` → 3/0 (the tunnelling wall proof).
- `cargo test --features h2probe --test h2desync_malformed` → 4/0 (each malformed family Unavailable +
  sourced note; CL/TE + CRLF walled through the gated client).
- `cargo test --features h2probe --test h2desync_rapid_reset` → 3/0 (PolicyBlocked without
  --allow-destructive; healthy origin never confirms a vuln; real burst does not starve detect budget).
- `scripts/banned-dep-gate.sh` → PASS; h2probe graph permits h2, adds EXACTLY {fnv, h2, tokio-util},
  no aws-lc/*-sys/native-tls/gRPC; both synthetic firing controls fire; musl leg CI-only (SKIPPED).
- `cargo tree -e no-dev | sha256sum` → `a7753795…` MATCH (byte-unchanged default).

### Info-01 (RoE residue, non-blocking) — the rapid-reset resilience storm perturbs the target

Under `--allow-destructive`, the `rapid-reset` family issues a bounded open+immediate-cancel burst
(`k ≤ 10`, single connection) against the target origin — a genuine, operator-owned resilience
perturbation. This is correctly destructive-gated (`PolicyBlocked` without the flag, invariant 3),
reserved-budget-bounded (`RapidResetBudget`, cap 256, disjoint from the shared detect budget —
`budget.rs:18,56-69`; `real_path_burst_does_not_starve_the_shared_detect_budget` PASS), hard-capped,
future-drop-RST-only, and never a flood. Its ceiling is `Degraded` — an OBSERVATION, never a vuln
confirmation. Non-security-regression; operators must be aware the resilience observation is not
read-safe when `--allow-destructive` is set. Disposition: **accepted / documented** — the intended,
gated capability, not a defect (mirrors v15 Info-01).

### Info-02 (credential/PII hygiene by construction, non-blocking)

The credential/PII guarantee (invariant 5) is enforced BY CONSTRUCTION: the three oracles build finding
`evidence` from version strings + counts and `request` with an EMPTY header vector, never copying a
`HarnessResult.header`/body value or a captured cookie/token. This was verified by reading each `run`
body at HEAD; there is no h2-family-specific end-to-end "run normalize over a secret-bearing live
response and assert nothing leaks at the serialization boundary" test (the general SEC-17c redaction
test covers the discovery/EffectLink surface, not the h2 finding path). A future author copying a
response header value into an h2 finding's evidence would not be caught by an existing assertion.
Disposition: **accepted** — design verified at HEAD, non-blocking; an h2-finding-over-secret-response
serialization assertion would harden it.

### Info-03 (carried token-literal grep + CI-only musl leg, non-blocking / tech-debt)

Two carried, pre-existing items, both non-blocking: (a) the send-monopoly + burst-body scans are
token-literal greps and `harness.rs` is scan-exempt, so a hypothetical NEW egress helper introduced
INSIDE `harness.rs` and called by name from an h2 door would evade the greps (risk confined to the
already-trusted sender; unchanged from v14/v15 Info); (b) the musl static-PIE link + `ldd => not a
dynamic executable` + reproducible-artifact checks are CI-only in this environment (the
x86_64-linux-musl toolchain is absent locally; the gate correctly SKIPS rather than ldd-ing a stale
binary) — the v16 static-binary integrity claim rests on CI + the local keystone-sha match, not a local
musl link. Disposition: **accepted / tracked** — non-blocking; the grep gap a future SMTC dataflow
assertion over `harness.rs` egress helpers would close, the musl leg a CI-verified deferral.

## Verdict

**PASSED.** v16.0 adds an honest HTTP/2 transport + h2-desync detection family without opening any
attack surface that bypasses the shipped safety spine. Every h2 probe (the version-pinned client pair,
the prior-knowledge client, the rapid-reset burst) routes through the ONE `inject_as_gated` chokepoint —
no new send-class, no raw h2 codec in `detect::`; the DANGEROUS tunnelling family is architecturally
ABSENT (P91 infeasible verdict, build-time no-smuggle invariant); the rapid-reset storm is
destructive-gated, hard-capped (k ≤ 10), single-connection, future-drop-RST-only, reserved-budget
bounded, and never a flood; every family whose real oracle is infeasible renders `Unavailable` with a
source-cited note and no family false-renders `Supported`; no captured value reaches any h2 finding
output; the per-request scope/destructive gate denies before any probe or budget spend; and zero new
default crates land — the default binary is byte-unchanged (sha `a7753795…`), the h2probe graph adds
exactly `{fnv, h2, tokio-util}` and stays banned-class-clean. Three Informational items (bounded
rapid-reset RoE residue; hygiene-by-construction; carried grep + CI-only musl note) are accepted and
non-blocking. Safe to ship.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v16
  kind: security_review
  gates_subject: milestone-v16.0
  evaluator: security-engineer
  verdict: pass
  status: accepted
  method:
    - independent security-engineer subagent review at HEAD 85c40aa (did not build the feature)
    - fresh security test battery (h2probe suite 516/0, default 382/0, send-monopoly + burst-body firing controls under h2probe,test-bypass, the four h2desync test files, banned-dep gate + firing controls, keystone sha)
  evidence_refs:
    - E-SEC-v16-monopoly
    - E-SEC-v16-supplychain
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo test
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v16-monopoly
  subject_ref: G-SEC-v16
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/sec_regression.rs
      - tests/h2desync_no_smuggle.rs
      - tests/h2probe_feasibility.rs
      - tests/h2desync_malformed.rs
      - tests/h2desync_rapid_reset.rs
      - src/detect/harness.rs
      - src/detect/h2desync
      - src/fetch.rs
      - src/capability.rs
    rationale: "h2probe 516/0 (default 382/0); under h2probe,test-bypass rapid_reset_burst_body + the recursive detect send-monopoly scan FIRE (catching h2desync/mod.rs:60 + harness.rs:1502); no_smuggling_prefix_in_detect PASS + fireable; h2probe_feasibility 3/0 (transmit side walled ⇒ tunnelling infeasible); h2desync_malformed 4/0 (each family Unavailable + sourced note); rapid-reset PolicyBlocked without --allow-destructive + never confirms a vuln + does not starve detect budget; every h2 send routes through inject_as_gated (scope→method→destructive→budget→rate); h2 findings emit version+counts with empty headers/payload (no captured secret)"
  freshness:
    status: fresh
    checked_against: HEAD 85c40aa
  supports:
    - G-SEC-v16
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: scripts/banned-dep-gate.sh + cargo tree
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v16-supplychain
  subject_ref: G-SEC-v16
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - scripts/banned-dep-gate.sh
      - Cargo.lock
      - src/detect/mod.rs
    rationale: "h2probe graph permits h2, adds EXACTLY {fnv, h2, tokio-util} over default, carries no aws-lc/*-sys/native-tls/gRPC(tonic/prost)/libxml/serde_yaml; synthetic controls FIRE (h2probe detector clean on {h2,fnv,tokio-util}, FIRES on aws-lc-sys+tonic; banned-class detector FIRES on aws-lc-sys/native-tls/*-sys); openssl-probe absent + not false-flagged; h2desync module #[cfg(feature=h2probe)]-gated at detect/mod.rs:106-107; cargo tree -e no-dev sha256 == a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (byte-unchanged default); musl static-PIE leg CI-only (SKIPPED locally, not faked)"
  freshness:
    status: fresh
    checked_against: HEAD 85c40aa
  supports:
    - G-SEC-v16
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v16-01
  subject_ref: src/detect/h2desync/rapid_reset.rs
  finder: security-engineer
  kind: other
  severity: informational
  statement: "the rapid-reset resilience storm under --allow-destructive issues a bounded (k<=10, single-connection, future-drop-RST) open+immediate-cancel burst — a genuine operator-owned resilience perturbation on the target; correctly PolicyBlocked without --allow-destructive, reserved-budget-bounded (never starves detect), hard-capped and never a flood, ceiling Degraded (never a vuln confirmation) — intended gated capability, not a defect"
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v16-02
  subject_ref: src/detect/h2desync
  finder: security-engineer
  kind: other
  severity: informational
  statement: "credential/PII hygiene for h2 findings is enforced by construction (hidden/downgrade/rapid_reset emit evidence from the negotiated version string + counts only, request built with an EMPTY header vector, empty payload — never a captured cookie/token/header/body value; probes use anonymous AuthScope::none identities); verified by source read at HEAD, no h2-family-specific end-to-end normalize-over-secret-response serialization assertion exists — one would harden it"
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v16-03
  subject_ref: scripts/banned-dep-gate.sh
  finder: security-engineer
  kind: other
  severity: informational
  statement: "carried v14/v15 note: token-literal send-monopoly/burst-body greps + scan-exempt harness.rs mean a hypothetical NEW egress helper inside harness.rs called by name from an h2 door would evade the greps (risk confined to the trusted sender); the musl static-PIE link + ldd + reproducible-hash leg is CI-only locally (toolchain absent; gate SKIPS rather than faking) — v16 static-binary integrity rests on CI + the local keystone-sha match a7753795"
  disposition: accepted
```
