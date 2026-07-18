---
author: Phase44Runner
responsible: Phase44Runner
phase: 44
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
parent_artifacts:
  - .planning/phases/44/CONTEXT.md
  - .planning/phases/44/PLAN.md
  - .planning/phases/44/SUMMARY.md
---

# Phase 44 — VERIFICATION (Header / host injection — honestly DEGRADED)

Goal-backward check of the 4 ROADMAP success criteria against code REALITY (not the summary). All checks
ran in-env at HEAD `964d51e` + working tree.

## SC1 — fires on host-reflection OR Set-Cookie/body split; OOB reported not-assessed — **PASS**
- `src/detect/header_injection.rs` ships `HeaderInjectionDetector` with two Firm sub-oracles:
  - Host-header reflection: `Locus::Header{Host,X-Forwarded-Host}` canary `evohost<id>.invalid` → Firm
    iff the canary is the **host of an absolute URL** in the response (`absolute_url_hosts` + `location`
    header), never inert body text. `kind:"host-injection"`, CWE **644**, `Severity::Medium`.
  - CRLF split: RAW-`\r\n` payloads through `QueryParam`/`FormField` → Firm iff a distinct retained
    `set-cookie` carries `evocrlf<id>` OR the body starts with the forced-split marker `EVOCRLFBODY<id>`.
    `kind:"header-injection"`, CWE **113**, `Severity::High`.
- Reset-poisoning + cache-poisoning are NOT claimed: the `Degraded` note names them `Unassessed → v8`.
- Evidence (`tests/inject_header_host.rs`, `--features inject`, net-free, 7/7):
  `host_reflection_fires_on_absolute_link` (asserts kind/cwe 644/Medium/Firm),
  `crlf_set_cookie_split_fires` (kind/cwe 113/High/Firm), `crlf_body_split_fires` (body marker in
  evidence). **PASS.**

## SC2 — ships `CapabilityStatus::Degraded` honestly; renders — **PASS**
- `family_coverage()` returns a single `host-injection` row = `Degraded` whenever probed (note names the
  confirmable subset + the `retain_headers`-bounded generic split + the OOB `Unassessed → v8` dimensions);
  `NotObserved` only when never probed — never bare `Supported`, mirrors cmdi D41-2.
- The row flows through the P40 `run_scan → family_coverage → kind:"family_coverage"` path already wired
  (P45 renders across JSON/NDJSON/SARIF); wire label `"degraded"` (`capability.rs:54`) asserted.
- Evidence: `host_reflection_fires_on_absolute_link` + `benign_host_reflection_as_body_text_does_not_fire`
  assert `status == Degraded` / `.as_str() == "degraded"`; `fresh_detector_not_observed` asserts the
  never-probed `NotObserved`. **PASS.**

## SC3 — `retain_headers`-widening decision made with evidence — **PASS**
- **Decision: KEEP `retain_headers` bounded; ship `Degraded`.** Evidence: `retain_headers`
  (`harness.rs:1237-1251`) is NOT `cfg`-gated → it is in the DEFAULT binary and feeds EVERY shipped
  detector's `HarnessResult.headers`. Widening it (even `inject`-gated) is a shared response-capture
  change requiring proof of both default-neutrality AND behavior-neutrality across all six shipped
  detectors, to strengthen ONE dimension (novel-header split) the ROADMAP already defers to v8. The
  confirmable subset (retained Set-Cookie + body-split) needs ZERO harness change and is sound. This is
  the roadmap-committed path — **NOT a design fork** (`design_fork: false`). Recorded as locked decisions
  D44-0 (CONTEXT), D44-1/D44-2/D44-3 (PLAN), and G44-1 below.
- `retain_headers` is byte-unchanged (no harness edit). **PASS.**

## SC4 — negative control + byte-unchanged + send-monopoly — **PASS**
- Firing negative controls (both net-free, `--features inject`):
  - `benign_host_reflection_as_body_text_does_not_fire`: canary reflected as inert body text (not a URL
    host) → NO finding.
  - `non_decoding_server_does_not_split`: a server reflecting the still-percent-encoded value → no CRLF
    bytes reach the header → NO split → NO finding.
- Byte-unchanged default (INVARIANT):
  - in-env `cargo tree -e no-dev` md5 **`b10746852d4a4d78f6d0b3c129c0757c`** (692 lines) — identical
    before == after.
  - `--features inject` adds **0** crates (269 == 269 unique).
  - cfg-coverage gate green (`tests/inject_cfg_coverage.rs`: 2 passed — default rlib has no inject-only
    symbols + non-vacuous negative control).
  - `git diff --stat src/detect/candidate.rs` empty (extractor byte-frozen); `reserved.rs` untouched.
- Send-monopoly `review03_send_monopoly_no_direct_reqwest_in_detect` green (default **and** `--features
  inject`) — the new module adds no `reqwest`/`.send(`/`.execute(` token. **PASS.**

## Build / test / lint matrix
- `cargo build` (default): green. `cargo build --features inject`: green.
- `cargo test` (default): **346 passed / 0 failed**.
- `cargo test --features inject`: **419 passed / 0 failed** (+13 v7.44: 7 integration + 4 in-module unit +
  candidate-synthesis + fresh-detector; superset of default confirmed).
- `cargo clippy --features inject`: clean on changed code — only the PRE-EXISTING `sarif.rs:171`
  `manual_contains` warning remains (documented in P41-P43; untouched here).
- Reserved slot: the LAST reserved family (`host-injection`) replaced in `main.rs`; all seven
  `INJECT_FAMILIES` now register a real oracle; the reserved remainder is empty; `reserved.rs` untouched.

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: G44-1
  kind: phase_verification
  gates_subject: phase-44-header-host
  evaluator: Phase44Runner
  verdict: pass
  status: accepted
  method:
    - "cargo test (default 346/0) + cargo test --features inject (419/0)"
    - "byte-unchanged: in-env cargo tree md5 before==after (b10746852...), 0 new crates (269==269), cfg-coverage gate 2/2"
    - "send-monopoly review03 green (default + inject); candidate.rs + reserved.rs byte-frozen"
    - "clippy clean on changed code (only pre-existing sarif.rs:171 remains)"
  evidence_refs:
    - E44-1
    - E44-2
```

```yaml
evidence:
  record_author: engineer
  evidence_producer: cargo test
  commissioned_by: qa
  accountable_owner: qa
  id: E44-1
  subject_ref: src/detect/header_injection.rs
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/inject_header_host.rs
    rationale: 7 net-free integration tests fire host-reflection (CWE-644) + Set-Cookie/body-split CRLF (CWE-113) and prove both firing negative controls do not fire; family ships Degraded
  freshness:
    status: fresh
    checked_against: HEAD+worktree
  supports:
    - G44-1
```

```yaml
evidence:
  record_author: engineer
  evidence_producer: cargo tree + inject_cfg_coverage
  commissioned_by: qa
  accountable_owner: qa
  id: E44-2
  subject_ref: BUILD-13
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/inject_cfg_coverage.rs
    rationale: in-env cargo tree md5 before==after (b10746852...); --features inject adds 0 crates (269==269); default rlib has no inject-only symbols (cfg-coverage gate 2/2)
  freshness:
    status: fresh
    checked_against: HEAD+worktree
  supports:
    - G44-1
```

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G44-2
  kind: security_review
  gates_subject: phase-44-header-host egress safety
  evaluator: Phase44Runner
  verdict: pass
  status: accepted
  method:
    - "send-monopoly review03 green (default + inject): no reqwest/.send/.execute token in the new module; every probe rides Harness::inject through the scope→method→destructive→budget→rate gate chain"
    - "read-safe: GET host-header + query/form CRLF probes only; no destructive/mutating payload; canary hosts use the RFC 6761 .invalid reserved TLD (off-origin, unregistrable)"
    - "honesty: family ships Degraded; reset/cache poisoning reported Unassessed → v8, never a clean pass"
```
