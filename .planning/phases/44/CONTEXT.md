---
author: Phase44Runner
responsible: Phase44Runner
phase: 44
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/research/v7/ORACLES.md
  - .planning/phases/40/SUMMARY.md
  - .planning/phases/41/SUMMARY.md
  - .planning/phases/42/SUMMARY.md
---

# Phase 44 — CONTEXT (Header / host injection — honestly DEGRADED)

## {P}{Q} contract

**{P} (preconditions, verified on disk at HEAD `964d51e`):**
- P40 shipped the shared substrate consumed here:
  - `Locus::Header { name }` (`candidate.rs:38-39`, `inject`-gated) + its `key()` arm (`h:{name}`).
  - `Harness::build_request` `Locus::Header` arm (`harness.rs:1103-1113`): `GET` + `.header(name, payload)`
    on the candidate URL, reusing the EXISTING `send()` door — no new send method, no new send token.
    Note (`harness.rs:1108-1109`): an invalid header **value** (CRLF chars) surfaces neutrally as a
    build error at send time → no bytes leave. So CRLF-into-a-request-header is a non-signal; CRLF must
    be driven through value-into-response-header loci (`QueryParam`/`FormField`), which percent-encode.
  - `FamilyBudgets` (reserved per-family `EnumBudget`, `DEFAULT_PER_FAMILY_PROBES=64`); the reserved
    family name for THIS phase is `"host-injection"` (last entry of `budget::INJECT_FAMILIES`).
  - `coverage::FamilyCoverage` + `Detector::family_coverage()` hook; `CapabilityStatus` 7-status lattice
    (`crate::capability`, incl. `Degraded`); `inject::param_name` (already maps `Locus::Header` →
    `header:{name}`).
- P41/P42/P43 proved the additive-`Detector` pattern (ssti/cmdi/open_redirect/path_traversal/sqli/nosqli):
  a real `inject`-gated `Detector` (real `candidates()` reusing `CandidateExtractor::extract` + a
  detector-local widening à la traversal's `PathSegment`; a materialization/host-parse `run()`; a
  fired-or-honest `family_coverage()`), registered by REPLACING the reserved slot in `main.rs`.
- P42 added `tests/common::{register, register_raw}` — `register_raw` gives full response-header control
  (`RawHandler → (status, Vec<(name,value)>, body)`), so a fixture can emit a real `Set-Cookie:` (split)
  and read the injected `Host`/`X-Forwarded-Host` from `req.headers`. Reused verbatim here.
- `retain_headers` (`harness.rs:1237-1251`) keeps ONLY `location | set-cookie | content-type |
  content-length` (lowercased). It is NOT `cfg`-gated — it is compiled into the DEFAULT binary. An
  injected NOVEL response header (`X-Evo-Canary`) is dropped before any oracle sees it ⇒ generic CRLF
  header-split is not confirmable in-band as shipped. The confirmable subset is Set-Cookie (retained) or
  a body split (body captured in full).
- `sarif.rs::rule_for` (`sarif.rs:64-107`) auto-derives a rule from `finding.kind` + CWE `helpUri`; two
  finding kinds ⇒ two SARIF rules with no sarif edit.
- Baseline green: default `cargo tree -e no-dev` md5 `b10746852d4a4d78f6d0b3c129c0757c` (692 lines,
  in-env); working tree clean at `964d51e`.

**{Q} (postconditions this phase must establish):**
- The SEVENTH and final family oracle: a `host-injection` `Detector` (`name()` = `"host-injection"`, the
  last reserved slot) confirming (a) **host-header reflection** into a server-generated absolute URL
  (`kind:"host-injection"`, CWE-644, Medium, Firm) via `Locus::Header{Host}` / `{X-Forwarded-Host}`, and
  (b) **CRLF response splitting** (`kind:"header-injection"`, CWE-113, High, Firm) confirmable via a
  distinct injected `Set-Cookie` (retained) OR a forced body split, driven through `QueryParam`/`FormField`.
- The family ships `CapabilityStatus::Degraded` whenever probed (mirrors cmdi's top-line-Degraded model):
  generic novel-header CRLF split is bounded by `retain_headers`; reset-poisoning + cache-poisoning are
  OOB → v8 `Unassessed`. `NotObserved` only when no candidate was probed. Honest status renders in output
  (flows through the P40 `run_scan → family_coverage → kind:"family_coverage"` path, already wired).
- Wholly `#[cfg(feature="inject")]`-gated; default binary byte-unchanged (in-env `cargo tree` before==after
  + 0 new crates + cfg-coverage gate). ZERO new crates; ZERO new send tokens outside `harness.rs`; NO edits
  to `CandidateExtractor::{extract,is_id_like}`; `reserved.rs` untouched. Reserved `host-injection` slot in
  `main.rs` REPLACED; the reserved-filter widened to exclude all seven replaced names.
- Firing negative controls: a benign-header reflection with the canary as inert body text (not a URL host)
  MUST NOT fire; a double-percent-encoded CRLF (`%250d%250a`) MUST NOT split; send-monopoly source-scan green.

## Constraints (from locked constraints + ROADMAP standing invariants)

- **Byte-unchanged default (INVARIANT, not a fixed hash):** in-env `cargo tree -e no-dev` before == after,
  `--features inject` adds 0 crates, cfg-coverage gate green (default rlib has no `inject`-only symbols).
- **Zero new crates**; corpora inline `const`. All new code `#[cfg(feature="inject")]`-gated with zero
  un-gated lines in any always-compiled file.
- **Send monopoly:** every probe rides `Harness::inject` (QueryParam/FormField/Header/JsonBody arms — all
  through the ONE `send()` door). No `reqwest`/`.send(`/`.execute(` token in the new module. `review03`
  source-scan holds with no extension.
- **No edits to `CandidateExtractor::{extract,is_id_like}`** [RT:B2]; header-locus widening lives ONLY in the
  detector's own `candidates()` (mirrors D42-1 traversal widening). `reserved.rs` untouched.
- **Reuse:** `FamilyBudgets`, `param_name`, `register_raw`, `three_way_differential` (not needed here — CRLF
  is a deterministic marker oracle, not a boolean differential; host-reflection is a host-parse oracle).
- **Honesty:** family MUST ship `Degraded`. Never render a never-exercised family "clean"; `NotObserved` ≠
  `NotPresent`. Reset/cache poisoning → v8 `Unassessed`, stated in the coverage note.
- `cargo build` / `test` / `clippy` authoritative.

## Success criteria as verifiable checks

- **SC1 (fires + honest not-assessed):** an integration test where the app reflects the injected
  `X-Forwarded-Host`/`Host` canary into an absolute `<a href>` fires a Firm `kind:"host-injection"` /
  CWE-644 finding; a Set-Cookie-split test fires a Firm `kind:"header-injection"` / CWE-113 finding.
  Reset/cache poisoning are NOT claimed — the `Degraded` note names them `Unassessed → v8`.
  → assert `finding.kind`, `cwe`, `severity`, `confidence` in `tests/inject_header_host.rs`.
- **SC2 (ships Degraded, renders):** `family_coverage()` returns a `host-injection` row with status
  `CapabilityStatus::Degraded` whenever probed (unit + integration assertion); the wire label `degraded`
  renders through the existing `run_scan → family_coverage` path (P40 golden; P45 renders across formats).
  → assert `cov[0].status == Degraded` and `.as_str() == "degraded"`.
- **SC3 (retain_headers decision, evidence):** the widen-vs-keep-bounded decision is recorded in PLAN.md +
  VERIFICATION.md as a locked `decision` + `gate_result` with evidence; DEFAULT = keep bounded, ship
  Degraded. Any widening (if taken) is `inject`-gated + default-neutral. → decision record present; not a
  design_fork (frontmatter `design_fork: false`).
- **SC4 (negative control + byte-unchanged + monopoly):** benign-header-reflection-as-body-text MUST NOT
  fire; double-encoded CRLF MUST NOT split; in-env `cargo tree` before==after + 0 new crates + cfg-coverage
  gate green; send-monopoly `review03` green. → net-free negative-control tests + the three byte-unchanged
  legs + source-scan.

## The `retain_headers`-widening decision (framed for resolution)

**Question:** to strengthen the CRLF sub-oracle beyond Set-Cookie/body-split (i.e. to confirm an injected
NOVEL header like `X-Evo-Canary`), should `retain_headers` be widened?

- **Option A — KEEP bounded, ship Degraded (DEFAULT).** The confirmable subset (Set-Cookie retained +
  body-split) is fully achievable with zero harness change; it is a SOUND Firm confirmation of CRLF. The
  roadmap already commits the family to `Degraded`; generic novel-header split is exactly the honestly-
  degraded dimension. `retain_headers` is an ALWAYS-COMPILED shared function feeding EVERY shipped detector's
  response view (open_redirect reads `location`; XSS/IDOR read headers). Widening it — even `inject`-gated —
  is a shared response-capture change that risks the byte-unchanged invariant and shipped-detector behavior
  for a dimension the roadmap already accepts as degraded. **Recommendation: A.**
- **Option B — WIDEN (`inject`-gated).** Add an `#[cfg(feature="inject")]` branch retaining an extra
  canary-shaped header so novel-header CRLF becomes confirmable. Cost: mutates shared response capture; must
  be proven default-neutral (cfg-coverage) AND provably behavior-neutral for all six shipped detectors under
  `inject`; strengthens one degraded dimension the roadmap already defers.

**Resolution:** Option A (keep bounded, ship `Degraded`). This is the ROADMAP's committed path — **NOT a
design fork** (no material tradeoff compelling enough to override the default). Recorded as a locked
`decision` in PLAN.md/VERIFICATION.md with the evidence above. Escalation reserved only for a compelling,
safe widen path — none found.

## Records

```yaml
obligation:
  record_author: architect
  accountable_owner: architect
  id: O44-1
  subject_ref: phase-44-header-host
  statement: ship the seventh family oracle (host/header injection) as an honest Degraded Detector consuming Locus::Header, replacing the last reserved slot
  owner: engineer
  created_by: architect
  kind: implementation
  severity: medium
  authority_basis: ROADMAP Phase 44 success criteria 1-4; REQUIREMENTS HDR-01
  status: open
```

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: D44-0
  subject_ref: src/detect/harness.rs::retain_headers
  statement: keep retain_headers bounded (4 headers) and ship the header/host family Degraded — not a design fork
  author: architect
  chosen: KEEP bounded; confirm CRLF only via retained Set-Cookie or body-split; generic novel-header split reported Degraded; reset/cache poisoning Unassessed -> v8
  why: the confirmable subset needs zero harness change and is a sound Firm oracle; retain_headers is always-compiled and feeds every shipped detector, so widening it risks the byte-unchanged invariant and shipped-detector response views for a dimension the roadmap already accepts as degraded
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: widen retain_headers (inject-gated) to confirm a novel injected header
      reason: shared response-capture change; must be proven default-neutral AND behavior-neutral for all six shipped detectors, to strengthen a dimension the roadmap already defers to v8 — cost outweighs benefit
```
