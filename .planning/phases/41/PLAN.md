---
author: Phase41Runner
responsible: Phase41Runner
phase: 41
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
status: complete
parent_artifacts:
  - .planning/phases/41/CONTEXT.md
---

# Phase 41 — PLAN (SSTI + reflected cmdi oracles)

## Centerpiece symbols (grounded against real code at HEAD 549ff02)

- `Detector` trait (`src/detect/mod.rs:52-86`): `name()`, `candidates(&surface)->Vec<Candidate>`,
  `run<'a>(&'a self,&'a Candidate,&'a Harness)->Pin<Box<dyn Future<Output=Result<Vec<Finding>>>+Send>>`,
  default-empty `#[cfg(feature="inject")] family_coverage()->Vec<FamilyCoverage>`.
- `Harness::inject(&self,&Candidate,&str)->Result<HarnessResult,HarnessError>`
  (`harness.rs:326`); `HarnessResult{status,body,request,headers,final_url}` (`harness.rs:204-217`).
  Only door touched; no new send token. `HarnessError` non-fatal arms (OutOfScope/MethodDenied/
  DestructiveUrl/BudgetExhausted) → skip; `Request(e)` → propagate (mirror `xss.rs:239-248`).
- `CandidateExtractor::extract(surface)->Vec<Candidate>` (`candidate.rs:83`) — reused verbatim
  (QueryParam/PathSegment/FormField). NO edit to it or `is_id_like`.
- `FamilyBudgets::with_defaults()` + `.for_family(name)->Option<&EnumBudget>` (`budget.rs:50-60`);
  `EnumBudget::try_spend_one()->Result<(),HarnessError>` (`harness.rs:282`) = per-family probe cap
  (`DEFAULT_PER_FAMILY_PROBES=64`). Bounded, non-starving.
- `FamilyCoverage::new(family,CapabilityStatus,note)` (`coverage.rs:32`); statuses `Supported`,
  `Degraded`, `Unavailable`, `NotObserved`, `Unassessed` (`capability.rs:28-45`).
- `Finding{kind,severity,confidence,cwe,endpoint,param,payload,evidence,request}` (`findings.rs:120`);
  SARIF `ruleId`=`kind`, helpUri from `cwe` (`sarif.rs:64-77`) → just choose `kind`+`cwe`.
- `xss.rs` canary discipline: `static PROBE_COUNTER: AtomicUsize` (`xss.rs:33`), materialization not
  substring (`xss.rs:8-15,285-290`). Mirror exactly.
- `synth::synthesize_protocol_candidates(surface)` (`synth.rs:81`, `all(inject,proto)`) — appended to
  `candidates()` under `#[cfg(feature="proto")]`.
- RNG: `rand_chacha::ChaCha8Rng::seed_from_u64` + `rand::Rng::random_range` (evo `mod.rs:16,303`).

## Design

### `src/detect/ssti.rs` — `SstiDetector` (inject-gated whole file)

- **State:** `seen: Mutex<HashSet<String>>` (dedup endpoint|param), `rng: Mutex<ChaCha8Rng>` (seeded
  operands; fixed default seed for determinism, `with_seed` for tests), `budgets: FamilyBudgets`,
  `obs: Mutex<Obs>` (`fired`, `logicless`, `probed`) for `family_coverage()`.
- **Engine polyglots** — inline `const ENGINE_POLYGLOTS: &[EnginePolyglot]`: each `{family, expr_tmpl,
  brace_family}` with `%A%`/`%B%` operand placeholders:
  - jinja2/twig `{{%A%*%B%}}` (brace_family), freemarker/mako/thymeleaf `${%A%*%B%}`, erb/ejs
    `<%= %A%*%B% %>`, smarty `{%A%*%B%}`, velocity `#set($e=%A%*%B%)$e`.
- **Canary discipline (materialization):** per probe draw unique `id` from `PROBE_COUNTER` → wrapper
  markers `prefix=EVOSSTIp{id}z`, `suffix=EVOSSTIq{id}z`; seeded operands `a,b=random_range(100..1000)`,
  `product=a*b`. Payload = `{prefix}{expr}{suffix}`. Confirm on the body:
  - `{prefix}{product}{suffix}` present → **evaluated** → Firm SSTI (fingerprint, emit, dedup, stop).
  - `{prefix}{literal_expr}{suffix}` present → reflected echo → NOT a finding (this is the negative
    control shape); continue.
  - `{prefix}{suffix}` adjacent (tag consumed, no product) → logicless engine → mark `logicless`;
    continue.
- **Fingerprint ladder:** on a `{{}}`-family hit, second probe `{{7*'7'}}` between fresh markers →
  `7777777`=jinja2/nunjucks, `49`=twig, else generic `{{}}`. Non-brace families label directly.
- **Severity/confidence:** High + Firm (evaluation proven; RCE reserved for v8 per research). CWE-1336.
- **`family_coverage()`:** `Supported` if fired; else `Unavailable` if logicless observed
  ("logicless template engine — arithmetic oracle inapplicable"); else `NotObserved`.
- **Budget:** `try_spend_one()` on the `ssti` partition before each `harness.inject`; `Err` → stop
  (bounded, honest).

### `src/detect/cmdi.rs` — `CmdiDetector` (inject-gated whole file)

- **State:** mirrors SSTI + `uid_re: LazyLock<Regex>` (`uid=\d+\(\w+\) gid=\d+\(`, the structured `id`
  shape). `obs.probed` drives the top-line `Degraded`.
- **Separator matrix** — inline `const CMDI_SEPARATORS: &[&str]` = `["; ","| ","&& ","|| "]` plus
  substitution forms; probe body = `echo m{r1}$((a*b))m{r2}` (arithmetic canary the shell computes),
  applied per separator. Also a `;id`-style structured probe scanned by `uid_re`.
- **Confirm (materialization):** `m{r1}{product}m{r2}` present → **executed** → Firm cmdi; a
  `uid=…` regex match differentially present is a secondary confirm shape. Echoed literal
  `m{r1}$((a*b))m{r2}` → NOT a finding (negative control shape). Severity Critical + Firm. CWE-78.
- **`family_coverage()` `[RT:m1]`:** top-line `Degraded` whenever probed ("reflected command output
  covered (Firm); blind command injection Unassessed → v8 (needs OOB/time-based)"), NEVER bare
  `Supported`; `NotObserved` only when no candidate was probed.

### Registration (`src/main.rs`, inside the existing `#[cfg(feature="inject")]` block)

Replace the reserved `ssti`/`cmdi` slots: register `SstiDetector::new()` + `CmdiDetector::new()`, then
register `reserved_detectors()` filtered to exclude `ssti`/`cmdi`. Order stays `INJECT_FAMILIES`
(ssti, cmdi, then the 5 remaining reserved). `reserved.rs` untouched (its order test still passes).

### `src/detect/mod.rs`

Add `#[cfg(feature="inject")] pub mod ssti;` + `pub mod cmdi;`.

### Tests — `tests/inject_reflection.rs` (`#![cfg(feature="inject")]`, net-free)

Reuse `tests/common::FixtureServer` + `inject_scan_config` pattern. Per family: a **vulnerable**
fixture (template renders `{{a*b}}`→product / shell computes `$((a*b))`), a **negative-control**
fixture (echoes the raw decoded payload), and a **logicless** fixture (SSTI: strips the `{{...}}` tag).
Assert: vuln → Firm finding with right `kind`/`cwe`; negative control → zero findings; SSTI logicless →
`Unavailable` coverage; cmdi coverage → `Degraded`. Plus a unit determinism check (seeded operands
reproducible). Fixtures URL-decode via `url::form_urlencoded::parse` (harness `append_pair` encodes).

## Verification plan

`cargo build` (default) + `--features inject`; `cargo test` (default) + `--features inject`;
`cargo clippy` on changed code; `cargo tree -e no-dev | md5sum` == `473da4e3…`; cfg-coverage gate green;
send-monopoly `review03` green. Evidence → VERIFICATION.md, one block per SC.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D41-1
  subject_ref: src/detect/ssti.rs
  statement: SSTI/cmdi confirm via unique per-probe WRAPPER markers around the evaluated expression
  author: engineer
  chosen: prefix{expr}suffix markers — product-between-markers = evaluation; literal-between-markers = echo; adjacent-markers = logicless
  why: makes materialization unambiguous and gives logicless-engine detection for free, net-free testable
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: bare body.contains(product)
      reason: a page literally containing the product number would false-fire; violates [RT:C1]
```
