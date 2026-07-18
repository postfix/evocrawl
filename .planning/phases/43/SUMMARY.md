---
author: Phase43Runner
responsible: Phase43Runner
phase: 43
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/43/CONTEXT.md
  - .planning/phases/43/PLAN.md
  - .planning/phases/43/VERIFICATION.md
---

# Phase 43 — SUMMARY (Differential oracles: SQLi + NoSQLi)

## What shipped

The two highest-FP-risk v7.0 family oracles — SQLi (error + boolean) and NoSQLi (operator injection) —
both composing the P40 stability-baselined `three_way_differential` for the FP-honest core. Wholly
`#[cfg(feature="inject")]`-gated (NoSQLi's JSON-body plane additionally `proto`-gated); the default
single-static-musl binary is provably (locally) byte-unchanged.

### New inject-gated modules
- `src/detect/sqli.rs` — `SqliDetector` (SQLI-01, CWE-89, `kind:"sqli"`, `Severity::High`). Two in-band
  sub-oracles per candidate: **(a) error fingerprint** — syntax-breaker payloads (`'` `"` `)` `` ` ``
  `\`) matched against a curated per-engine `LazyLock<Vec<(&str,Regex)>>` corpus (MySQL/Postgres/MSSQL/
  Oracle/SQLite, sqlmap `errors.xml`), firing Firm ONLY when the regex matches the trial, is **absent
  from a same-locus benign baseline** (differential), AND the matched string is **not a substring of the
  payload** ([RT:M3]/H2); **(b) boolean differential** — seeded `AND r=r` (TRUE) / `AND r=r+1` (FALSE)
  in numeric + single-quoted contexts, firing via `three_way_differential`. **Time-based EXCLUDED** (no
  `SLEEP`/timing payloads → v8). `family_coverage()`: `Supported` (fired) / `NotObserved`.
- `src/detect/nosqli.rs` — `NosqliDetector` (NOSQLI-01, CWE-943, `kind:"nosqli"`, `Severity::High`).
  Operator-injection confirmation via the **`$eq` preserve/break** three-way differential (fits the P40
  helper's `sim(TRUE,baseline)≥θ` contract, unlike broadening `$ne`/`$gt`): baseline = benign scalar
  twice; TRUE = `$eq` with the benign value (reproduces equality iff interpreted); FALSE = `$eq` with a
  seeded random-nonexistent value (narrows iff interpreted). Two planes: **query-string** — a synthesized
  bracketed-key candidate `QueryParam("param[$eq]")` (original scalar stripped so there's one
  representation; the harness percent-encodes `param[$eq]`→`param%5B%24eq%5D`, a `qs`-parser decodes it);
  **JSON body (proto)** — via `Harness::inject_json` with a ≥2-key path (`[…,"$eq"]`) building a genuine
  operator object. `family_coverage()`: `Supported` (fired) / `NotObserved` (probed w/ proto) /
  `Degraded` (probed w/o proto: query-string covered, JSON plane `Unavailable` — [RT:M4] honest cap).

### Edits to existing files (all inject-gated, zero un-gated lines)
- `src/detect/mod.rs` — `#[cfg(feature="inject")] pub mod {nosqli,sqli};` (+ doc).
- `src/main.rs` — inside the existing `#[cfg(feature="inject")]` block, REGISTERED
  `SqliDetector::new()` + `NosqliDetector::new()` and widened the reserved-exclusion `matches!` to add
  `"sqli" | "nosqli"`. Order stays `budget::INJECT_FAMILIES`; `reserved.rs` untouched.

### Tests
- `tests/inject_differential.rs` (inject, net-free, 8 integration): SQLi error-fingerprint fire (MySQL);
  SQLi boolean fire; H2 baseline-already-has-error no-fire; C2 non-deterministic no-fire (both families);
  NoSQLi bracket-key query-string fire; NoSQLi non-parsing-server no-fire (M5); `#[cfg(proto)]` NoSQLi
  JSON-body fire.
- 6 unit tests: SQLi seeded-operand determinism + error-corpus precision (generic 500 rejected) +
  fresh-detector `NotObserved`; NoSQLi bracket-key percent-encode round-trip + `strip_query_param` +
  fresh-detector `NotObserved`.

## Decisions locked (typed records)

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D43-1
  subject_ref: src/detect/nosqli.rs
  statement: NoSQLi confirmation uses the $eq preserve/break operator, not $ne/$gt broaden
  author: engineer
  chosen: baseline=benign scalar; TRUE=$eq(benign) reproduces equality (≈baseline); FALSE=$eq(random-nonexistent) narrows (diverges); fire via the P40 three_way_differential
  why: the P40 helper's contract requires sim(TRUE,baseline)≥θ — a broadening $ne/$gt makes TRUE≠baseline and cannot compose it; $eq proves operator interpretation (CWE-943) with a clean three-way test; $ne/$gt named in evidence as the exploitation operators
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: $ne/$gt broaden-vs-narrow differential
      reason: TRUE (broadened set) is not similar to the single-record baseline → breaks the P40 sim(TRUE,baseline)≥θ requirement
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D43-2
  subject_ref: src/detect/nosqli.rs
  statement: NoSQLi query-string arm strips the original scalar param from the operator candidate URL
  author: engineer
  chosen: build the bracket-key candidate (QueryParam("param[$eq]")) on a URL with the original `param` removed, so exactly one representation reaches the server
  why: the harness QueryParam builder APPENDS a non-matching key (param[$eq] != param) while keeping param=…, producing a conflicting double representation; stripping yields an unambiguous operator query and a sound differential
  status: locked
  dependency_scope: local_only
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D43-3
  subject_ref: src/detect/nosqli.rs
  statement: NoSQLi JSON-body operator object is built via inject_json with a >=2-key path
  author: engineer
  chosen: inject_json sets a STRING leaf; a path ending in "$eq" ([…,"$eq"]) makes inject_json create the intermediate object → {field:{"$eq":value}} — a genuine operator object through the EXISTING door (no new send method); base must not pre-populate the field as a scalar
  why: reuses the shipped send door verbatim (send-monopoly intact); a 1-key path would inject the operator as a literal string, not an operator object — no real injection
  status: locked
  dependency_scope: local_only
```

```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G43-byte-unchanged
  gate: default-binary-byte-unchanged (INVARIANT)
  result: pass
  evidence: in-env `cargo tree -e no-dev` md5 b10746852d4a4d78f6d0b3c129c0757c / 692 lines identical before==after; --features inject adds 0 crates (602==602); cfg-coverage gate 2/2 (default rlib has no inject-only symbols); git diff --stat src/detect/candidate.rs empty
```

```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G43-send-monopoly
  gate: review03 send-monopoly (src/detect/**)
  result: pass
  evidence: review03_send_monopoly_no_direct_reqwest_in_detect PASS under --features inject; fireable — FAILS under --features inject,test-bypass; sqli/nosqli reach reqwest only in doc-comment prose
```

## Test results
- default: **346 passed / 0 failed** (unchanged from HEAD `2d8a881`).
- `--features inject`: **409 passed / 0 failed** (+13 over P42's 396).
- realistic `--features inject,proto-graphql,proto-openapi,proto-ws`: **456 passed / 0 failed**.
- `--features inject,proto` (bare umbrella): 1 pre-existing failure
  (`honesty_string_discipline_across_all_formats`, fails identically under bare `--features proto`
  without `inject` — the P40-documented no-adapter case, NOT a v7 regression).
- clippy clean on P43 code; cfg-coverage gate green (2/2); send-monopoly green + fireable.

## Handoff to 44–45
- The P40 differential helper is now proven on both differential families; the `$eq` preserve/break
  contract is the reusable shape for any future operator/boolean oracle. `FamilyBudgets` per-family
  partitions + `param_name` reused verbatim.
- P44 (header/host, the last family): replace the remaining reserved `host-injection` slot; consumes the
  `Locus::Header` variant; ships `Degraded`. Only 1 reserved slot remains in `main.rs`.
- P45 (OUT-10): the new `sqli` (Supported/NotObserved) and `nosqli` (Supported/NotObserved/Degraded)
  `FamilyCoverage` rows already flow through `run_scan`→`family_coverage`; `sarif.rs::rule_for`
  auto-derives both rules from `kind`+`cwe` (89/943) — no sarif edit needed. The `inject,proto`
  bare-umbrella honesty test is a pre-existing P45 concern (renders no-adapter planes `Unavailable`).
- Risk note: the NoSQLi JSON arm uses the method-gated `inject_json`, so it is exercised only when the
  target's write method is policy-allowed (`allow_destructive`); by default it is honestly capped
  (`Degraded`/`Unavailable` without proto). No blind/time-based (→ v8).
