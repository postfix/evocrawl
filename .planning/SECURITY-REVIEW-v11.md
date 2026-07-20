# Security Review — v11.0 (Typed-invariant business-logic detection)

**Reviewer role:** security-engineer (independent pass — fresh reviewer lens over the v11 surface,
not the build context). **Date:** 2026-07-20.
**Scope:** `src/detect/bizlogic/**` (11 files: `mod.rs`/`budget.rs`/`coverage.rs`/`reserved.rs`/
`invariants.rs`/`dec.rs`/`probe.rs`/`numeric_bounds.rs`/`non_negative.rs`/`enum_role.rs`/
`cross_field.rs`), the `honest_status` ADD+DELEGATE in `src/capability.rs`, the path-aware
`sec_regression.rs` tripwire extension, the `Cargo.toml` feature graph
(`bizlogic = ["inject","proto","proto-openapi","proto-soap"]`), and the two P69 test files
(`tests/bizlogic_output.rs` / `tests/bizlogic_send_monopoly.rs`). The v10 commits `d77d688`→P69
HEAD re-read.
**Verdict: PASS** — no Critical/High/Medium. 0 findings (0 Info). The bizlogic tree adds NO egress,
NO new crate, NO new `Locus`, NO new Harness door — it is a pure value-substitution layer over the
shipped injection doors. Every probe funnels through the one gated `Harness::inject`/
`inject_json`/`inject_proto` chokepoint (scope → method → destructive → budget → rate).

## Method

Source re-read of all 11 `bizlogic/**` files end-to-end; the milestone diff by commit
(`d77d688` P65 → `7274f47` P68 → P69 HEAD); grep-level taint over `src/detect/bizlogic/**` for
egress tokens (`reqwest`/`.send(`/`.execute(`/`.upgrade(`/`into_websocket`/`hyper`/`h2`/
`TcpStream`/`std::net`); targeted runs (`bizlogic_output` 3/3, `bizlogic_send_monopoly` 1/1
default + FIRES under test-bypass, `sec_regression review03` fires naming `bizlogic/mod.rs:52`,
`bizlogic_cfg_coverage` 2/2); the SARIF `rule_for` auto-derivation proof; the `dec` hostile-input
property suite.

## Explicit answers (the review targets)

1. **Send-monopoly bypass — NONE real.** `reqwest` tokens in `src/detect/bizlogic/**` exist ONLY
   inside the single `#[cfg(feature = "test-bypass")] _bizlogic_bypass_direct_send` control in
   `mod.rs:50-55`. The path-aware `sec_regression.rs` scan (P65, `[RT:send-monopoly-coverage-
   tripwire]`) matches relative paths (`bizlogic/mod.rs`, not basenames), asserts the per-module
   control exists (lines 319-333), and FIRES under `--features test-bypass` naming
   `bizlogic/mod.rs:52: let _client = reqwest::Client::new();`. The dedicated
   `tests/bizlogic_send_monopoly.rs` independently re-proves the grandchild coverage. Probes are
   value substitutions through the EXISTING `inject`/`inject_json`/`inject_proto`/`inject_as`
   doors — zero new send token on any live line. Residual evasion class (a brand-new pure-Rust
   client crate) is compensated by the nm cfg-coverage + banned-dep + byte-unchanged gates.

2. **Taint: target-supplied bytes → dangerous sink — NONE reachable.** Sources (untrusted):
   `--invariants` JSON (operator-supplied, not target-supplied — operator→tool trust), OpenAPI/SOAP
   spec facets (target-supplied, but parsed by the already-reviewed v10 `oas3`/`quick-xml` XXE-safe
   readers — `MAX_WSDL_ELEMENTS`=100k bound, entities/DTDs inert), probe RESPONSE bodies (target-
   supplied, used only for the `accepted()` status check + `normalized()` sentinel-asymmetry string
   compare — never `eval`'d, never deserialized into executable form, never relayed to output). The
   `dec::parse` returns `Option` and "NEVER panics on hostile input"; the cross-field relation
   parser returns `None` for unparseable input (no `/`/`%`/parens/functions). No `eval`, no
   `Command::new`, no file-write sink exists in the tree.

3. **Credential/value hygiene — clean.** Probe sentinels are deterministic self-identifying
   boundary markers (fixed exact values: `-1`/`-0.01`/`hi+1`/`zzz-evocrawl-enum-A-{id}`; a
   `static PROBE_COUNTER: AtomicUsize` suffix). They are ATTACKER-sent values (by design in the
   finding `evidence`/`payload` to prove the field is effective) — NOT captured secrets. The SEC-13
   hygiene test (`sec13_server_secret_never_reaches_output`) proves a target-supplied secret echoed
   by the server NEVER reaches JSON/NDJSON/SARIF. The `ReproducibleRequest::build` redacts auth
   headers. No captured token/cookie/PII flows into any finding field.

4. **Honesty — claims match code.** Acceptance-only ⇒ Tentative (GET) / Degraded (POST+readback);
   Firm is deferred (`--allow-destructive`, v11.x). The 4-way acceptance matrix + sentinel-
   asymmetry guard kill the classic FPs (accepted-both/rejected-both/error-both/coerced ⇒ silence).
   Money-moving endpoints (`/checkout`/`/payment`/`/transfer`/`/refund`) stay `PolicyBlocked`
   unless user-declared (`[FLAG:money-blocked-by-default]`). Every §9.3 status renders in the
   coverage table (never silently omitted — test-enforced). Sourcing honesty: Declared |
   SpecDerived ONLY — a type-level guard makes trace-inferred constraints non-constructible as probe
   targets (firing test in `bizlogic_sourcing_honesty.rs`). The CWE set is {20, 1284, 681} — never
   CWE-840.

5. **Scope/out-of-scope fetch — NONE.** Every probe applies gate-1 scope against `ScanConfig.scope`
   before any send (inherited from the Harness). Probe targets come exclusively from
   user-declared invariants or spec-derived constraints — there is no target-URL discovery, no
   `$ref`/`schemaLocation` chasing, no inference. The `--invariants` file is operator-local.

6. **Determinism — holds.** `PROBE_COUNTER: AtomicUsize` (monotonic, deterministic across runs);
   breach sentinels are fixed literals (not RNG-derived — stronger than the "seeded ChaCha"
   requirement). `bizlogic::FamilyBudgets` is a SEPARATE struct (v7/v9 budget lists untouched);
   witness readbacks rate-limited through a reserved per-family partition (no starvation of the
   shipped XSS/IDOR/injection/authvuln oracles). Net-free in-process fixtures throughout.

## Findings

**0 findings.** No Critical/High/Medium/Low/Info. The bizlogic tree is the cleanest detection
increment in the milestone series — it adds zero egress surface (no new send token, no new door,
no new crate, no new `Locus`). The only code change in P69 is the CWE-681 re-bind on
`non_negative.rs` (a 3-line output-honesty correction: `cwe: Some(1284)` → `cwe: Some(681)`,
semantically sound — a negative value accepted where non-negative is required is CWE-681's
sign-conversion domain).

## Notes carried (accepted, not findings)

- The send-monopoly scan is a heuristic token-based source-scan; the nm cfg-coverage + banned-dep +
  byte-unchanged gates are the compensating controls for a sufficiently obfuscated direct client.
  This is the carried v4–v10 note, unchanged.
- The accepted v11 scope boundary (mutating-op body probes = `PolicyBlocked`; Firm readback =
  v11.x behind `--allow-destructive`) is coherent: the acceptance-only ladder is the honest default.
- The `dec` module's spec-derived precision bridge ([RT:dec-precision-bridge]): spec-derived decimal
  bounds are f64-quantized before `dec` sees them (serde_json without `arbitrary_precision`); integer
  bounds are exact. The oracle handles >17-sig-digit decimal bounds as honest `Degraded` — a known
  precision floor, documented, not a vulnerability.
