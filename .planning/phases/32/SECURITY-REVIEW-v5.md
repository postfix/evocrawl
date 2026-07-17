# Independent Security Review — EvoCrawl v5.0

**Reviewer:** SecurityReviewV5 (independent judge; security-engineer span)
**Date:** 2026-07-17
**Milestone:** v5.0 (phases 27–31 verified + phase 32 build/docs)
**Commit reviewed:** `8033898` (docs(32) refresh). Working tree at `b37ce7a`; `git diff --stat 8033898..HEAD` touches **only** `.planning/STATE.md` (7 lines) — `src/`, `Cargo.toml`, `Cargo.lock` are byte-identical, so this review of HEAD == review of `8033898` for all code.

## Scope

The v5 review surface: new credential-carrying identities (trialB / ctrlB2 / trialLow / ctrlLow2 / revoked), the relation model (`RelationAttrs`/`RelationClass`), `TargetRevision` (P28), `ControlState`/`ActorStateOverlay` (P29, persist SCHEMA_VERSION 1→2), the widened authz oracles (cross-tenant / read-only BFLA / operator-gated lifecycle + honesty contract + new finding classes), and OUT-08 output (8-row coverage table + v5 findings in JSON/NDJSON/SARIF). This tool is itself a security scanner, so its own trust properties (no credential leak, send-monopoly, honesty of verdicts, no secret-at-rest) are the audit target.

## Method

- **Code review (PRIMARY, HIGH confidence):** read the actual v5 source — `src/detect/harness.rs` (Identity ctors, `replay_as_metered`, `build_repr_request`), `src/auth.rs` (`AuthScope`/`AuthContext`/`OriginScopedJar`), `src/main.rs` (`build_scan_identity`/`build_relation_attrs`), `src/detect/idor.rs` (classification), `src/detect/findings.rs` (`ReproducibleRequest` redaction), `src/detect/sarif.rs`, `src/report.rs`/`src/detect/relation.rs` (coverage), `src/state.rs`, `src/revision.rs`, `src/persist.rs`.
- **SMTC (daemon WARM, reused):** `smtc spec run` on `.smtc/analyzers/send-monopoly.yaml` → **0 findings**; `sec02-credential-origin.yaml` → **0 findings**. Both green but **advisory only**: the SMTC taint engine resolves **0 sinks on Rust** (`find_sinks` empty), so these specs are structurally vacuous. The load-bearing enforcement is the fireable source-scan test, not SMTC. (No grep-only conclusions were relied on for a verdict; all six verdicts are code-read + test-proven.)
- **Independent test execution:** ran `sec06_isolation` (3/3), `sec_regression` incl. `review03` (7/7), `banned_dep_gate` (3/3) — all PASS. Proved `review03` is **fireable**: under `--features test-bypass` it FAILS on the `_bypass_direct_send` control at `harness.rs:937-938` (not vacuous).
- **Dependency audit:** `cargo tree -p evocrawl -e no-dev` + `-i openssl-probe`.

## Findings by severity

| Sev | Title | Location | Evidence | Impact | Owner | Rationale |
|-----|-------|----------|----------|--------|-------|-----------|
| **Critical** | — none — | | | | | |
| **High** | — none — | | | | | |
| **Medium** | — none — | | | | | |
| **Low** | — none — | | | | | |
| Info | INFO-1: `observation_evidence` is a latent body-carrier | `src/state.rs:124-125` | `ActorStateOverlay.observation_evidence: Option<String>` is documented as "a reproducible-request ref / **normalized body**". In v5 it is inert: constructed only with `None` (grep: sole callers are `state.rs` tests), **not** a field of the persist `Checkpoint` (which stores only `Vec<ControlState>` — `persist.rs:60-75`), and **not** emitted to any output. | If a future phase populates it with a raw response body **and** wires the overlay into persist or report output, a server-issued session token embedded in a body could reach disk/output. No v5 exposure. | architect / future phase owner | Accepted-but-tracked hardening note. Not a v5 defect — the field is unreachable by any at-rest/output path today. |
| Info | INFO-2: SEC-06 test uses a sibling ctor | `tests/sec06_isolation.rs:68`, `src/main.rs:67` | The isolation proof builds identities via `Identity::authenticated`, while the binary builds the 5 new identities via `Identity::authenticated_with_jar`. | None — both ctors call `OriginScopedJar::new(jar, scope.clone())` + `AuthContext::new(auth, scope, …)` identically (`harness.rs:78,85` vs `107,114`), so the credential-gating construction is the same. | (no action) | The tested property is byte-identical to the binary's; representative, not literal. |
| Info | INFO-3: reproducible-request URL emitted verbatim | `src/detect/sarif.rs:96`, `findings.rs:64-73` | SARIF `artifactLocation.uri = f.request.url`; redaction is header/cookie-scoped, not URL-query-scoped. | None for v5 authz oracles — they authenticate via headers/cookies and never place credentials in the URL/query. | (no action) | A token-in-query scheme would bypass header-only redaction, but no v5 code path emits one. |

## Per-invariant verdicts

### 1. Identity isolation — **PASS**
Every new v5 identity is origin-scoped identically to v4. `build_scan_identity` (`main.rs:47-72`) computes `AuthScope::new(seed)` and calls `Identity::authenticated_with_jar` → `OriginScopedJar::new(jar, scope)` + `AuthContext::new(auth, scope, …)`. All five identities route through it: trialB (`main.rs:415`), ctrlB2 (`441`), trialLow (`467`), ctrlLow2 (`493`), revoked (`520`, lifecycle forced `revoked`). `AuthContext::apply`/`send` attach credentials only when `scope.allows(url)` (`auth.rs:253,287`); `OriginScopedJar::cookies` returns `None` off-origin (`auth.rs:513-519`). The `revoked` identity carries `Lifecycle::Revoked` **only** as a data-only `relation` attr (`harness.rs:37-40,161`), never touching the send path. **Proof:** `sec06_isolation.rs` asserts, for all 5 relation specs, `state_for(foreign)=="unauthenticated"` and `state_for(sibling_port)=="unauthenticated"` while `state_for(same_origin)=="bearer"` (non-vacuous), plus the jar serves `sid=SECRET` on-origin but `None` cross-origin — **3/3 green** (ran independently).

### 2. Send-monopoly — **PASS**
`src/detect/harness.rs` is the sole sanctioned sender. All new idor.rs reads funnel through `Harness::replay_as_metered` (`idor.rs:1097`), which runs the identical 5-gate chain (scope→method(GET-only)→destructive→budget→rate) as `replay_as` and sends via `identity.auth_ctx.send()` (`harness.rs:684-689`); the cross-tenant (`idor.rs:711`), BFLA (`877`), and lifecycle (`1004`) passes all enumerate via `enum_window_for`→`replay_as_metered`. No direct `reqwest`/`.send()`/`.execute()` exists in `idor.rs`/`xss.rs`/`sarif.rs`/`relation.rs` (grep matches were regex/HashMap `.get()` false positives + doc-comment prose). The two `_bypass_direct_send` fns (`harness.rs:936`, `evo/execute.rs:234`) are `#[cfg(feature = "test-bypass")]` negative controls. `review03` (`sec_regression.rs:272`) recursively scans **all** `src/detect/**`, asserts coverage of `idor.rs`/`harness.rs`/`xss.rs`/`sarif.rs` (`:291`), and is **proven fireable** — under `--features test-bypass` it FAILED on `harness.rs:937-938` (ran independently). SMTC send-monopoly spec = 0 findings (advisory; Rust-sink=0).

### 3. Honesty contract — **PASS**
No path emits High/Firm without a matched control **and** a fired witness:
- **Cross-tenant** (`idor.rs:797-825`): `validated`(High) requires `ctrl_confirmed_any && witness && namespaces>=2` → `security_boundary_violation_validated`; ctrlB2 absent or unconfirmed → `suspicious_access_differential` Medium/Tentative. Firm gated on `best_score>=firm_threshold`.
- **BFLA** (`idor.rs:883-952`): the role-restriction witness is a **separate bool fired ONLY by `trialLow`'s own denials** (`role_witness = trial_w.iter().flatten().any(is_enforcement_signal)`, `:884`) — owner/anon 403s cannot satisfy it; no witness ⇒ suppressed (`:927`). High requires `role_general_any && t.control.is_some()`; else Medium/Tentative. Emits `suspicious_access_differential` (never a role POLICY_VIOLATION).
- **Lifecycle** (`idor.rs:1006-1051`): requires the revocation-took-effect control (revoked **and** anon both denied on a protected sibling, `:1012`) else INCONCLUSIVE/no finding; High only with the control satisfied + stale access.
- **No fabricated POLICY_VIOLATION:** the kind does not exist in v5 idor.rs — emitted kinds are `idor`, `security_boundary_violation_validated`, `suspicious_access_differential`. ctrlB2/ctrlLow2 absence is surfaced (warnings `main.rs:554-565`; coverage `AssessedControlAbsent` `idor.rs:217,228`) and caps severity.

### 4. Credential redaction in new output — **PASS**
`build_repr_request` (`harness.rs:827-847`) **never captures a real credential value** — it emits at most a literal `("Authorization","REDACTED")` marker (gated on `state_for != "unauthenticated"`); the actual Bearer/Basic/API-key/cookie bytes never enter `ReproducibleRequest`. `ReproducibleRequest::build`/`from_redacted` additionally scrubs `SENSITIVE_HEADERS` (authorization/cookie/x-api-key/x-auth-token/proxy-authorization/www-authenticate, `findings.rs:37-62`). New-finding evidence strings interpolate only labels/ids/scores/counts/bools — no response bodies (`idor.rs:832,959,1058`); `payload` is empty for authz findings. `Finding` carries no response headers (the `set-cookie` in `HarnessResult.headers` is internal-only, never in output). SARIF `props` = severity/confidence/cwe only; message = evidence; `uri`=candidate URL (`sarif.rs:80-101`). Coverage rows serialize exactly `{relation,status,note}` with **static author-controlled notes** (`idor.rs:200-251`, `relation.rs:210-217`). `upload_egress.rs:236-239` also asserts no multipart boundary token leaks.

### 5. Persist-at-rest — **PASS**
The `Checkpoint` (`persist.rs:60-75`) stores `schema_version`, `config_hash` (a non-reversible `DefaultHasher` u64 over SCHEMA_VERSION+seed+revision_id, `:225-231`), `frontier`, `evo_seen` (normalized URL keys), `control_states: Vec<ControlState>`, and `evo` — **no Identity, Auth, cookies, tokens, or headers**. `ControlState` (`state.rs:50-69`) holds only `state_id`, `target_revision`(hex), `route_class`(URL template), `structure_signature`(content-stripped interaction keys), `client_class`(u8), `workflow_phase`(always `None`), `confidence`(f64). `TargetRevision` (`revision.rs:34-52`) holds asset paths (bodies never hashed), a schema-fingerprint digest, and seed-only build headers — `extract_build_headers` **excludes Set-Cookie/sensitive headers** (proven by `revision.rs:437`). `ActorStateOverlay` is **not** in the checkpoint (see INFO-1). serde is `#[cfg_attr(feature="persist",…)]`-gated (default build links no serde impls for these types). Black-box discipline holds — states are derived from observed responses, no target instrumentation. SCHEMA_VERSION 1→2 auto-invalidates old checkpoints two ways (load-time check + config_hash fold); fail-open on mismatch.

### 6. No new dependency / attack surface — **PASS**
`Cargo.toml`/`Cargo.lock` last changed at phase 23 (`git log`); **zero dependency churn in phases 27–32**. `cargo tree -e no-dev`: **no `*-sys` crate**, no native-tls/hyper-tls/aws-lc-sys/openssl-sys. `openssl-probe v0.2.1` is present but is a **pure-Rust CA-path prober** pulled by `rustls-native-certs → rustls-platform-verifier → reqwest` — no C linkage, and the `banned_dep_gate` explicitly allowlists it (`banned_dep_gate.rs:60`: "openssl-probe is NOT -sys → allowed"). `build07_default_graph_carries_no_banned_dependency_class` = green (ran independently). Ring crypto installed process-wide (`main.rs:100-101`); no OpenSSL/aws-lc-rs.

## Overall verdict: **PASS** (`passed`)

No Critical/High/Medium/Low findings. All six v5 security invariants hold under code review and were corroborated by independent execution of the targeted security tests. Three Info-level observations recorded; INFO-1 is a tracked latent-hardening note (inert in v5), not a blocking gap.

### Honesty statement — proven vs assumed
- **PROVEN (code-read + test-executed here):** identity isolation for all 5 new identities (sec06 3/3), send-monopoly incl. fireable review03 under `--features test-bypass` (7/7 + deliberate fail), banned-dep class gate (3/3), redaction-by-construction, persist checkpoint contents.
- **ASSUMED (not re-run here, prior-verified):** the full 341-default / 352-persist suite green (context; not re-executed end-to-end). The musl **static-link + `ldd` + reproducible-binary** leg is **CI-ONLY** (the x86_64-linux-musl toolchain is absent locally; `banned_dep_gate.rs:13-14`) — the dependency-CLASS gate itself was run and passed.
- **TOOL LIMITATION:** SMTC taint/spec analysis reports **0 sinks on Rust** (`send-monopoly` + `sec02` specs vacuously 0-finding); it is advisory only. The enforcing gates are the fireable source-scan tests, which were executed and proven non-vacuous.

## Records

```yaml
decision:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: decision/phase-32-security-review-v5
  subject_ref: .planning/phases/32/SECURITY-REVIEW-v5.md
  statement: "Independently audit the six v5.0 security invariants against actual source at commit 8033898 (src/ byte-identical to HEAD) and issue a security_review verdict, routing findings up without modifying src/ or STATE.md."
  author: security-engineer
  status: locked
  dependency_scope: local_only
  chosen: "Verdict PASS. Identity isolation — all 5 new identities (trialB/ctrlB2/trialLow/ctrlLow2/revoked) route through build_scan_identity -> AuthScope::new(seed) + OriginScopedJar + AuthContext; sec06_isolation proves no cross-origin credential/cookie leak (3/3, ran here). Send-monopoly — idor.rs cross-tenant/BFLA/lifecycle reads all funnel through Harness::replay_as_metered (identical 5-gate chain); review03 recursive scan covers idor.rs and is FIREABLE under --features test-bypass (proven by deliberate fail on _bypass_direct_send at harness.rs:937-938). Honesty contract — High/Firm gated on matched control (ctrlB2/ctrlLow2/revocation-took-effect) + fired witness; BFLA role-witness scoped ONLY to trialLow's own denials; no fabricated POLICY_VIOLATION (kind absent); control-absent caps Medium/Tentative. Redaction — build_repr_request never captures real credentials (REDACTED marker only) + SENSITIVE_HEADERS scrub; findings/coverage/SARIF carry no bodies/creds. Persist-at-rest — Checkpoint stores no Identity/Auth/cookies; ControlState/TargetRevision hold only fingerprints/templates/build-headers (Set-Cookie excluded); ActorStateOverlay not persisted. No new attack surface — zero dep churn since phase 23, no *-sys, openssl-probe is pure-Rust (allowlisted). SMTC advisory-only (Rust-sink=0). 3 Info observations; INFO-1 tracked latent-hardening (observation_evidence future body-carrier, inert in v5)."
  why: "All six invariants hold under direct code review and were corroborated by independent execution of the targeted security tests (sec06 3/3, sec_regression/review03 7/7 + fireable fail, banned_dep_gate 3/3). No Critical/High/Medium/Low finding exists, so a security_review verdict of pass is warranted; the only observations are Info-level and INFO-1 is inert in v5, hence non-blocking."
  rejected_alternatives:
    - alternative: "Trust the SMTC send-monopoly / sec02 specs as the enforcement proof"
      reason: "Both report 0 findings but the Rust taint engine resolves 0 sinks (find_sinks empty), making the specs structurally vacuous; the load-bearing gate is the fireable cargo source-scan (review03), which was executed and proven non-vacuous."
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: gate_result/phase-32-security-review-v5
  kind: security_review
  gates_subject: .planning/phases/32/
  evaluator: security-engineer
  verdict: pass
  status: accepted
  summary: "v5.0 independent security review: all 6 invariants PASS (isolation, send-monopoly, honesty-contract, redaction, persist-at-rest, no-new-attack-surface). No High/Critical. 3 Info notes (INFO-1 tracked latent hardening). sec06 3/3, review03 7/7 + fireable under test-bypass, banned_dep_gate 3/3 (ran). SMTC advisory-only (Rust-sink=0); musl/ldd CI-only."
```
