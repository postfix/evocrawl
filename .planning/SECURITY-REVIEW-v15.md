---
author: security-engineer
responsible: security-engineer
milestone: v15.0
phase: milestone-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/84..90/SUMMARY.md
  - .planning/SECURITY-REVIEW-v14.md
---

# Security Review: EvoCrawl v15.0 — Runtime evolutionary active-discovery + SOAP/AsyncAPI/gRPC-Web parity

**Verdict: PASSED** — no Critical/High/Medium findings. 3 Informational (RoE residue of the intended
gated destructive capability; redaction-by-construction; CI-only musl-link leg + carried token-literal
static-guard note), all non-blocking. Reviewed at HEAD `944406d`.

> **Provenance note.** This review was performed by an **independent security-engineer subagent
> (`SecurityReviewV15`)** that did NOT build v15.0, against the real code + a fresh security test
> battery reproduced at HEAD `944406d` — an actual second-pair-of-eyes pass. Grading is at **HIGH
> confidence (cargo-verified)**: every load-bearing claim rests on source I read plus test/gate/sha
> evidence I reproduced, cited inline. `cargo` is authoritative; no claim rests on the phase SUMMARYs.

## Scope

v15.0 (phases 84–90) makes v13's **dormant** evolutionary active-discovery loop REAL at runtime and
brings SOAP / AsyncAPI / gRPC-Web to honest discovery parity — all behind the **off-by-default
`discover` feature**. The default binary is byte-unchanged (keystone sha `a7753795…`, verified below).
Reviewed surface:

- **Two NEW metered send doors** (`src/detect/harness.rs`): `inject_proto_metered@628` (SOAP) and
  `ws_send_metered@702` (AsyncAPI ws) — the reserved-budget siblings of `inject_proto` / `ws_send`.
- **Runtime realization path**: `src/evo/default_executor.rs@630` → `src/evo/discover.rs`
  `realize_invoke_metered@484` → each adapter's `execute_for_discovery` → a metered door; the crawl
  coordinator dispatch (`src/crawl.rs` `run_esm` + registry/budget wiring).
- **Untrusted wire-format parsing** (v15 discovery path): SOAP XML (`src/protocol/soap.rs`, quick-xml),
  gRPC-Web frame framing (`src/protocol/grpcweb.rs`, hand-rolled), AsyncAPI docs
  (`src/protocol/asyncapi.rs`, serde_json → serde_norway).
- **Destructive-gating + never-Confirmed honesty**; **credential/PII hygiene** in discovered-op output
  + `EffectLink`; **per-request gate denial**; **banned-dep / static-binary integrity**
  (`scripts/banned-dep-gate.sh`, Cargo.lock).

## Methodology & grounding tier

Read the discipline (`skill://anvil-security-review`, noninterference/taint lens), the v14 baseline,
SEC-17 (`REQUIREMENTS.md:321-329`), the P90 success criteria (`ROADMAP.md:186-208`), and the relevant
source. Enumerated the v15 trust boundaries (two NEW egress doors; the runtime realize dispatch that
BLOCKER B1 required to route through the metered door; three NEW untrusted-wire parsers over
target-supplied bodies; a response-body → normalize/correlate → serialized-output flow) and traced each
source→sink for a missing sanitizer or an unmetered/ungated bypass. **Grounding tier: HIGH
(cargo-verified)** — reproduced the load-bearing evidence at HEAD `944406d`: the `discover` suite, the
send-monopoly + door-body firing controls under `discover,test-bypass`, the banned-dep gate + its
firing controls, the empty Cargo.lock diff, and the keystone sha. SMTC was not required (source + cargo
are the authoritative tier here); no claim is grep-only.

## Findings

**No Critical, High, or Medium findings.** The `discover` feature makes the discovery loop run at
runtime through the SAME single gated chokepoint, with two doors that add no egress, spend only the
reserved partition, parse hostile input panic-free, gate destructive sends honestly, and never leak
captured values. Zero new crates land; the default binary is byte-unchanged.

### Security invariants — all upheld (evidence at HEAD 944406d)

1. **Send monopoly / two doors EXTEND the one chokepoint (SEC-17 a/b, ENGINE-02) — UPHELD.** Both new
   doors issue no HTTP directly. `inject_proto_metered` (`harness.rs:628-655`) builds the IDENTICAL
   `Locus::ProtoBody` candidate (same `allowlist_proto_headers`, same content-type) and delegates to
   `inject_as_gated(…, enforce_method_gate=true, Some(enum_budget))` — the SAME
   scope(1)→method(2)→destructive-URL(3)→budget(4)→rate(5)→build(6)→send(7) chain
   (`harness.rs:429-473`) every door uses. `ws_send_metered` (`harness.rs:702-717`) delegates to the
   private `ws_send_gated(…, Some(enum_budget))` (`harness.rs:734-819`) — the SAME hand-rolled WS gate
   chain the unmetered `ws_send` uses; `metered` toggles ONLY gate 4's budget source. Neither body
   contains any `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token beyond the delegated chain
   — the sole such token in each is the `#[cfg(feature="test-bypass")]` `reqwest::Client::new()`
   negative control. **Reproduced:** under `--features discover,test-bypass` the two door-body scans
   (`inject_proto_metered_body_no_direct_egress`, `ws_send_metered_body_no_direct_egress`) FIRE (observed
   FAIL on the injected controls), proving they are not vacuous; clean without bypass.

2. **Runtime realize routes through the metered door only (SEC-17 a, DISCOVER-08 / BLOCKER B1) —
   UPHELD.** The runtime executor `DefaultExecutor` realizes every `Action::Invoke` gene through
   `super::discover::realize_invoke_metered` (`default_executor.rs:630`), which calls
   `adapter.execute_for_discovery(msg, harness, budget.as_enum_budget())` (`discover.rs:512-514`) → the
   per-family metered door (soap→`inject_proto_metered`, asyncapi→`ws_send_metered`/`inject_proto_metered`,
   graphql→`inject_json_read_metered`, openapi→`replay_as_metered`). The unmetered `realize_invoke`
   (`execute` ⇒ `replay_as` ⇒ shared detect budget) is retained ONLY as the P74 library helper with
   **zero runtime callers** (verified: only caller of `realize_invoke` is its own doc/tests; the crawl
   coordinator's inline op-seeding calls `adapter.discover(...)` — a PURE recovery, no I/O,
   `crawl.rs:636-639`). **Reproduced:** the recursive send-monopoly scans
   `evo_send_monopoly_no_direct_reqwest_in_evo` (covers `src/evo/**` incl. `discover.rs`) and
   `protocol_send_monopoly_no_direct_reqwest_in_protocol` (covers all six adapters) FIRE under
   `test-bypass` (catching `discover.rs:1466`, `execute.rs:298`, and all six adapter
   `_bypass_direct_send`), and `review03_send_monopoly…in_detect` FIRES catching `harness.rs:1766`;
   clean without bypass.

3. **Reserved-budget partition — no detect-budget starvation (SEC-17, RT-13 / locked-constraint #7) —
   UPHELD.** Both doors thread the RESERVED `EnumBudget` partition into gate 4 as `metered`
   (`harness.rs:454-457` for proto; `:774-777` for ws), so a realized discovery probe can NEVER
   decrement the shared `ScanConfig::budget` the XSS/IDOR/BOLA oracles spend. The coordinator builds ONE
   scan-scoped `DiscoveryBudget` (`crawl.rs:1123`) whose `Arc<AtomicUsize>` is CLONED (not re-created)
   into every per-page executor (`crawl.rs:614`), so probe volume is bounded ACROSS the concurrent
   `JoinSet` (red-team M5). **Reproduced:** `discovery_probe_gate_denies_out_of_scope_and_blocklisted`
   asserts `eb.remaining()==5` after each denied probe (gate 1/3 precede gate 4 — no spend on denial).

4. **Untrusted-wire parsing — panic-free / DoS-bounded (SEC-17, SEC-11 / CWE-611/776/400) — UPHELD.**
   - **SOAP XML** is XXE-safe by construction: `quick-xml` is a non-validating pull parser that never
     resolves external/general entities or DTDs — a `<!ENTITY … SYSTEM "file:///…">` arrives as an
     inert `Event::DocType`, a `&xxe;` as an unexpanded `Event::GeneralRef`, both ignored
     (`soap.rs:139-141`); malformed XML is `Err(_) => break` (`soap.rs:142-143`), never a panic; parsing
     is bounded (`MAX_WSDL_ELEMENTS`) and the fetched body is capped (`MAX_INJECTION_BODY_BYTES`, 10 MiB
     — verified by `f09_01_*` content-length + actual-bytes guard tests, PASS).
   - **gRPC-Web framing** (`parse_frames`, `grpcweb.rs:87-108`) is fully bounds-checked and panic-free:
     the loop guards header room (`i + 5 <= raw.len()`), computes `end` via `start.checked_add(len)`
     (overflow ⇒ `truncated=true`, bail), and rejects a declared length past the buffer
     (`end > raw.len()` ⇒ bail) before any slice — so a hostile 4 GiB length claim cannot slice OOB or
     over-allocate (per-frame `to_vec()` is bounded by the actual, capped buffer). `-text` is forced;
     a non-base64 body ⇒ `Degraded`, never parsed as a frame (`normalize_response:149-156`).
   - **AsyncAPI docs** parse JSON via `serde_json` then fall back to `serde_norway` (NEVER
     `serde_yaml`/`serde_yml`); a parse error returns the empty vec (`asyncapi.rs:74-79`) — no panic —
     and the body is the same 10 MiB-capped fetch. (A YAML-alias-bomb DoS is theoretical, bounded by the
     10 MiB cap, and pre-existing v10 `import` behavior — not new v15 surface; see Info-03.)

5. **Destructive-gating + never-Confirmed honesty (SEC-04, DISCOVER-11 / ASYNCAPI-04 / GRPCWEB-04) —
   UPHELD.** A SOAP POST and an AsyncAPI-http POST are `Mutating` ⇒ gate 2 (`inject_as_gated:437-444`,
   `enforce_method_gate=true`) returns `MethodDenied` (`PolicyBlocked`) without `--allow-destructive`,
   so `execute_for_discovery` returns the empty vec — a NEUTRAL, no-send realization, never a false
   clean (`soap.rs:1043-1044`; `asyncapi.rs:518-521`). An AsyncAPI **ws-publish** is
   structurally never-Confirmed: `classify_probe` WS ⇒ `Mutating` ⇒ `discover_active` PolicyBlocks it,
   and even under `--allow-destructive` a fire-and-forget publish has NO same-socket echo ⇒
   `reachability_verdict = Unconfirmed` (BLOCKER F2). **gRPC-Web is observe-only Degraded**: the adapter
   ships NO `synthesize`/`execute`/`execute_for_discovery` override (`grpcweb.rs:330-334`), so the
   default `synthesize` returns `None` (`mod.rs:329-331`) and the op-loop's `adapter.synthesize(…)?`
   short-circuits — building/sending NOTHING; `correlate` is explicitly empty (no protobuf field-guess);
   reachability derives ONLY from `normalize` of incidentally observed frames. `import` is honestly
   `Degraded`, `mutate` `PolicyBlocked` (`grpcweb.rs:259-288`).

6. **Credential / PII hygiene (SEC-17 c, SEC-16) — UPHELD (by construction).** No captured
   secret/cookie/token reaches any discovered-op output or `EffectLink`: the `normalize`/`correlate`
   overrides emit ONLY structural metadata — op-id/endpoint/provenance/evidence-status (SOAP op-name
   from the XML element localname; gRPC-Web from the path; AsyncAPI channel/endpoint) — never a
   response-body VALUE. `asyncapi_correlate` (`asyncapi.rs:622-650`) uses the matched value ONLY as the
   producer→consumer correlation CONDITION (`v == value`, l.632); the emitted `EffectLink.identifier` is
   the field NAME (`field.clone()`, l.636), the producer/consumer the endpoints — the value is never
   serialized. **Reproduced:** `discovered_output_and_effectlink_redact_captured_secrets` asserts a
   planted server secret + discriminator token survive into NONE of JSON/NDJSON/SARIF over a
   discovered-op + `EffectLink` surface, with a firing control (a leaky op IS caught) proving the check
   is non-vacuous.

7. **Per-request gate denial (SEC-17 d, SEC-01/03/04) — UPHELD.** Every discovery probe passes the
   per-request gate: an out-of-scope URL is denied at gate 1 (`OutOfScope`) on BOTH doors, and a
   destructive-blocklisted URL at gate 3 (`DestructiveUrl`), each with NO reserved-budget spend (gate
   1/3 precede gate 4). WS scope is origin-checked via scheme-mapping (ws→http/wss→https,
   `harness.rs:750-759`); cross-origin WS carries no seed creds (`decorate_for_upgrade`,
   origin-scoped jar). **Reproduced:** `discovery_probe_gate_denies_out_of_scope_and_blocklisted` PASS
   (both doors, both denial classes, budget untouched).

8. **Supply chain / byte-unchanged default (SEC-17, BUILD-29) — UPHELD.** The `discover` graph is
   banned-dep-class-clean (no C/OpenSSL/native-tls/`aws-lc*`/`*-sys`/`h2`/protobuf-class /
   serde_yaml/serde_yml/libxml) and the **positive membership** gate confirms it adds EXACTLY
   `{quick-xml, serde_norway, unsafe-libyaml-norway}` over the v13 trio — no silent 4th crate.
   **Reproduced:** `git diff 9f8f248 -- Cargo.lock` is EMPTY (zero new crates); `banned-dep-gate.sh`
   PASS on all graphs incl. the extended `discover` block; the synthetic controls FIRE
   (`h2`/`tonic`/`prost-build`; `aws-lc-sys`/`foo-sys`/`native-tls`); default keystone
   `cargo tree -e no-dev` sha256 == full `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
   (byte-unchanged vs v10–v14). The musl static-PIE link + ldd + reproducible-hash leg is CI-only here
   (musl toolchain absent locally, correctly SKIPPED not faked — see Info-03).

### Test evidence summary (reproduced at HEAD 944406d)

- `cargo test --features discover` → **615 passed / 0 failed** (whole suite; incl. sec_regression 13,
  the SOAP/gRPC-Web/AsyncAPI normalize/correlate/synthesize + framing units).
- `cargo test --features discover --test sec_regression` → **13/0** (incl. SEC-17 c redaction, d
  gate-denial, f09_01 body-cap guards, and the send-monopoly/door-body scans clean without bypass).
- `cargo test --features discover,test-bypass --test sec_regression` → the 5 send-monopoly + door-body
  scans FIRE as designed (6 failed / 6 passed): `inject_proto_metered_body`, `ws_send_metered_body`,
  `race_burst_body`, and the recursive `evo`/`protocol`/`detect` scans (catching `discover.rs:1466`,
  all six adapter `_bypass_direct_send`, `harness.rs:1766`) — proving none is vacuous.
- `scripts/banned-dep-gate.sh` → PASS; discover graph clean + positive membership; both synthetic
  firing controls fire; musl leg CI-only (SKIPPED, not faked).
- `git diff 9f8f248 -- Cargo.lock` → EMPTY; `cargo tree -e no-dev | sha256sum` → `a7753795…` MATCH.

### Info-01 (RoE residue, non-blocking) — realized SOAP/AsyncAPI-http POSTs mutate target state

A SOAP or AsyncAPI-http realization under `--allow-destructive` issues a real state-changing POST — the
residue on the target is genuine and operator-owned. This is correctly gated (PolicyBlocked without
`--allow-destructive`, invariant 5), reserved-budget-bounded (invariant 3), and the ws-publish leg is
structurally never-Confirmed. Non-security-regression; operators must be aware realized discovery is not
read-safe when `--allow-destructive` is set. Disposition: **accepted / documented** — the intended,
gated capability, not a defect (mirrors v14 Info-01).

### Info-02 (redaction-by-construction, non-blocking) — hygiene rests on emit-structural-metadata-only

The credential/PII guarantee (invariant 6) is enforced BY CONSTRUCTION: the family `normalize`/
`correlate` overrides never copy a response-body value into evidence/`EffectLink` (verified by reading
`soap_normalize`, `grpcweb_normalize`/`grpcweb_correlate`, `asyncapi_correlate`). The SEC-17c test
asserts this at the serialization boundary with a firing control, but its "clean" op-set is
test-constructed rather than produced by running `normalize` end-to-end over a secret-bearing live
response. The source read confirms the design holds today; a future author adding a body-value into any
adapter's evidence would not be caught by this test. Disposition: **accepted** — design verified at
HEAD, non-blocking; an end-to-end normalize-over-secret-response assertion would harden it.

### Info-03 (CI-only musl leg + carried token-literal static guards, non-blocking / tech-debt)

Two items, both pre-existing and non-blocking: (a) the musl static-PIE link + `ldd => not a dynamic
executable` + reproducible-artifact checks are CI-only in this environment (the x86_64-linux-musl
toolchain is absent locally; the gate correctly SKIPS rather than ldd-ing a stale binary) — the
static-binary integrity claim for v15 rests on CI, not this local review; (b) the send-monopoly +
door-body scans are token-literal greps and `harness.rs` is scan-exempt, so a hypothetical NEW egress
helper introduced INSIDE `harness.rs` and called by name from a door would evade both scans (v14
Info-02, unchanged; risk confined to the already-trusted sender). Also (info): a serde_norway YAML-alias
DoS on a hostile AsyncAPI `import` doc is theoretical and bounded by the 10 MiB body cap — pre-existing
v10 surface, not new to v15. Disposition: **accepted / tracked** — non-blocking; the musl leg is a
CI-verified deferral, the static-guard gap a pre-existing grep-guard property a future SMTC dataflow
assertion over `harness.rs` egress helpers would close.

## Verdict

**PASSED.** v15.0 turns the dormant discovery loop on at runtime and reaches SOAP/AsyncAPI/gRPC-Web
parity without opening any new attack surface that bypasses the shipped safety spine. The two new
metered doors are thin reserved-budget siblings that delegate 100% of egress to the one
`inject_as_gated` / `ws_send_gated` chokepoint (no new send-class, no new client); the runtime realize
path routes exclusively through the metered door (BLOCKER B1 fixed — the unmetered `realize_invoke` has
zero runtime callers); the reserved partition cannot starve detection; the three new untrusted-wire
parsers are XXE-safe / bounds-checked / panic-free and DoS-bounded by the 10 MiB cap; destructive sends
are PolicyBlocked without `--allow-destructive`, ws-publish is structurally never-Confirmed, and
gRPC-Web is observe-only (no proto body built or sent); no captured value reaches any discovered-op
output or `EffectLink`; every probe passes the per-request scope/destructive gate with no
budget spend on denial; zero new crates land and the default binary is byte-unchanged (sha
`a7753795…`). Three Informational items (RoE residue of the intended gated capability;
redaction-by-construction; CI-only musl leg + carried token-literal static-guard note) are accepted and
non-blocking. Safe to ship.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v15
  kind: security_review
  gates_subject: milestone-v15.0
  evaluator: security-engineer
  verdict: pass
  status: accepted
  method:
    - independent security-engineer subagent review at HEAD 944406d (did not build the feature)
    - fresh security test battery (discover suite 615/0, send-monopoly + door-body firing controls under discover,test-bypass, banned-dep gate + firing controls, empty Cargo.lock diff, keystone sha)
  evidence_refs:
    - E-SEC-v15-monopoly
    - E-SEC-v15-supplychain
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo test
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v15-monopoly
  subject_ref: G-SEC-v15
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/sec_regression.rs
      - src/detect/harness.rs
      - src/evo/discover.rs
      - src/protocol/soap.rs
      - src/protocol/asyncapi.rs
      - src/protocol/grpcweb.rs
    rationale: "discover 615/0; under discover,test-bypass the two door-body scans (inject_proto_metered_body / ws_send_metered_body) + the recursive evo/protocol/detect send-monopoly scans FIRE (catching discover.rs:1466 + all 6 adapter _bypass_direct_send + harness.rs:1766); SEC-17c redaction + SEC-17d gate-denial (both doors, both denial classes, no budget spend) PASS; f09_01 body-cap guards PASS; realize routes only through realize_invoke_metered (unmetered realize_invoke has zero runtime callers)"
  freshness:
    status: fresh
    checked_against: HEAD 944406d
  supports:
    - G-SEC-v15
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: scripts/banned-dep-gate.sh + cargo tree + git diff
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v15-supplychain
  subject_ref: G-SEC-v15
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - scripts/banned-dep-gate.sh
      - Cargo.lock
    rationale: "discover graph banned-class-clean (no aws-lc/*-sys/h2/protobuf/serde_yaml/serde_yml/libxml); positive membership = EXACTLY {quick-xml, serde_norway, unsafe-libyaml-norway} over v13 trio (no silent 4th); synthetic controls FIRE (h2/tonic/prost-build; aws-lc-sys/foo-sys/native-tls); git diff 9f8f248 -- Cargo.lock EMPTY (zero new crates); cargo tree -e no-dev sha256 == a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (byte-unchanged); musl static-PIE leg CI-only (SKIPPED locally, not faked)"
  freshness:
    status: fresh
    checked_against: HEAD 944406d
  supports:
    - G-SEC-v15
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v15-01
  subject_ref: src/protocol
  finder: security-engineer
  kind: other
  severity: informational
  statement: "realized SOAP / AsyncAPI-http POST discovery probes under --allow-destructive issue real state-changing requests (genuine operator-owned target residue); correctly PolicyBlocked without --allow-destructive and reserved-budget-bounded, ws-publish structurally never-Confirmed — intended gated capability, not a defect"
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v15-02
  subject_ref: src/protocol
  finder: security-engineer
  kind: other
  severity: informational
  statement: "credential/PII hygiene is enforced by construction (normalize/correlate emit only structural metadata — op-id/endpoint/field-NAME/provenance, never a response-body value; asyncapi_correlate emits identifier=field NAME, the matched value drives correlation only); verified by source read at HEAD, the SEC-17c serialization-boundary test uses a test-constructed clean set + firing control — an end-to-end normalize-over-secret-response assertion would harden it"
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v15-03
  subject_ref: scripts/banned-dep-gate.sh
  finder: security-engineer
  kind: other
  severity: informational
  statement: "musl static-PIE link + ldd + reproducible-hash leg is CI-only locally (toolchain absent; gate SKIPS rather than faking — v15 static-binary integrity rests on CI); carried v14 note: token-literal send-monopoly/door-body greps + scan-exempt harness.rs mean a hypothetical NEW egress helper inside harness.rs called from a door would evade both scans (risk confined to the trusted sender); serde_norway YAML-alias DoS is theoretical, bounded by the 10 MiB body cap, pre-existing v10 import surface"
  disposition: accepted
```
