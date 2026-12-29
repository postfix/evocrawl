# Program Design: Secret exposure detection

## Files

| File | Change | Why here |
|---|---|---|
| `Cargo.toml` | add `secretscan` feature | None exists. Gates every change below so the default build is byte-unchanged. |
| `src/secretscan/mod.rs` | **new** | The scanner and its types. A module, not a `detect/` detector: detectors run over a frozen surface after the crawl, and this must run *during* it while bodies are live. |
| `src/secretscan/providers.rs` | **new** | The provider corpus: one `RegexSet` pass plus a distinct structural validator per provider. |
| `src/report.rs` | gated field on `AttackSurface` | Where the crawl's output type lives; matches the `rest_operations` pattern at `:342`. |
| `src/crawl.rs` | widen the capture gate; call the scan | `:1707` is the gate that drops JSON/config/error bodies; `:~1769` is the task where the body is live. |
| `src/detect/mod.rs` | convert surface findings into `Finding`; report unavailability | `run_scan` at `:438` is where `findings: Vec<Finding>` is assembled. |
| `tests/secretscan_*.rs` | **new** | Fixtures and controls. |

## Types & signatures

```rust
// src/secretscan/mod.rs

/// A credential. Serializes verbatim — that is the product decision — but its `Debug` is
/// REDACTED, because a report and a log are different channels with different readers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretValue(String);

impl std::fmt::Debug for SecretValue {          // NOT derived
    // "SecretValue(<redacted, 40 bytes>)" — never the value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind { ExternalBundle, InlineScript, ApiJson, ConfigBody }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub provider: String,          // "github" | "aws" | … | "entropy"
    pub confidence: Confidence,    // reuses detect::findings::Confidence (already Eq)
    pub source_kind: SourceKind,
    pub url: String,
    pub value: SecretValue,
}

pub fn scan_body(body: &str, url: &str, kind: SourceKind) -> Vec<SecretFinding>;
```

```rust
// src/report.rs — on AttackSurface, mirroring rest_operations at :342
#[cfg(feature = "secretscan")]
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub secret_findings: Vec<crate::secretscan::SecretFinding>,
```

```rust
// src/detect/mod.rs
#[cfg(feature = "secretscan")]
fn secret_finding_to_finding(s: &SecretFinding) -> Finding;   // value → Finding.evidence
```

### Why a distinct type, and not `Vec<Finding>` on the surface

Gate 2 left this open. Both options work — `ReproducibleRequest` was measured as fully `Eq`-able
(`String`, `Vec<(String, String)>`, `Option<String>`), so deriving `PartialEq, Eq` on `Finding`
would compile. **A distinct type is still chosen, for a reason that is not about equality:**

`SECRET-08` requires `source_kind` on every finding, and `Finding` has no field for it. Folding it
into `param`, `endpoint`, or `evidence` would encode a real field as a string convention. A distinct
type carries it honestly, keeps the crawl surface independent of detector internals, and touches
**zero** existing detectors. The `Eq` question disappears as a side effect rather than being solved.

### Where the credential goes, and where it must not

- **`Finding.evidence`** — carries the credential verbatim, and reaches SARIF through the existing
  interpolation at `sarif.rs:~92`. Measured: **nothing truncates `evidence`** anywhere in the report
  or SARIF path. The "up to 200 chars" in its doc comment describes what one detector chooses to put
  there (`test_detector.rs:83`), not an enforced cap. So the credential is never cut in half.
- **`Finding.request`** — stays fully redacted. It is shared with every other detector and its
  `SENSITIVE_HEADERS` redaction is an existing guarantee. `secret_finding_to_finding` populates
  `request` with the URL and method only: `body: None`, headers redacted as today.
- **Logs and `Debug` output** — never. `SecretValue`'s hand-written `Debug` is what stops a stray
  `{:?}` or a panic message from spilling a credential into a terminal or a CI log. Carrying the
  value in the *report* was the decision; carrying it into *logs* was not, and they are different
  channels reaching different people.

## Call stack

```
crawl::crawl_once
  └─ fetch → status/content-type gate                          crawl.rs:1707
       ├─ [default]        status.is_success() && (html || js)
       └─ [secretscan]     … || is_json || is_config || !status.is_success()
     └─ MAX_BODY_BYTES rejection                               unchanged, still first
       └─ spawn_blocking(move || …)                            crawl.rs:~1769
            ├─ ladder.run(&rctx)                               unchanged
            └─ secretscan::scan_body(&body, &url, kind)        NEW
                 ├─ providers::firm_matches(body)   → RegexSet → per-provider validator
                 ├─ providers::prefix_matches(body) → Tentative, no validator
                 └─ entropy::candidates(body)       → never Firm
       └─ body dropped at task exit                            unchanged
  └─ surface.secret_findings.extend(found)

detect::run_scan(surface, …)                                   detect/mod.rs:438
  ├─ [secretscan] findings.extend(surface.secret_findings.iter().map(secret_finding_to_finding))
  └─ sarif::to_sarif(f) → format!("… {}", f.evidence)          sarif.rs:~92
```

## Test plan

| Test | Asserts |
|---|---|
| `firm_requires_validator` | a signature match whose structural validator fails is **not** Firm |
| `entropy_is_never_firm` | every entropy-sourced finding has confidence below Firm |
| `scan_finds_planted_credential_per_class` | fixture bodies with one planted credential per supported class each produce a finding |
| `sarif_contains_the_credential` | **the inverted control** — serialize to SARIF and assert the planted credential appears in the message |
| `json_and_ndjson_contain_the_credential` | the same for the other two output formats |
| `request_snapshot_never_contains_the_credential` | `Finding.request` (url, headers, curl, body) contains no credential byte |
| `debug_never_prints_the_credential` | `format!("{:?}", finding)` contains no credential byte |
| `reloaded_surface_scan_reports_unavailable` | a scan over a body-less surface reports Unavailable, never a clean empty result |
| `oversized_body_still_rejected_when_widened` | a >`MAX_BODY_BYTES` non-success/JSON body is rejected before allocation |
| `default_build_surface_json_is_byte_identical` | with the feature off, surface JSON is unchanged |

Every planted credential is **test fixture data** — synthetic, never a real key, and not a product
dependency.

## Invariants & spec dispositions

- **"A credential never enters `Finding.request` or any `Debug` output."** `spec-authoring`
  **not run — not installed in this environment.** Enforced instead by
  `request_snapshot_never_contains_the_credential` and `debug_never_prints_the_credential`, both
  executable in the deterministic suite. Revisit if the skill becomes available.
- **"An unavailable scan never reports clean."** Existing pattern owns the shape — this is the same
  distinction the `SpecOutcome` classifier already draws elsewhere in the suite. New control here.
- **"Default build byte-unchanged."** Existing checks own it — the isolation and banned-dependency
  gates plus the surface-JSON comparison.
- **"Entropy is never Firm."** One-line invariant, pinned by `entropy_is_never_firm`; too small for
  a spec.

## Security model

**Trigger applies** — secrets, untrusted input, and a change to what outputs contain.

**`security-review` is not installed in this environment.** This model is written inline by the
Hand, which makes it **self-review, not independent evidence**. Recorded as a limitation, and the
audit checks below are written so a later independent pass can execute them unchanged.

- **Scope.** `src/secretscan/**`, `src/crawl.rs` capture path, `src/report.rs` surface field,
  `src/detect/mod.rs` conversion, `src/detect/sarif.rs` message.
- **Entry point.** Response bodies fetched from the target — fully attacker-controlled.
- **Assets.** The credentials themselves; the operator's report; the crawler's own availability.

| ID | Property | Mechanism | Severity | Mitigation | Audit check |
|---|---|---|---|---|---|
| S1 | Confidentiality | The report now contains live credentials and travels to artifact stores, code-scanning uploads, tickets | **accepted by decision** | Announcement states it plainly; operator handles the report as the keys | none — this is the intended behaviour, not a defect |
| S2 | Confidentiality | Credential leaks into a channel that was *not* decided — `request` snapshot, logs, panics | high | `request` stays redacted; `SecretValue` has a hand-written redacted `Debug` | `request_snapshot_never_contains_the_credential`, `debug_never_prints_the_credential` |
| S3 | Availability | Widened capture admits large bodies previously dropped → self-OOM | medium | `MAX_BODY_BYTES` stays ahead of allocation; widening is feature-gated | `oversized_body_still_rejected_when_widened` |
| S4 | Integrity | A scan that could not look reports clean | medium | Explicit Unavailable | `reloaded_surface_scan_reports_unavailable` |
| S5 | Integrity | Entropy false positives flood the report, each now carrying a full value | low | Entropy never Firm; confidence tiering surfaces it as weak | `entropy_is_never_firm` |
| S6 | Isolation | Feature changes the default build | medium | `#[cfg]` + `skip_serializing_if` | `default_build_surface_json_is_byte_identical` |

**Accepted risk (S1), owner: project maintainer.** The report becomes a credential store. This is
the product decision of 2026-09-07, taken knowingly; the mitigation is disclosure, not technical.

## Least confident decisions

1. **Widening the capture gate to non-success bodies.** Error pages are the least likely place for a
   real credential and the most likely to be large and numerous. Scanning JSON/config is clearly
   worth it; error bodies may be cost without yield. Gate 4 could scope this to a later slice and
   measure before committing.
2. **`SecretValue` serializing verbatim while its `Debug` redacts.** Deliberate, and the point of the
   type — but a reader who sees the redacted `Debug` may reasonably assume the value is redacted
   everywhere. The type name and doc comment have to carry that, and they may not be enough.
3. **A distinct `SecretFinding` rather than reusing `Finding`.** Costs a conversion function and a
   second shape in the output. Justified by `source_kind`, but if that requirement were dropped the
   simpler option would win.
4. **Entropy detection at all in the first pass.** It is the highest-noise, lowest-confidence class,
   and every one of its findings now carries a full value. Deferring it to a later slice would keep
   the first report clean and let the provider oracle prove itself first.
5. **Writing the security model inline.** Without the review skill this is self-review. If an
   independent pass matters for a feature whose whole purpose is handling credentials, that is an
   argument for stopping until the skill is available.
