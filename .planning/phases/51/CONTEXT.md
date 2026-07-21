---
author: architect
responsible: architect
phase: 51
milestone: v8.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/50/SUMMARY.md
  - .planning/research/v8/FAMILIES.md
  - .planning/research/v8/PITFALLS.md
---

# Phase 51 — CONTEXT (OOB XXE + RFI)

## Phase contract
The remaining two OOB families, additive over the P49/P50 `OobDetector` spine: an
`OobDetector::xxe()` (`kind:"xxe-oob"`, CWE-611) that injects a read-safe external/parameter-entity
payload as a raw XML body and correlates the collaborator fetch, and an `OobDetector::rfi()`
(`kind:"rfi"`, CWE-98) that injects a minted remote-include URL into include-/template-prone
parameters and correlates the fetch. Both confirm via the deferred collaborator drain (P46);
confidence set AT CORRELATION time (`ByProtocol`: HTTP⇒Firm, DNS-only⇒Tentative).

## Locked constraints / SCs (ROADMAP)
1. XXE injects `<!ENTITY … SYSTEM 'http://token.oast'>` into XML-accepting loci and correlates the hit;
   file-exfil / error-based / in-band XXE OUT of scope. `kind:"xxe-oob"`, CWE-611.
2. RFI injects a minted remote include (`http://token.oast/…`) into include/template/path params and
   correlates — distinct from v7 LFI (TRAV, in-band). Webshell/RCE out of scope. `kind:"rfi"`, CWE-98.
3. Firing negative controls: an XML endpoint that ignores DOCTYPE, and a param that reflects but never
   includes, MUST NOT fire.
4. If `Locus::XmlBody` is added it is `#[cfg(oast)]`-gated + default-neutral (cfg-coverage green) and
   the byte-frozen `CandidateExtractor` is untouched.
5. Read-safe + through the harness (send-monopoly green); default binary byte-unchanged; net-free
   deterministic.

## Locked design decision — XXE respects the method gate (no read-classified bypass)
An XXE probe is an XML document sent as a **POST body**, and POST ∈ `DESTRUCTIVE_METHODS`. The one
send chokepoint denies non-idempotent methods without `allow_destructive` (`harness.rs` gate 2). The
v8 research resolved this fork **before** implementation and locked it:
- `research/v8/PITFALLS.md` (HIGH): *"Do NOT add a 'read-classified' bypass for OOB the way
  `inject_json_read` skips gate 2 for GraphQL queries — an OOB payload is not a proven read."*
- `research/v8/FAMILIES.md §6` / `ARCHITECTURE.md`: an XML POST without `allow_destructive` is
  method-gated; treat like the GraphQL-query read carve-out *only if provably side-effect-free — else
  gated*. A POST to an unknown endpoint is not provably side-effect-free.

Therefore: **XXE fires only under `--allow-destructive`; the chokepoint is extended, never bypassed.**
Without it, every XXE send is denied neutrally, nothing is planted, and the family reports honest
non-clean coverage (never `Supported`). RFI uses GET query params → passes the method gate → fires by
default. (Canonical PolicyBlocked vs NotObserved labelling for the method-gated XXE path is P52's
`[RT:M5]` mapping job; P51 asserts only that it never fires clean.)

## Design (derived)
- `OobDetector::xxe(pending, collaborator)` = `new("xxe-oob", 611, High, ByProtocol{Firm,Tentative},
  note, xxe_primitives(), None, xml_body_candidates, …)`. `xxe_primitives` = external general entity +
  OOB parameter entity referencing `http://<host>/`. `xml_body_candidates` synthesizes one
  `Locus::XmlBody{base}` POST candidate per page url + form action.
- `OobDetector::rfi(pending, collaborator)` = `new("rfi", 98, High, ByProtocol{…}, note,
  rfi_primitives(), Some(is_rfi_param), standard_candidates, …)`. `rfi_primitives` = `http://<host>/i`,
  `https://<host>/i`, `//<host>/i`. `is_rfi_param` = case-insensitive substring on include/template
  param names.
- `OobDetector` gains a `candidate_source: fn(&AttackSurface)->Vec<Candidate>` field so the XXE family
  can synthesize XML-body candidates while the URL/param families keep `standard_candidates` — a pure
  additive widening, no new send path.
- `Locus::XmlBody{base}` (`#[cfg(oast)]`) + its `build_request` POST-XML arm live INSIDE `harness.rs`
  (the sanctioned sender), routed through the SAME gate chain + `identity.auth_ctx.send()`.

## Grounded seams
- `src/detect/blind_oob.rs` — the P49/P50 `OobDetector` spine (`new`, `param_filter`, drain `resolve`,
  `ByProtocol`).
- `src/detect/candidate.rs` `Locus` + `key()`; `src/detect/harness.rs::build_request` (XmlBody arm);
  `src/main.rs` oast family registration; `tests/{ssrf,blind_oob}.rs` Mock lifecycle pattern.
- Non-exhaustive `match &candidate.locus` sites needing the cfg-gated XmlBody arm: `xss.rs`,
  `test_detector.rs`, `idor.rs` (×3), `inject/mod.rs`, `tests/detect_integration.rs`.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G51-context
  kind: design_gate
  gates_subject: phase-51
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. XXE+RFI are thin OobDetector families over the P49/P50 spine plus a candidate_source widening + a #[cfg(oast)] Locus::XmlBody arm inside harness.rs. Method-gate fork pre-resolved by ratified v8 research (no read-classified bypass; XXE behind allow_destructive)."
```

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: v8-xxe-method-gate
  subject_ref: phase-51
  author: architect
  statement: "XXE (POST XML body) respects harness gate 2 and requires allow_destructive; NO read-classified bypass is added for OOB families. The one gated send chokepoint is extended (a Locus::XmlBody arm inside harness.rs), never bypassed. RFI (GET params) passes the method gate and fires by default."
  chosen: "XXE respects harness method gate 2 + allow_destructive; extend the one send chokepoint with a Locus::XmlBody arm, never bypass; RFI fires by default."
  why: "Ratified by v8 research (PITFALLS.md HIGH, FAMILIES.md §6, ARCHITECTURE.md); no read-classified bypass for OOB families."
  status: locked
  dependency_scope: cross_role
```
