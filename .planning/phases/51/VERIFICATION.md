---
author: architect
responsible: architect
phase: 51
milestone: v8.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/51/SUMMARY.md
---

# Phase 51 — VERIFICATION (OOB XXE + RFI)

Verdict: **passed** (5/5 SCs). Verified goal-backward against code reality + cargo output, not the SUMMARY prose.

| SC | Evidence |
|----|----------|
| 1 XXE injects external/parameter-entity payload into XML loci; correlates; `kind:"xxe-oob"` CWE-611 | `xxe_fires_on_collaborator_hit` (allow_destructive; XmlBody plant → Mock HTTP hit → finding kind=xxe-oob, cwe=611, Firm, Supported); `xxe_primitives` = external general entity + OOB parameter entity referencing the callback host |
| 2 RFI injects minted remote include into include/template params; correlates; `kind:"rfi"` CWE-98; distinct from v7 LFI | `rfi_fires_on_collaborator_hit` (include param `page` → Firm rfi cwe=98, Supported); `is_rfi_param` scopes to include/template names; `rfi_primitives` are remote-include URLs (no webshell) |
| 3 firing negative controls: XML endpoint ignoring DOCTYPE + reflect-never-include param MUST NOT fire | `xxe_no_interaction_is_not_observed` (planted, empty inbox ⇒ 0 findings + NotObserved); `rfi_ignores_non_include_param` (`id` never planted ⇒ NotObserved) |
| 4 `Locus::XmlBody` is `#[cfg(oast)]`-gated + default-neutral; `CandidateExtractor` untouched | `oast_cfg_coverage` 2/2; default suite 352/0 byte-unchanged; XmlBody synthesis lives in `blind_oob::xml_body_candidates`, not in the frozen `CandidateExtractor` |
| 5 read-safe + through harness (send-monopoly green); default binary byte-unchanged; net-free deterministic | all sends via `harness.inject`; XmlBody arm lives inside `harness.rs`; `oast_send_monopoly` 2/2 + `sec_regression` 8/8; carve-out control **fires** under `test-bypass`; net-free Mock + fixture |

## Locked-decision check (method gate)
`xxe_method_gated_without_allow_destructive`: XXE without `allow_destructive` plants **0** probes
(method gate denies the POST), yields 0 findings, and is never `Supported`. Confirms the one gated
chokepoint was extended, not bypassed — matching the ratified `decision: v8-xxe-method-gate`.

## Test evidence (cargo, local)
- Default: **352 / 0** (unchanged). `--features oast`: **473 / 0** (P50 467 + 6 new).
- `--features oast-interactsh,oast-listener`: **481 / 0**; `--features inject` (v7 regression): **430 / 0**.
- Gates: `oast_cfg_coverage` 2/2, `inject_cfg_coverage` 2/2, `oast_send_monopoly` 2/2, `sec_regression` 8/8;
  send-monopoly carve-out negative control FAILs (fires) under `--features oast,test-bypass`.
- Clippy `--features oast --lib`: only pre-existing v7 `sarif.rs:171` (out of scope).

## Records
```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: G51-verify
  kind: phase_verification
  gates_subject: phase-51
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "5/5 SCs + method-gate control. XXE (xxe-oob/611) fires under allow_destructive, method-gated (no bypass) without it; RFI (rfi/98) fires by default via include-param GET; both ByProtocol at correlation; 3 negative controls green. Default 352/0, oast 473/0, combo 481/0; all cfg-coverage + send-monopoly gates green (carve-out control fires)."
```
