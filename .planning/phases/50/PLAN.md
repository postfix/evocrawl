---
author: architect
responsible: architect
phase: 50
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/50/CONTEXT.md
---

# Phase 50 — PLAN (SSRF)

- `src/detect/blind_oob.rs`: add `OobDetector::ssrf(pending, collaborator)` = `new("ssrf", 918, High,
  ByProtocol{http:Firm, dns:Tentative}, note, ssrf_primitives(), Some(is_ssrf_param), …)`;
  `ssrf_primitives` = `http://<host>/`, `https://<host>/`, `//<host>/`, `<host>`; `is_ssrf_param` =
  substring match on forgery-prone param tokens (url/dest/callback/webhook/image/…). Out-of-scope
  vectors (metadata/gopher/rebinding) omitted.
- `main.rs`: register `OobDetector::ssrf(...)` under `oast`.
- `tests/ssrf.rs`: HTTP⇒Firm, DNS-only⇒Tentative, non-forgery param not planted, negative control.

## Verification
Confidence-at-correlation (Firm/Tentative), param filter, negative control (Mock); default byte-unchanged;
oast suite green.
