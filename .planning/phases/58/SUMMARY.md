---
author: architect
responsible: architect
phase: 58
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/58/CONTEXT.md
  - .planning/phases/58/PLAN.md
---

# Phase 58 — SUMMARY (Mass-assignment)

## What shipped
Real mass-assignment oracle replacing the LAST reserved detector (MASSASGN-01, CWE-915) — all six v9
families now ship real oracles.

- **`src/detect/authvuln/mass_assignment.rs` (`MassAssignmentDetector`):**
  - **Candidates:** mutating JSON `surface.rest_operations` (concrete paths only) × `PROTECTED_FIELDS`
    (role/isAdmin/is_admin/admin/owner_id/user_id/price/account_balance) → `Locus::JsonBody{base:"{}",
    path:[field]}`.
  - **The write** rides `harness.inject` (JsonBody → the **method-gated** `inject_json` path, [RT:locus],
    NEVER the read variant) with a **unique canary** value. Intrinsically destructive ⇒ method-gated:
    without `--allow-destructive` ⇒ `MethodDenied` ⇒ **PolicyBlocked** (honest).
  - **Effect witness (the FP-killer):** after an accepted write, `harness.observe` reads the resource
    back (same URL for PUT/PATCH; `Location` for POST). Canary **persisted** ⇒ **Firm/High** (effective —
    a real enforcement witness, [RT:sev]). Canary echoed in the write response but NOT persisted ⇒
    **Degraded** (reflection-only — kills the classic FP). Field dropped ⇒ no fire.
  - **SEC-02:** the unique canary is not a secret; no credential material involved.
- **Wiring:** `mass-assignment` removed from `reserved` — **the reserved list is now empty** (all six
  families implemented; the `ReservedAuthvulnDetector` honesty pattern is kept for future v9.x families).
  Registered in main.rs.

## Honesty note
P58 ships the **persistence-readback** enforcement witness (an attacker-set protected field that STICKS
is the vuln). The v5 userC-triad multi-identity privilege-effect witness is the stronger form (available
via relational identities); a single-identity persistence readback satisfies [RT:sev]'s "no High without
an enforcement witness" and is what's shipped.

## Gates (all green; control fires)
- **FP negative control:** an endpoint that ignores unknown fields MUST NOT fire ✓ (NotObserved); the
  unique canary means an echoing-but-not-persisting endpoint is only Degraded, never Firm.
- **Destructive gate:** without `--allow-destructive` the write is PolicyBlocked (test-asserted).
- **Send-monopoly:** mass_assignment.rs has zero direct HTTP tokens (harness inject/observe only);
  `review03` green + fires under `--features test-bypass`.
- **Byte-unchanged default:** authvuln-gated; default 357/0; nm cfg-coverage 2/2; banned-dep 8/8.

## Test evidence
- `tests/authvuln_massassign.rs` (net-free STATEFUL fixtures): 5/5 — persisted⇒Firm/High/915,
  reflection-only⇒Degraded, ignoring-endpoint⇒no-fire, gate-off⇒PolicyBlocked, no-surface⇒Unavailable.
- `--features authvuln` suite: **487 passed / 0 failed**. Default `cargo test`: **357/0** (byte-unchanged).
