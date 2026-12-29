# Open minor findings at final delivery (2026-12-29)

None is a Blocker or Major. They are listed and not fixed under the fast-mode decision of 2026-12-24.

**From the final review and checks (9)**
- integration-security-544-5: two credentials of one provider at one address share one SARIF fingerprint.
- integration-code-review-v1-1: no test covers a resume after a crawl is killed between two checkpoint writes.
- integration-code-review-v1-2: README and warning point to the earlier report, which a killed run never wrote.
- integration-code-review-v1-3: the note for scripts on error pages says that a limit was reached.
- integration-security-v1-1: three unusual script shapes are not read for custom secrets and give no note.
- integration-security-v1-2: a UTF-16 page with odd or repeated Content-Type headers counts as scanned.
- security-1-1: very long addresses can slow the report of a partial scan (estimated, not measured).
- security-1-2: a dropped custom value joined by `+` can stay in a finding's address on a partial scan.
- In `jstier2_ts` builds, a literal with a malformed escape gives no note.

Also open, text only: the comment at `src/crawl.rs:2543` still states the old memory bound (rest of integration-security-v1-3).

**From the location-entropy phase (10 of 19)**: code-review-523-6, -7, -8, -10, -12, -13 and security-523-6, -7, -9, -10. See `reviews/location-entropy-phase/triage-1.md`. The drift fixes, the README refresh and the design corrections closed the other nine.

**From the body-coverage phase (up to 9)**: see `reviews/body-coverage-phase/triage-2.md`. They were not checked again.

**Defects in other features**: eight entries in `tasks/readme-refresh/terminal.md`, "Open". The stored-XSS one is confirmed in the code; none was reproduced in a run. To be confirmed and fixed in separate work.
