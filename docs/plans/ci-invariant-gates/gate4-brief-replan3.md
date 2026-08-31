# Gate 4 re-approval brief — third replan (2026-08-31)

Closes failure `bff59ef2` (slice-4 security) against evidence instead of leaving it permanently
open and disclosed. Adds slice 9 to `04-slices.md`; changes no product file.

The safety check this failure describes was built in slice 7 and is confirmed working, including on
the real build service (CI run 33380983533, `safety invariants` job green on a runner with no
`smtc`). Only the record is wrong: the obligation binding the security audit to this failure was
settled with a carry before `recheck-failure` was sent, orphaning it.

Both shortcuts were tested rather than assumed. `recheck-failure` returns
`INVALID_TRANSITION: review result requires its exact selected obligation`. `recover` settles an
interrupted write via a retained lock token, and the plan directory holds none. This replan is the
remaining supported route.

Gate 3's threat model and mitigation are unchanged and remain approved.
