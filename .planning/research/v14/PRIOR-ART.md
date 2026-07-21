# v14.0 PRIOR-ART — Black-box Race / TOCTOU detection over HTTP/1.1

Scope: source-verified prior art on detecting concurrent-request race / TOCTOU
business-logic vulnerabilities **black-box, over HTTP/1.1 only**. The modern SOTA
(HTTP/2 single-packet attack) is **out of scope by construction** — EvoCrawl's
reqwest is built without HTTP/2 and the banned-dep class forbids `h2`. This file
documents what the HTTP/1.1 fallback can and cannot do, so requirements/roadmap
can set honest coverage statuses.

> Research note: this is external-knowledge prior art. No EvoCrawl source was read
> for this file. Project-fit claims (single chokepoint, feature-gating, etc.) are
> the architect's to synthesize, not asserted here.

---

## 0. TL;DR (load-bearing)

1. **Last-byte synchronization is the HTTP/1.1 race primitive.** Open N parallel
   TCP connections, send all of each request except the final byte, then release
   the withheld final byte on every connection "simultaneously." Servers only begin
   processing once they consider a request complete, so the withheld byte is the
   trigger. (PortSwigger Web Security Academy; Kettle 2023 whitepaper.)
2. **Accuracy ceiling (the headline number).** Kettle's own Melbourne→Dublin
   benchmark: last-byte sync lands 20 requests with a **median spread of ~4 ms
   (σ ≈ 3 ms)**; the HTTP/2 single-packet attack lands them within **~1 ms
   (σ ≈ 0.3 ms)**. Last-byte sync is **4–10× worse**, and on one real target
   last-byte sync took **>2 hours** where single-packet succeeded in **~30 s**.
   That ~4 ms window is EvoCrawl's hard floor: **sub-millisecond race windows are
   effectively undetectable over HTTP/1.1.**
3. **The oracle is statistical, not instrumented.** Black-box, you cannot see the
   server's internal state, so "a race fired" = a measurable **deviation of K
   concurrent requests from a sequential baseline**: more successes than the limit
   allows, duplicate resource IDs, inconsistent balance/quantity, or N successes
   where exactly 1 was expected. (race-the-web compares responses "for uniqueness";
   Kettle's "benchmark then probe" methodology.)
4. **The decision rule that kills FPs:** benchmark sequential first, require the
   concurrent anomaly to exceed the baseline by a hard threshold, and **repeat the
   trial** — a real race is reproducible across rounds; jitter is not. Pair every
   positive with a **negative control** (same K requests, spaced out) that must
   NOT fire.
5. **Idempotent / read-only endpoints are not races.** No state mutation → no
   TOCTOU. These must be excluded up front (collision prediction), not probed.
6. **Race testing is inherently destructive.** Concurrent state-changing sends
   double-spend/redeem/mutate real target state. Responsible tools gate it behind
   explicit opt-in + scope + rate limits; EvoCrawl maps this to
   `--allow-destructive` + policy (`PolicyBlocked` otherwise).
7. **CWE:** CWE-362 (concurrent execution / race condition) is the parent;
   **CWE-367 (TOCTOU)** covers limit-overrun / check-then-use; **CWE-841**
   (improper enforcement of behavioral workflow) covers multi-step/sub-state
   bypass. **CWE-840 is a PROHIBITED MITRE *category*, not a mappable leaf.**
8. **Connection warming** (send a few inconsequential requests first) smooths
   front-end→back-end connection-setup skew so it doesn't masquerade as
   application behavior — the HTTP/1.1-relevant half of Kettle's technique.
9. **Multi-endpoint races are the weakest HTTP/1.1 case:** different endpoints
   have different processing times AND last-byte sync's wide window compound;
   Kettle notes multi-packet attacks "unlikely to work reliably on high-jitter
   targets." Single-endpoint limit-overrun is the reliable HTTP/1.1 target.
10. **Honest limit:** black-box + HTTP/1.1 reliably detects **limit-overrun /
    coarse (>~ few-ms window) TOCTOU**. It does NOT reliably detect sub-ms
    sub-state races, deferred/background-thread races, or partial-construction
    races — those are Degraded/Unavailable without HTTP/2 or instrumentation.

---

## 1. HTTP/1.1 race techniques

### 1.1 Last-byte synchronization (the core primitive)
PortSwigger Web Security Academy, *Race conditions*: "Burp automatically adjusts
the technique it uses to suit the HTTP version… For HTTP/1, it uses the classic
**last-byte synchronization** technique. For HTTP/2, it uses the single-packet
attack." (https://portswigger.net/web-security/race-conditions)

Mechanism (from Kettle's own description of adapting it into single-packet):
"Since servers only process a request once they regard it as complete, maybe by
withholding a tiny fragment from each request we could pre-send the bulk of the
data, then 'complete' 20-30 requests…" — the HTTP/1.1 form of this is:
- Open **N separate TCP connections** (HTTP/1.1 cannot multiplex; requests on one
  connection are strictly sequential — Kettle: "in HTTP/1.1 they have to be
  sequential").
- On each connection, send the full request **except the final byte** of the body.
- Then release the withheld final byte on all N connections back-to-back.
Because the bulk of each request is already buffered at the server, only the last
byte remains to arrive, compressing the arrival spread of the "request complete"
event across all N connections.

### 1.2 Timing window vs HTTP/2 single-packet (the accuracy ceiling)
Kettle 2023, *Smashing the state machine* benchmark table (20 requests,
Melbourne→Dublin, 17,000 km):

| Technique | Median spread | Std deviation |
| --- | --- | --- |
| Last-byte sync | **4 ms** | **3 ms** |
| Single-packet attack | 1 ms | 0.3 ms |

"By these measures, the single-packet attack is 4 to 10 times more effective. When
replicating one real-world vulnerability, the single-packet attack was successful
after around 30 seconds, and last-byte sync took over two hours."
(https://portswigger.net/research/smashing-the-state-machine)

**Why HTTP/1.1 can't close the gap:** N requests ride N different TCP connections,
so each is still exposed to independent per-connection network jitter (packet
scheduling, retransmit, NIC/kernel batching). The single-packet attack collapses
20–30 requests into **one TCP packet** on **one** HTTP/2 connection, eliminating
inter-request network jitter entirely. HTTP/1.1 has no equivalent: "This is a novel
possibility with HTTP/2 because it allows HTTP requests to be sent over a single
connection concurrently, whereas in HTTP/1.1 they have to be sequential." That is
the structural reason the ~4 ms floor exists and cannot be engineered away over
HTTP/1.1.

**Practical consequence:** the target race window must be **wider than ~ single-ms**
for last-byte sync to catch it with useful probability. Kettle's limit-overrun lab
"race-window ended up so small that exploitation is near-impossible using multiple
packets" — i.e., the deliberately-tight labs are single-packet-only. Coarse
real-world limit-overruns (DB check→update gaps of several ms) remain reachable.

### 1.3 Connection warming (HTTP/1.1-relevant)
Kettle: front-end servers "may decide to forward some requests over existing
connections to the back-end, and to create fresh connections for others… it's
important not to attribute inconsistent request timing to application behavior…
front-end request routing is often done on a per-connection basis, so you may be
able to smooth request timing by performing **server-side connection warming** -
sending a few inconsequential requests down your connection before performing the
attack." The Academy adds client "connection warming" with a homepage GET to see
if remaining requests then process in a tight window. This is directly applicable
to HTTP/1.1 (arguably more important there, since each race request is its own
connection).

### 1.4 Turbo Intruder gate/race technique
Turbo Intruder (PortSwigger, open source Burp extension) is "the de-facto tool for
hunting web race conditions" (Kettle). Its concurrency model uses **named gates**:
queue requests assigned to a gate, then `engine.openGate()` releases the whole
group at once.

```
engine = RequestEngine(endpoint=target.endpoint, concurrentConnections=1, engine=Engine.BURP2)
for i in range(20): engine.queue(target.req, gate='1')
engine.openGate('1')   # fire all gate-'1' requests in parallel
```
(https://portswigger.net/web-security/race-conditions — "Detecting…with Turbo Intruder")

Important for EvoCrawl: the snippet above with `Engine.BURP2`/`concurrentConnections=1`
is the **single-packet (HTTP/2)** path — "The single-packet attack is incompatible
with HTTP/1." Turbo Intruder's **HTTP/1.1 path** is the earlier **last-byte sync
engine** (Kettle: "implemented the 'last-byte sync' technique in Turbo Intruder,
and used that to exploit various targets including Google reCAPTCHA"). So the gate
abstraction (queue → hold → release-all) is the reusable orchestration idea; the
byte-withholding release mechanism is the HTTP/1.1 primitive underneath.

### 1.5 Older / alternative tooling
- **race-the-web** (TheHackerDev, Go): "Tests for race conditions in web
  applications by sending out a user-specified number of requests to a target URL
  (or URLs) **simultaneously**, and then **compares the responses from the server
  for uniqueness**." RESTful API for CI integration; explicitly bypasses TLS cert
  validation. (https://github.com/TheHackerDev/race-the-web) — This is the clearest
  prior-art **statistical oracle**: fire K concurrent, diff the response set, flag
  when responses that should be identical/unique diverge.
- **racepwn / RacePWN** (framework): "sends concurrent requests to trigger
  time-of-check to time-of-use (TOCTOU) bugs. Useful for testing coupon systems…"
  (https://www.rootsec.in/tools/exploitation/race-condition/racepwn) — C core +
  wrapper, raw-socket concurrent send.
- **Josip Franjković, 2016** — the original public documentation of a non-limit-
  overrun web race (Facebook email confirmation), the case Kettle later explained.
  (https://www.josipfranjkovic.com/blog/race-conditions-on-web)

All predate single-packet and operate over ordinary sockets → all are HTTP/1.1-era,
all rely on "fire many, compare responses" statistical detection.

---

## 2. The statistical oracle (deciding "a race fired" black-box)

No target instrumentation is available, so the decision is a **differential**
between a concurrent run and a sequential baseline.

### 2.1 Protocol
1. **Baseline (sequential).** Send the K identical state-changing requests one at a
   time on separate connections ("Send group in sequence (separate connections)"
   per the Academy). Record the outcome distribution: how many succeed, resource
   IDs returned, resulting balance/quantity, etc. Normal behavior: **exactly 1**
   success for a single-use action (or R successes for an R-limited action).
2. **Concurrent (parallel).** Fire the same K requests via last-byte sync.
3. **Compare.** A race is signaled by deviation from baseline.

### 2.2 Anomaly signals (per race class)
| Race class | Anomaly signal |
| --- | --- |
| Limit-overrun (coupon/gift-card/vote) | **success_count > allowed_limit** (e.g. 2+ "redeemed" where 1 permitted) |
| Balance / quantity TOCTOU | final balance/stock **inconsistent** with number of accepted ops (over-withdraw, negative stock) |
| Duplicate-resource creation | **duplicate resource IDs** / two objects that should be unique |
| Rate-limit bypass | N accepted where limiter should have blocked after R |
| Auth/state sub-state bypass | a response only reachable from a transient state (e.g. authed content mid-login) |

race-the-web's "compare responses for uniqueness" is the general form: the set of
concurrent responses contains outcomes impossible under serial execution.

### 2.3 The decision rule that kills FPs
A single anomalous batch is **not** a finding. The rule (mirroring EvoCrawl's
time-based blind SQLi statistical contract):
- **Threshold, not any-deviation:** require `success_count ≥ limit + margin` (e.g.
  ≥ 2 where 1 expected), not merely "responses differ."
- **Repeated trials:** run the concurrent probe over **multiple independent rounds**;
  a true race reproduces (the sub-state is structural), jitter-induced flukes do
  not. Report only if the anomaly recurs at rate above a confidence floor.
- **Firing negative control:** the same K requests spaced out (sequential / with
  client delay) MUST produce the baseline (exactly 1 success). If the "race-off"
  control ALSO shows the anomaly, it's not a race — it's just a broken limit
  (still a bug, different CWE) or non-determinism.
- **Positive-control self-test:** the detector must be shown to fire on a known-
  vulnerable fixture (honest-coverage discipline: real oracle + a firing negative
  control, no false "clean").

This is a confidence/statistical contract, not a boolean — exactly the discipline
EvoCrawl already applies to time-based blind SQLi (repeat, threshold, control).

---

## 3. FP modes specific to race detection → prevention

| FP mode | Why it produces a false "race" | Prevention |
| --- | --- | --- |
| **Network jitter / arrival skew** | Requests land spread out; you conclude "no race" (false negative) OR a lucky batch looks anomalous once (false positive) | Last-byte sync to compress arrival; connection warming; **repeat trials** — only recurring anomalies count |
| **Connection-setup skew** (front-end opens fresh vs reused back-end conns per connection) | Timing variance mis-read as app-level locking or as a race | **Connection warming**: send inconsequential requests first; if warmed batch tightens, ignore the setup delay (Kettle) |
| **Server-side non-determinism** (CPU contention, GC, background load) | Response contents/timing vary run-to-run | Baseline benchmark + threshold + multi-round confidence; require deviation to persist |
| **Idempotent endpoints** (no state change) | Concurrent identical responses look "consistent" but there's simply nothing to race | **Predict collisions first** — exclude read-only/appending/keyed-on-different-record endpoints (Kettle's 3 questions: how stored? edit vs append? keyed on what?) |
| **Retries** (client or proxy auto-retry) | A single logical action sent twice looks like a 2× overrun | Disable client retries; count only distinct intended sends; confirm via negative control |
| **Load-balancer fan-out to distinct backends** | Requests hit different backend state stores → "duplicates" that aren't a race on one store | Detect via inconsistent/round-robin responses in baseline; pin session/connection where possible; treat cross-backend divergence as inconclusive, not positive |
| **Eventual consistency** (async replication) | Read-after-write disagreement mimics a TOCTOU inconsistency | Require the anomaly to be a **limit/uniqueness violation**, not a transient read lag; re-read after settle in the control |
| **Session locking** (e.g. PHP one-request-per-session) | All requests serialize → attack silently no-ops, looks "clean" | Use a **distinct session token per request** in the batch (Kettle: "PHP locks on the sessionid by default"); otherwise you get false negatives |

Core principle: **a real race is a reproducible, limit-/uniqueness-violating
deviation that appears only under concurrency and vanishes under the spaced-out
control.** Everything else is noise until proven otherwise.

---

## 4. Destructiveness & safety

Race testing is **inherently destructive**: to probe a coupon/balance/limit you
must actually send concurrent **state-changing** requests, which really redeem,
double-spend, mutate, or create duplicate resources on the live target. There is no
read-only race probe — the mutation IS the experiment.

Responsible-tooling norms observed in prior art:
- **Explicit opt-in / scope.** Not run by default against arbitrary hosts; operator
  targets specific endpoints known to be theirs / in-scope. (Turbo Intruder & Burp
  are manual, operator-driven; race-the-web takes an explicit target config.)
- **Rate / volume limits.** K is bounded (Kettle: 20–30 requests is the sweet
  spot; "two requests…sufficient for exploiting most vulnerabilities"). Blasting
  unbounded concurrency risks DoS.
- **Cleanup / reversibility awareness.** Double-redeemed coupons, created accounts,
  or spent balance may not be reversible — operators must expect residue.
EvoCrawl mapping: gate behind `--allow-destructive` + policy; without the flag the
probe returns `PolicyBlocked` (same pattern as prior destructive probes); K bounded
and rate-limited through the existing send chokepoint; concurrent fan-out must
still pass scope→method→destructive→budget→rate gates per request.

---

## 5. CWE mapping

| CWE | Title | Applies to |
| --- | --- | --- |
| **CWE-362** | Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition') | **Parent** class for all of these; use when the specific TOCTOU/workflow sub-shape isn't isolated |
| **CWE-367** | Time-of-check Time-of-use (TOCTOU) Race Condition | **Limit-overrun**: check-then-act gaps — coupon reuse, double-spend, gift-card reuse, balance TOCTOU, rate-limit bypass |
| **CWE-841** | Improper Enforcement of Behavioral Workflow | **Sub-state / multi-step race bypass**: MFA/auth-state sub-state, order/payment workflow race, force-transition through a transient state |

- CWE-362 is the concurrency parent; CWE-367 is its TOCTOU child (the check→use
  time gap). Limit-overruns are explicitly "a subtype of… TOCTOU flaws"
  (PortSwigger Academy).
- CWE-841 is the right leaf when the race defeats an intended **sequence of
  states** rather than a check-then-use on one record (OWASP Business Logic
  Security cheat sheet lists 840/841/367 together).
- **CWE-840 is PROHIBITED.** MITRE: "CWE CATEGORY: Business Logic Errors …
  Vulnerability Mapping: **PROHIBITED** — This CWE ID must not be used to map to
  real-world vulnerabilities." (https://cwe.mitre.org/data/definitions/840.html)
  It is a *Category*, not a leaf/base weakness, so EvoCrawl must map race findings
  to **362 / 367 / 841**, never 840.

---

## 6. Honest limits — genuinely NOT achievable black-box over HTTP/1.1

Without HTTP/2 (single-packet) and without target instrumentation, these are
**out of reliable reach** (→ Degraded/Unavailable coverage):

1. **Sub-millisecond race windows.** Last-byte sync's ~4 ms median spread means any
   window materially tighter than that is missed. The tight PortSwigger labs are
   "near-impossible using multiple packets." **Detectable ceiling ≈ few-ms windows.**
2. **Multi-endpoint races with divergent processing times.** Aligning two different
   endpoints' race windows needs either single-packet timing or elaborate
   server-side-delay abuse; over HTTP/1.1 with separate connections this is
   unreliable ("on high-jitter targets, the attack is unlikely to work reliably").
   → best-effort / Degraded at most.
3. **Deferred / background-thread races** (email-send-after-response, async jobs).
   These have no synchronous signal in the HTTP response and depend on out-of-band
   observation (e.g. Collaborator/email). Black-box without such a channel → not
   detectable.
4. **Partial-construction races** (object created across two SQL statements with an
   uninitialized-field window). Detection needs input crafted to the framework's
   null/empty representation AND hitting a ~single-statement window — impractical to
   fuzz blind over the ~4 ms floor.
5. **Distinguishing a race from a plain broken limit.** Black-box, if the negative
   control *also* over-redeems, you can only report "limit not enforced," not prove
   the concurrency mechanism — the CWE-367 root cause vs a simple missing-check is
   sometimes indistinguishable without server logs.
6. **Locked/serialized backends (false-negative risk).** If the server serializes
   per session and you can't obtain distinct session tokens, the race silently
   cannot fire — you cannot conclude "clean," only "inconclusive."
7. **Confirming server-side atomicity guarantees.** Proving an endpoint IS safe
   (no race) is not possible black-box — absence of an observed anomaly over N
   trials is evidence, not proof. Report as "no race observed at K/rounds," never
   a hard "clean."

**Bottom line for coverage statuses:** single-endpoint **limit-overrun / coarse
TOCTOU** = a real, firing oracle over HTTP/1.1 (Available). Multi-endpoint,
deferred, partial-construction, and sub-ms sub-state races = **Degraded/Unavailable
by construction** (need HTTP/2 single-packet or instrumentation) and must be
labeled honestly, not silently claimed.

---

## Sources
- PortSwigger Web Security Academy, *Race conditions* — https://portswigger.net/web-security/race-conditions
- James Kettle, *Smashing the state machine: the true potential of web race conditions*, Black Hat USA / DEF CON 31, 2023 — https://portswigger.net/research/smashing-the-state-machine (whitepaper PDF: https://portswigger.net/kb/papers/rifmwla/racewhitepaper.pdf)
- PortSwigger, *The single-packet attack: making remote race-conditions 'local'* — https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local
- Turbo Intruder (source) — https://github.com/PortSwigger/turbo-intruder (SpikeEngine.kt / SpikeConnection.kt)
- TheHackerDev, *race-the-web* — https://github.com/TheHackerDev/race-the-web
- racepwn — https://www.rootsec.in/tools/exploitation/race-condition/racepwn
- Josip Franjković, *Race conditions on the web* (2016) — https://www.josipfranjkovic.com/blog/race-conditions-on-web
- PayloadsAllTheThings, *Race Condition* — https://swisskyrepo.github.io/PayloadsAllTheThings/Race%20Condition/
- MITRE CWE-362 — https://cwe.mitre.org/data/definitions/362.html
- MITRE CWE-367 — https://cwe.mitre.org/data/definitions/367.html
- MITRE CWE-840 (PROHIBITED category) — https://cwe.mitre.org/data/definitions/840.html
- MITRE CWE-841 — https://cwe.mitre.org/data/definitions/841.html
- OWASP Business Logic Security Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html
- van Goethem et al., *Timeless Timing Attacks*, USENIX Security 2020 (single-packet inspiration) — https://www.usenix.org/conference/usenixsecurity20/presentation/van-goethem
