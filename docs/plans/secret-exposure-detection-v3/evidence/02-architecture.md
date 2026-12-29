# Architecture: Secret exposure detection

## Fit

Four touch points, all measured on 2026-09-07 rather than taken from the requirements.

**1. The crawl capture point — `src/crawl.rs:1707`.** Bodies reach the analysis ladder only through:

```rust
if status.is_success() && (is_html || is_js) {
```

So JSON/config bodies and every non-success body are dropped before anything can read them.
SECRET-01 wants both. This gate must widen **under the feature only**, and the existing
`MAX_BODY_BYTES` rejection immediately below it stays in front of any allocation.

**2. Where the body is live — `src/crawl.rs:~1769`.** The body is moved into
`tokio::task::spawn_blocking` for `ladder.run(&rctx)`. That closure is the one place the full body
exists off the async path, so it is where a scan pass belongs: same move, same lifetime, discarded
on return.

**3. The finding type — `src/detect/findings.rs:120`.** `Finding` already carries
`kind, severity, confidence, cwe, endpoint, param, payload, evidence, request`.

**4. The report path — `src/detect/sarif.rs:~92`.**

```rust
"text": format!("{} in {} at {}: {}", f.kind, f.param, f.endpoint, f.evidence)
```

`evidence` is already interpolated into the SARIF message. **Carrying the credential therefore needs
no schema change at all** — a value placed in `evidence` appears in SARIF, and in JSON/NDJSON with
it. `request` is documented as "fully redacted" and stays that way; the credential goes in
`evidence`, not into the request snapshot.

## Endpoints

None. This feature adds no route and sends no request.

## Data

No tables or persisted stores. One new gated field on `AttackSurface` (`src/report.rs:311`),
following the pattern `rest_operations` already uses at `src/report.rs:342`:

```rust
#[cfg(feature = "secretscan")]
#[serde(default, skip_serializing_if = "Vec::is_empty")]
pub secret_findings: Vec<Finding>,
```

A new `secretscan` feature must be added to `Cargo.toml` — none exists today.

### BLOCKER-1 is dissolved, not answered

The interrogation recorded: *`#[cfg(secretscan)] AttackSurface.retained_content` marked
`#[serde(skip)]` cannot survive serialization.* Measured: **`retained_content` does not exist in the
codebase.** It was a proposed field, and the blocker is a consequence of what it proposed.

The confusion is in the name. Two different things were merged:

| | Size | Should it be retained? |
|---|---|---|
| Page **content** (bodies) | megabytes, per page | **No** — SECRET-01 forbids it, and correctly: that is the self-OOM risk |
| **Findings** | a few hundred bytes each | **Yes** — they are the entire product |

A finding is not content. Carrying findings on the surface has none of the memory properties that
made retaining bodies unacceptable, and needs no `#[serde(skip)]`, so nothing has to survive a field
that refuses to serialize. **BLOCKER-1 does not need resolving; it needs deleting.**

## Flow

```
crawl fetch
  └─ status/content-type gate (crawl.rs:1707)          ← widened under `secretscan` only
       └─ MAX_BODY_BYTES rejection                     ← unchanged, still first
            └─ spawn_blocking(move || …)               ← body live here (crawl.rs:~1769)
                 ├─ ladder.run(&rctx)                  ← unchanged
                 └─ secret_scan(&body, &url)           ← new, same closure
                      └─ Vec<Finding>  (value in `evidence`)
            └─ body dropped at closure exit            ← unchanged discard
  └─ AttackSurface.secret_findings.extend(…)

serialize surface ─► JSON / NDJSON
detect::run_scan  ─► ScanReport { surface (flattened), findings }
                        └─ sarif.rs: evidence → message text ─► SARIF
```

`ScanReport` (`src/detect/mod.rs:228`) flattens the surface, so surface-carried secret findings reach
the scan report without a second transport.

A standalone `Command::Scan` over a reloaded, body-less surface runs no crawl, so it produces no
secret findings and must report secretscan **`Unavailable`** — never an empty-and-therefore-clean
result.

## Constraints

- **`AttackSurface` derives `PartialEq, Eq`; `Finding` and `ReproducibleRequest` do not.** Adding
  `Vec<Finding>` to the surface will not compile. `Severity` and `Confidence` already derive both, and
  every remaining field is `String`, `Option<u32>`, or an enum, so deriving `PartialEq, Eq` on
  `Finding` and `ReproducibleRequest` is mechanical — but it is a change to a shared type used by
  every existing detector, and Gate 3 must decide between that and a distinct surface-local type.
- **Widening the capture gate changes crawl memory behaviour** — this is interrogation MAJOR-3. More
  body classes reach `spawn_blocking`. `MAX_BODY_BYTES` must stay ahead of allocation, and the
  widening must be feature-gated so the default build's memory profile is untouched.
- **Default build byte-unchanged** is an established, enforced invariant (BUILD-06/07 and the
  isolation gate). The `#[cfg]` + `skip_serializing_if` pattern is what satisfies it.
- **The credential must not enter `request`.** That field is documented as fully redacted and is
  shared with every other detector; only `evidence` carries the value.
- **The 200-character convention on `evidence`.** Its doc says "up to 200 chars". A long credential
  plus surrounding context could exceed that; Gate 3 must say what is truncated and guarantee the
  credential itself never is — a half-credential is useless for revocation and misleading in a report.

## External

None. No third-party API, no webhook, no environment variable value. The scan reads only bytes the
crawl already fetched.

## Review disposition

- **red-team: not invoked — not installed in this environment.** The material uncertainty is
  concentrated in the capture-point widening (memory) and the shared-type `Eq` change (blast radius
  across every detector). Both are named above as Gate 3 obligations rather than left implicit.
  Recorded as a limitation, not as a clean pass.
- **Repository reading was done in this context rather than delegated to a worker.** The operator has
  directed that no subagents be spawned in this session. The reads were narrow — four files, located
  by symbol — and every claim above cites its file and line.
