# v18.0 — Destructive-gated protobuf-body mutation/fuzzing (scoping research)

**Leg 3 of v18.0.** Lift the STATIC `mutate` capability row (today `PolicyBlocked`) to a real
detection family: type-aware, seeded protobuf-body mutation built on `prost-reflect 0.16.5`
`DynamicMessage`, sent through the EXISTING destructive `Harness::inject_proto` door, firing a real
black-box oracle with a discriminating negative control.

Confidence tags: **HIGH** = read verbatim from vendored crate source / in-repo source.
**INFERENCE** = design proposal derived from those primitives (flagged for requirements/roadmap).

---

## 1. DynamicMessage mutation/encode API — CONFIRMED (HIGH, source-verified)

Vendored at `~/.cargo/registry/.../prost-reflect-0.16.5/src/dynamic/`. `DynamicMessage` is the full
read→mutate→re-encode substrate. **No guessed fields** — we already resolve the `MessageDescriptor`
from reflection (v17 `grpcweb_reflect::resolve_message`) or from an imported `FileDescriptorSet`
(v18 leg 2). Every field is addressed by descriptor / name / number.

### Decode / construct
- `DynamicMessage::new(desc: MessageDescriptor) -> Self` — empty message (`mod.rs:112`).
- `DynamicMessage::decode<B: Buf>(desc: MessageDescriptor, buf: B) -> Result<Self, DecodeError>`
  (`mod.rs:133`). Already used in-repo: `grpcweb_reflect::decode_message` (`src/protocol/grpcweb_reflect.rs:346`).

### Read
- `get_field(&self, &FieldDescriptor) -> Cow<Value>` (`mod.rs:196`); `get_field_by_name` (`:357`),
  `get_field_by_number` (`:273`). Returns the field's **default** when unset (never panics).
- `has_field(&FieldDescriptor) -> bool` (`mod.rs:191`); `_by_name`/`_by_number` siblings.

### Mutate
- `set_field(&mut self, &FieldDescriptor, Value)` — panics on type mismatch (`mod.rs:213`, calls
  `try_set_field(...).unwrap()`).
- **`try_set_field(&mut self, &FieldDescriptor, Value) -> Result<(), SetFieldError>`** (`mod.rs:235`)
  — non-panicking; the mutation family MUST use this. Validates via `Value::is_valid_for_field`
  (`mod.rs:639`): checks the Rust variant ↔ `Kind` pairing (type-confusion IS rejected here → a
  clean `SetFieldError::InvalidType`, no panic), but **explicitly does NOT range-check enums**
  (`mod.rs:638` doc: *"does not check, for example, that enum values are in the defined range"*).
- `try_set_field_by_name` (`:404`), `set_field_by_number` (`:296`), `try_set_field_by_number` (`:320`).
- `clear_field(&mut self, &FieldDescriptor)` (`mod.rs:255`) + `_by_name`/`_by_number` — **required-field
  omission** strategy.
- `get_field_mut(&mut self, &FieldDescriptor) -> &mut Value` (`mod.rs:202`) — in-place edit (inserts
  default if unset).

### The `Value` model (`mod.rs:50-77`) — full scalar/composite coverage
`Bool(bool)`, `I32(i32)`, `I64(i64)`, `U32(u32)`, `U64(u64)`, `F32(f32)`, `F64(f64)`,
`String(String)`, `Bytes(Bytes)`, **`EnumNumber(i32)`**, `Message(DynamicMessage)` (nested),
`List(Vec<Value>)` (repeated), `Map(HashMap<MapKey, Value>)`. `MapKey` (`:82-94`) covers
bool/int/string keys. So scalars, strings, bytes, enums, nested messages, repeated, and maps are all
mutable by descriptor — the task's substrate requirement is fully met.

### Re-encode to wire bytes — CONFIRMED
`impl Message for DynamicMessage` at `message.rs:17` (`encode_raw`/`encoded_len`/`merge_field`/`clear`).
→ `use prost::Message;  let bytes: Vec<u8> = msg.encode_to_vec();` (blanket `prost::Message`
method). `prost` 0.14 is already in the `proto-grpcweb-reflect` graph. Round-trip
`decode → mutate → encode_to_vec` is total and panic-free.

**Enum out-of-range CONFIRMED encodable**: `Value::EnumNumber(i32)` on a `Kind::Enum` field encodes
as raw int32 (`message.rs:131` `prost::encoding::int32::encode`), so `EnumNumber(9999)` /
`EnumNumber(-1)` serialize on the wire — the enum-fuzz strategy is real, not theoretical.

### Frame wrapping (reuse, no new codec)
Encoded bytes → gRPC-Web `-text` DATA frame via the SHIPPED `GrpcWebAdapter::encode_text_frame`
(`src/protocol/grpcweb.rs`, used by `grpcweb_reflect::encode_server_reflection_request`,
`grpcweb_reflect.rs:135`): `[0x00][BE u32 len][payload]`, base64. The mutated frame string IS the
`body` argument to `inject_proto`. No new frame codec, no new send path.

### Caveat (HIGH)
`DynamicMessageFieldSet::set` uses `debug_assert!(desc.is_valid(...))` (`fields.rs:96`) — a raw
`set_field` with a mismatched `Value` **panics in debug, silently encodes garbage in release**.
The family MUST go through `try_set_field` and handle `SetFieldError` (never `.unwrap()`), so the
type-confusion strategy is realized by *choosing a deliberately wrong-but-valid encoding*
(see §2), not by feeding an invalid `Value` and hoping.

---

## 2. Mutation strategies — ranked, deterministic, safety-tagged (INFERENCE, grounded)

Seeding: reuse the evo engine's ChaCha20-seeded RNG (memory + `src/detect/ssti.rs:47` `DEFAULT_SEED`
pattern) so mutation order/selection is reproducible across runs — a fixed strategy list + a seeded
index yields deterministic tests (mirrors `sqli.rs` `SYNTAX_BREAKERS` fixed order). Each strategy
walks the resolved input `MessageDescriptor` field-by-field.

Safety tag legend: **RS** = read-safe-ish (no server state mutation *by our payload*, still a
POST ⇒ still destructive-gated because a gRPC unary call CAN write); **D** = genuinely destructive
(intended to change state or trip write paths). Note: for gRPC ALL of these ride `inject_proto`
(the destructive door) because a unary RPC's side effects are opaque black-box — the RS/D tag is an
*intent* ranking for blast-radius reasoning, NOT a gate bypass.

| Rank | Strategy | Value construction | Safety | Oracle it serves |
|---|---|---|---|---|
| 1 | **String-injection corpus into `String`/`Bytes` fields** | reuse `sqli::SYNTAX_BREAKERS` (`sqli.rs:51`), `ssti::ENGINE_POLYGLOTS` (`ssti.rs:60`), cmdi/nosqli corpora; set `Value::String(payload)` | RS→D | schema-aware injection (§3-A) |
| 2 | **Boundary scalars** | `I32(i32::MIN/MAX/0/-1)`, `I64`, `U32(0/u32::MAX)`, `U64`, `F32(NaN/INF/0.0)`, `F64` | RS | robustness/500-differential (§3-C) |
| 3 | **Enum out-of-range** | `EnumNumber(-1)`, `EnumNumber(i32::MAX)`, `EnumNumber(defined_max+1)` | RS | robustness/500-differential (§3-C) |
| 4 | **Required-field omission** | `clear_field` on each field (proto2 required / proto3 semantics) | RS | robustness/500-differential (§3-C) |
| 5 | **Oversized field** | `String`/`Bytes` of bounded length (reserved-budget cap, e.g. 64 KiB — NOT unbounded, no amplification) | D | robustness/500-differential (§3-C) |
| 6 | **Field-level authz / mass-assignment** | *set* a field the client normally never sends (e.g. `role`, `is_admin`, `owner_id`, `tenant_id`) to an attacker-chosen value | D | field-level authz (§3-B) |
| 7 | **Type-confusion (wire-legal)** | encode a field as a valid-but-wrong `Value` variant permitted for the `Kind` (e.g. numeric string coercion), or emit an alternate wire type via a hand-built frame | D | robustness (§3-C) |
| 8 | **Truncated frame** | encode then drop trailing bytes of the DATA frame payload | D | robustness (§3-C) |

Strategies 5/7/8 are the highest blast-radius and MUST spend the reserved budget last; 1–4 are the
primary corpus. All are enumerable/countable → bounded, seeded, replayable.

---

## 3. What the oracle ENABLES beyond v17 cross-tenant BOLA (INFERENCE, grounded)

v17's `grpcweb_oracle.rs` (`src/detect/grpcweb_oracle.rs:1`) is **schema-aware but value-conservative**:
it only *swaps an in-range ID field value* (`pick_id_field`, `:167`) and does noise-subtracted
cross-tenant differential (`classify`, `:292`). It never puts a *hostile* value into a field and never
touches non-ID fields. Mutation lifts exactly that ceiling. Reuse its scaffolding wholesale:
`OracleStatus{NotObserved,PolicyBlocked,Degraded,Supported}` (`:32-44`), `Confidence{Firm,Tentative}`
(`findings.rs`), `decode_data_frame` (`:252`), and the SEC-02 redaction discipline (`:353`).

### Oracle A — Schema-aware injection into decoded protobuf fields (PRIMARY)
Set an injection payload (strategy 1) into a typed `String`/`Bytes` field, encode, `inject_proto`,
decode the response against the OUTPUT descriptor.
- **SQLi/NoSQLi** into a protobuf string reaching a gRPC backend: reuse `sqli.rs` differential —
  a `SYNTAX_BREAKER` (`'`) yields a `grpc-status` error / decode-differential vs. a benign control,
  AND the error string is NOT a substring of the payload (reflection-excluded, per `sqli.rs:12`).
- **SSTI**: reuse `ssti.rs` arithmetic-product oracle (`${%A%*%B%}` → the *product* appears in a
  decoded string field, never the literal expression). Deterministic, reflection-proof.
- **cmdi**: blind-only → route to OAST (v8 door), NOT an in-band claim here.
- **CWE**: CWE-89 (SQLi), CWE-1336/CWE-94 (SSTI/template), CWE-943 (NoSQLi). Never CWE-840.
- **Honest ceiling**: **Firm** ONLY when the oracle is product-based/differential AND
  reflection-excluded AND a benign control (same field, benign value) does NOT fire; **Tentative**
  when only a status/500 differential (no in-band product) is observed; **Degraded** when the op is
  reflection-off / undecodable (no descriptor → nothing to inject into typed).

### Oracle B — Field-level authz / mass-assignment on protobuf messages (SECONDARY)
Strategy 6: *add* a privileged field (`is_admin=true`, `owner_id=<attacker>`, `role=admin`) the
legit client omits, then check whether the decoded response reflects the elevated state (schema-typed
witness) vs. an unmutated control. This is the protobuf analogue of `authvuln/mass_assignment.rs`.
- **CWE**: CWE-915 (mass assignment) / CWE-639 (field-level authz).
- **Ceiling**: **Firm** iff a decoded, schema-typed field proves the privileged mutation took effect
  AND a control without the field does not; else **Tentative** (state-change plausible but not
  witnessed in-band). Requires `--allow-destructive` (it writes).

### Oracle C — Robustness / 500-differential fuzzing (BREADTH)
Strategies 2–5,7,8: mutate to malformed/boundary, observe `grpc-status` + HTTP status + decode
outcome vs. a valid-baseline control. A `grpc-status: 13 (Internal)` / HTTP 500 on a boundary value
where the baseline returns `0 (OK)` is a robustness finding (unhandled-input / DoS-surface).
- **CWE**: CWE-20 (improper input validation); CWE-248 (uncaught exception) where a stack/500 leaks.
- **Ceiling**: **Tentative** by default (a 500 is a symptom, not a proven vuln); **Degraded** if the
  baseline itself errors (can't differentiate). Never Firm from a status code alone.

### Negative control shape (project discipline — MUST ship, per v17 pattern)
Mirror `grpcweb_oracle.rs`'s `ctrlB2` noise-subtraction (`:324`) and the injection families'
firing-negative-control rule: **for every fired positive, send the IDENTICAL request with a benign
in-range value in the mutated field.** The oracle FIRES only on `positive ∧ ¬control`. Concretely:
- Oracle A control: the same field set to a benign value that cannot trip the sink (e.g. `1` for SQLi,
  `AB` for SSTI where `A*B ≠` any coincidental substring) → must NOT produce the differential/product.
- Oracle B control: the request WITHOUT the privileged field → must NOT show elevated state.
- Oracle C control: the valid-baseline message → must return `grpc-status 0`.
A control that *also* fires ⇒ the signal is personalization/noise ⇒ suppress (no false clean, but no
false positive either). This is the discriminating control the family MUST include and test.

---

## 4. Safety / cleanup / redaction discipline (INFERENCE, grounded in gates)

### Destructive gate — REUSE the existing door, add NO path
Route every mutation send through **`Harness::inject_proto`** (`src/detect/harness.rs:636`), NOT
`inject_proto_read`. `inject_proto` calls `inject_as` → `inject_as_gated(..., enforce_method_gate=true)`,
so gate 2 (SEND-02, `harness.rs:477`) denies the POST neutrally without `--allow-destructive`
(`MethodDenied`, no bytes leave, budget intact) ⇒ the family is honestly **PolicyBlocked** until the
operator opts in. This is the *correct* door: mutation is a write-ish egress, unlike v17 reflection
reads which correctly used `inject_proto_read` (gate-2-skipped). The mutated frame string is the
`body`; `PROTO_ALLOWED_HEADERS` allowlisting (`allowlist_proto_headers`, `harness.rs:646`) and the
sole `identity.auth_ctx.send()` still apply. **No parallel client, no `SendStream`/`h2::client` —
`no_smuggle` (`tests/h2desync_no_smuggle.rs`) stays green; leg 3 never touches native h2.**

### State at risk & cleanup/idempotency
A unary gRPC call is opaque black-box — a mutated request MAY create/update/delete backend rows,
flip flags (Oracle B), or enqueue side effects. Discipline:
1. **Destructive-gated (above)** — nothing sends without explicit `--allow-destructive`.
2. **Seeded determinism** — ChaCha-seeded strategy selection ⇒ a run is exactly replayable, so an
   operator can reproduce and manually reconcile any state change; no random unbounded fuzzing.
3. **Bounded blast radius** — spend the **reserved `EnumBudget`** (the `inject/reserved.rs` partition
   that `inject_proto_metered` already threads, `harness.rs:713`) for realized mutation probes so
   they can NEVER starve the core detect budget; cap oversized payloads (strategy 5) at a fixed
   ceiling (e.g. 64 KiB), cap probes-per-endpoint, and rely on the harness rate gate (gate 5).
4. **Idempotency preference** — order strategies read-safe-first (1–4 before 5–8); prefer GET-like /
   query RPCs when reflection method names disambiguate reads; a family MAY skip method names
   matching destructive verbs (`Delete*`, `Drop*`) unless the operator widens scope.
5. **No self-amplification** — one send + one bounded read per probe (mirror the v17/BOLA one-shot
   probe, `grpcweb_oracle.rs:202`); never loop on server-pushed frames.

### Redaction (SEC-02 — REUSE v17 discipline, HIGH)
v17 already redacts decoded field VALUES from all output: evidence carries only field NAME +
`grpc-status` + boolean verdict, NEVER a decoded value (`grpcweb_oracle.rs:353` comment; decoded IDs
are `TRANSIENT — never stored`, `:57`). Mutation MUST inherit this verbatim:
- Decoded response values read TRANSIENTLY for the oracle verdict, then dropped.
- Findings emit: field **name/path**, strategy label, CWE, `grpc-status`, control-verdict boolean,
  and the *injected payload* (which we authored, safe to log) — but NEVER a decoded response value
  (may contain PII/secrets / cross-tenant data). Oracle A's SSTI product is a computed integer, not a
  response value, so it is safe to include.

---

## 5. Recommended path + honest ceiling

**Ship** as `proto-grpcweb-mutate = ["proto-grpcweb-reflect"]` (INFERENCE) — reuses the exact
`prost`/`prost-reflect` graph already gated by `proto-grpcweb-reflect` (Cargo.toml:194), so **zero
new crates**, default musl binary byte-unchanged, no banned class touched (no tonic/prost-build/protoc;
pure-Rust; `ring`+`rustls` untouched; leg 3 never approaches native h2 so `no_smuggle` is safe).

Substrate: `decode → try_set_field(strategy) → encode_to_vec → encode_text_frame → inject_proto`.
Oracle A (schema-aware injection, **Firm** ceiling with product/differential + control) is the
flagship; Oracle B (mass-assignment, **Firm**/**Tentative**) and Oracle C (robustness, **Tentative**)
add breadth. Honest STATIC row: `mutate` moves `PolicyBlocked → Supported` for reflection-covered
targets under `--allow-destructive`, and stays **Degraded** for reflection-off/undecodable ops
(no descriptor ⇒ no typed mutation) — never a false clean.

**Ceiling honesty**: reflection-off + import-off ⇒ nothing to mutate typed ⇒ `Degraded`; the family
is only as strong as descriptor availability (leg 1 native-h2 reflection and leg 2 .proto import feed
it). Without `--allow-destructive` it is `PolicyBlocked` by construction, not by omission.
