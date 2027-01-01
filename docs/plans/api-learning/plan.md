# API learning for REST

User decision, 2026-12-31: build this feature; it is one of the key features of EvoCrawl. Status: phase 1 built 2026-12-31; phases 2 to 6 are open.

## Decisions on section D (coordinator)

1. A finding shows the learned id in its `request`, because findings on crawled pages already do and a finding must be repeatable. Notes, logs and the model never hold one.
2. Objects that phase 5 creates are never deleted: EvoCrawl sends no DELETE by itself. The report states their number.

---

**Design: API discovery that works in `crawl --evo` and `scan` (HEAD 3549340 plus your uncommitted `enrich_surface` fix). I read code and ran nothing. Sizes are estimates.**

Three findings shape the design:

1. **Script writes are lost today.** `fetch(url, {method:'POST', body:…})` is recorded as `GET` and its body is ignored (jsanalyze.rs:1085-1086). The crawl then queues it as a GET (ladder.rs:315).
2. **The 2-of-3 echo cannot confirm an ordinary API.** It needs the server to repeat `_disc` (discover.rs:1034-1049). A better test already exists: comparison with addresses that do not exist (discover.rs:1520).
3. **The detectors already have a socket.** `RestOperation` has parameters, body and body schema (surface.rs:231-266). mass-assignment and bizlogic read them, but `crawl` never fills them.

# A. Data model and flow

New file `src/evo/api_model.rs`, only with `discover`:

- `ApiModel { operations: BTreeMap<OpKey, ApiOperation>, links, truncated }`, serialized as lists
- `OpKey { origin, path, method }`. Every id-like or placeholder segment is `{id}`, so no id is stored.
- `ApiOperation { sources, calls, query, body: Option<Body{media, shape}>, body_unread, answers, response, status }`
- `Shape { types, seen, fields, map }`. It has **no place for a value**.
- `LearnedIds`: raw ids, memory only. No `Serialize`, no `Debug`, never in a checkpoint.

**Home:** `EvoProvenance.api` (report.rs:130). `AttackSurface::from_report` already carries it (report.rs:832). A new field on `AttackSurface` would break literals in about 70 files.

**Flow**
- `crawl`: `jsanalyze` and `fetch_one` learn → `absorb` merges → later phases confirm and link at the point where no worker runs (crawl.rs:2086) → the end of `crawl_core` projects into `rest_operations`.
- Saved surface: `evo.api` and `rest_operations`.
- `scan`: loads both → `enrich_surface` keeps the listed operations → a learning pass (phases 3-5) → detectors → `discovered_operations` and `discovery_links`.

**Existing parts**

| Part | Decision |
|---|---|
| Genes without a host (discover.rs:1231, openapi.rs:1863) | **Replace** in phase 6: key with full origin. Stop seeding the unsendable ones in phase 1. |
| `correlate_observations` | **Replace** for REST: equal bare values prove nothing. Keep for other adapters. |
| "Required" from one answer | **Replace** by counts (`seen` of `answers`). |
| Arrays ignored | **Repair** in the new shape reader. |
| Echo and canary witness | **Replace** for REST by the comparison test. Keep echo for other adapters. |
| `/users/1` | **Repair**: the model keeps the template. `discovered_endpoints` stays as it is. |
| `scan` never calls `discover_active` | **Repair** in phase 3. |
| `ObservedOpRevealMap`, `Engine::run`, `w_discover` | **Reuse** in phase 6. |

# B. Phases

### Phase 1: learn requests and answers (no extra request)
- **User gets:** operations with query, body and answer fields. `scan --allow-destructive` then tests script-named JSON writes for mass assignment. `--invariants` rules match without an OpenAPI file.
- Details in section C.
- **README made true:** 808-812 (with counts instead of "required"), and the schema part of 828.

### Phase 2: detectors use the learned bodies (`scan`)
- **Files:** candidate.rs, mass_assignment.rs, bizlogic/probe.rs, sqli.rs, inject/synth.rs.
- **Body skeleton** `body_skeleton(schema)`: string `evo`, integer 1, boolean false, unknown → string. Fields with a blocked word are left out.
- **Injection:** one `Locus::JsonBody` candidate per scalar field, at most 32 per operation. Writes only, so gate 2 needs `--allow-destructive`. Money-moving addresses are excluded by the existing rule (mass_assignment.rs:205). `sqli.rs:138-157` must take its start value from the skeleton.
- **mass-assignment:** the base is the skeleton, not `{}` (today `{}` is rejected when fields are required). It also tests fields that the answer shows and no request sends, except ids and timestamps, at most 8 per operation. For a name outside `PROTECTED_FIELDS`, a persisted value gives Medium/Tentative. A boolean needs a control write without the field.
- **bizlogic:** the other body fields come from the skeleton. Rules are still never inferred from traffic (README 688).
- **Failing-first tests:**
  - `mass_assignment_sends_the_fields_the_server_requires`: server refuses a body without `name` → `role` is found.
  - `a_field_only_the_answer_shows_is_tested`: answer has `plan` → Tentative finding.
  - `a_json_body_field_is_tested_for_sql_injection` → one finding.
  - `no_write_leaves_without_permission` → 0 POSTs.
- **README made true:** none of the discovery section; add a new paragraph.

### Phase 3: confirmation in both commands
- **User gets:** `discovered_operations` with a status for each operation.
- **Files:** discover.rs, api_model.rs, crawl.rs, main.rs, default_executor.rs.
- **Rule for a GET without `{id}`:**
  - 3 control addresses per directory, shared by its operations.
  - At most 3 reads; stop when two agree. In `crawl`, the crawl's own answer counts as the first.
  - `Confirmed`: two equal statuses, and the status or the JSON key set differs from every control.
  - `Probed`: only word or line counts differ. This is stricter than `fp_differs` (discover.rs:1508).
  - 408, 429, 5xx and cut answers never count.
- Writes: `PolicyBlocked`. Paths with `{id}`: `Unconfirmed` until phase 4.
- **Limits:** sorted order, 1,000 operations, 2,000 reads even when `--evo-max-requests` is 0. Own `DiscoveryBudget`. `crawl` also checks robots.txt and the deadline. It must share the crawl's rate limiter; today evo has its own (crawl.rs:1704).
- **Failing-first tests:** `an_ordinary_get_is_confirmed`; `a_site_that_answers_everything_confirms_nothing`; `scan_fills_discovered_operations`; `a_429_never_confirms`; `robots_txt_holds`; `the_read_limit_holds`.
- **README made true:** 816-819 (new witness text), 825-838.

### Phase 4: links between reads, and real ids
- **User gets:** `GET /orders → GET /orders/{id}` as a proven link, and IDOR tests on objects that no page linked, including UUIDs.
- **Files:** api_model.rs, crawl.rs, main.rs, openapi.rs.
- **Producers:** answer fields `id`, `_id`, `uuid`, `*Id`, `*_id`.
- **Consumers:** (a) the producer path plus `/{id}`; (b) a named template whose collection matches the field (`orderId` → `/orders/{id}`); (c) a crawled address that held the value.
- **Witness:** two produced ids (or one id twice) each give 2xx JSON that holds that id. A control id of the same type must not.
- **Limits:** 3 reads per candidate, 500 candidates, 20 ids per field, 1,000 ids. Only paths with one `{id}`.
- **Detectors:** `scan` re-reads producers itself, then runs on a copy of the surface with at most 100 extra pages. The report gets the original surface. IDOR then replays the address under the other identities. Learned addresses in findings and notes are replaced by the template (see D1).
- **Also fix:** with `--openapi-spec`, a script template can become the concrete address `/users/1` (ladder.rs:294-313), which a write test could use. The model's template must win.
- **Failing-first tests:** `a_list_links_to_its_item`; `an_echo_server_gives_no_link`; `idor_tests_an_object_no_page_named`; `no_learned_id_is_in_any_output` (JSON, NDJSON, SARIF, log).
- **README made true:** 813-815 for reads; 820.

### Phase 5: create, then read (permission needed)
- **User gets:** proven `POST /users → GET /users/{id}` links, and confirmed creates.
- **Files:** harness.rs, api_model.rs, crawl.rs, main.rs, mass_assignment.rs.
- **Door:** a thin public `inject_json_metered` over `inject_as_gated`, with the method gate **on** and the reserved budget.
- **Rule:** only POST with a learned, readable body; no money-moving or blocked address. String fields carry a fresh marker. The reader comes from `Location`, the id in the answer, or a phase 4 consumer.
- `Confirmed`: two creates answered 2xx and each marker is read back, while the control id does not show it. 2xx alone: `Probed`.
- PUT and PATCH only on objects this run created. DELETE is never sent.
- **Limits:** 2 creates per operation, 50 operations per run.
- mass-assignment uses the proven reader when a create sends no `Location` (today it cannot read back, mass_assignment.rs:300-312).
- **Failing-first tests:** `a_create_links_to_its_read`; `without_permission_no_post_leaves`; `put_goes_only_to_an_own_object`; `a_create_without_location_is_read_back`.
- **README made true:** the POST example in 813; 839-842.

### Phase 6: the search steers on real results
- **User gets:** the search tries parameter names learned on one operation on others, and follows links.
- **Files:** crawl.rs, default_executor.rs, discover.rs.
- **One operation round** in the coordinator when no worker runs, not one per page. The input is the sorted model, so worker order cannot matter.
- **Genes:** operations with full origin, plus query names seen on other operations or in answers. Each different request is sent once and its result reused. At most 500 requests per crawl.
- **Reward:** `calibrated_ops` = distinct confirmed operations + proven links + operations whose answer showed a field unknown before the round. `fitness.rs` stays unchanged.
- **Frontier:** new addresses without a learned id are queued. Addresses with one are read in the round only, because queued pages are printed.
- A new query name is listed only when the answer differs from the answer to a random name, 2 of 3 times.
- **Failing-first tests:** `a_real_result_scores_and_a_ghost_does_not`; `the_round_is_equal_for_1_and_8_workers`; `a_new_parameter_is_found`; `the_request_limit_holds`.
- **README made true:** 793-796, 820-823, 921-933. Correct 843-844 (the session is shared, crawl.rs:1697-1715).

# C. Phase 1 in detail

**1. Types** (`src/evo/api_model.rs`; derive Debug, Clone, PartialEq, Eq, Serialize, Deserialize)
- `FieldType`: object, array, string, uuid, email, ipv4, integer, number, boolean, null, unknown. Strings use `detect_type`.
- `Shape { types: BTreeSet<FieldType>, seen: u32, fields: BTreeMap<String, Shape>, map: bool }`.
- `ObservedCall { method, url, query: Vec<String>, body: Option<Body>, body_unread }`.

**2. `shape_of(&Value) -> Option<Shape>`**
- Depth 4; deeper values give only their type. For an array, merge its first 20 elements into `fields`.
- At most 128 nodes, otherwise `None` (the answer is not learned).
- **Names:** `[A-Za-z_$][A-Za-z0-9_$-]{0,63}`, not a UUID, and not longer than 24 characters with a digit in it.
- One bad name, or at least two children that are all objects with equal non-empty key sets: `map = true` and no names from that object.

**3. Merge:** add counts, unite types, OR the flags. If a side exceeds 128 nodes, keep only its 128 smallest top-level names, without children, and set `truncated`; it stays that way. Keep the 1,000 smallest `OpKey`s. The result does not depend on order.

**4. Script calls** (`UrlVisitor`, all under `discover`)

| Call | Learned |
|---|---|
| `fetch(u, {method, body})` | the literal method; none given → GET |
| `axios.post/put/patch(u, {…})` | JSON body |
| `$.post`, `jQuery.post(u, {…})` | form body |
| `axios({…})`, `axios.request({…})` | `url`, `method`, `data` (JSON), `params` (query) |
| `$.ajax({…})` | `url`, `type` or `method`, `data` (form; JSON when `JSON.stringify`) |
| `body:` | `JSON.stringify({…})` → JSON; `new URLSearchParams({…})` → form |

- A property gives its name and the type of a literal; anything else is `unknown`. A spread or a computed key sets `body_unread`.
- An identifier is resolved only when the script binds that name **exactly once**, to an object literal or a string constant. This also covers `` `${API}/users` `` and `API + '/users'`.
- Options that cannot be read: keep today's GET endpoint, learn no call.
- With a readable method, `record_discovered` gets that method, so a POST is no longer fetched as a GET.
- `Hit` gets a `#[serde(default)]` field, because it crosses the child process (jsanalyze.rs:991).

**5. Transport:** `Discovered.calls` with `push_call`, charged to `AddressBudget` (address plus names); identical calls on one page count once. `WorkerOutput::Fetched` gets `learned: PageLearned { calls, answer }`.

**6. Answers** (`fetch_one`)
- Inside the ladder's `spawn_blocking`, before `ladder.run(&rctx)` (crawl.rs:2707). Only with `--evo` (new flag in `WorkerCtx`), 2xx, content type `application/json`, at most 1 MiB. Drop the parsed value before the ladder runs.
- `application/*+json` does not reach this path today (crawl.rs:2581). Add it to `is_js` under `discover` with `--evo`, otherwise as before.

**7. Forms:** in `absorb`. GET fields go to `query`; others go to a form body, or `multipart` when `is_multipart()`. Names and control kinds only.

**8. Projection** (end of `crawl_core`, before `Ok(report)`): skip an operation already listed with the same method, server and path.
- `params`: query names, `required: false`; plus `{id}` as a path parameter.
- JSON body only: `has_request_body`, `application/json`, and `request_body_schema` with every `required` false. A form body stays only in the model, because bizlogic sends any body as JSON (non_negative.rs:393). Operations known only from a form are not projected.
- `provenance`: `js-callsite` and/or `observed`. `reachable`: `answers > 0`.
- `status`: `Inferred` with an answer, otherwise `Unconfirmed`.

**9. Output:** `evo.api`, omitted when empty and included in `EvoProvenance::is_empty`. NDJSON record `api_operation`.

**10. `secretscan`:** extend the destructuring at report.rs:709. `redact` for origin and path, `redact_text` for names. If a name changes, remove it and set `map`.

**11. Resume:** nothing is stored. A resumed run lists what it learned itself, as with pages.

**12. Seeds:** remove `seed_op_genes` at crawl.rs:913. Keep `candidates`, which `--undoc-discovery` uses. Fixed-seed results of `discover` builds change; default builds do not.

**Tests, failing first** (`tests/discover_api_model.rs`, with `FixtureServer`)

| Name | Setup | Expected |
|---|---|---|
| `a_fetch_post_is_learned_and_not_fetched` | script posts `{name, role:'user'}` | POST with `name: unknown`, `role: string`; 0 requests to it |
| `an_array_answer_gives_its_fields` | `[{"id":1,"email":"a@b.co"}]` | `id` integer, `email` email |
| `a_field_missing_once_is_counted` | two items' answers, one without `x` | `answers` 2, `seen` 1 |
| `no_value_reaches_an_output` | unique values in answers and script | absent from JSON, NDJSON and logs |
| `keys_that_are_data_are_not_kept` | `{"a@b.co":{…}}`, `{"alice":{…},"bob":{…}}` with equal keys | `map`, no names |
| `ids_in_a_path_become_a_template` | `/u/7`, `/u/8`, `/u/${id}` | one operation `/u/{id}` |
| `the_model_is_equal_for_1_and_8_workers` | 50 addresses | byte-equal `evo.api` |
| `the_limits_hold` | 129 fields, 1,001 operations, 1 MiB + 1 | as in rules 2, 3 and 6 |
| `a_name_bound_twice_is_not_resolved` | two `const body` | `body_unread` |
| `scan_tests_a_learned_write` | saved surface, `authvuln`, permission given | POST with `role` sent, finding |
| `without_evo_nothing_changes` | no `--evo` | no `evo.api` |
| `a_secret_as_a_field_name_is_removed` | `secretscan` | name absent |

**Files:** new api_model.rs; evo/mod.rs, jsanalyze.rs, ladder.rs, crawl.rs, report.rs; `EvoProvenance` literals without `..` in report.rs (1228, 1423), tests/evo_value_gate.rs:588 and tests/dom_xss_two_axis_output.rs:102; README and ARCHITECTURE. About 750 source and 500 test lines. Also run the default-build and `cfg_coverage` tests.

# D. Choices for the user

1. **May a finding show the learned id in its request address?** Your rule says no, so the plan masks it. The cost: nobody can repeat an IDOR finding directly from the report. IDOR findings on crawled pages already show such ids. *I recommend yes, only in the finding's `request`.*
2. **Objects created in phase 5 stay on the target.** Deleting them needs `DELETE`, which is riskier. *I recommend never deleting, and stating the number of created objects in the report.*

# E. What stays impossible

- Knowing that a field is required, or every value it may take. We only see what was sent and answered.
- Knowing operations that no script, form, page, answer, description or guess names.
- Proving that an API does not exist. A server that answers everything alike stays `Unconfirmed`.
- Knowing whether a user *should* be allowed to set a field. We can prove that it persisted, not that this is wrong.
- Proving a create whose result appears nowhere, or only later.
- Recognising every key that is really data. `{"alice": 1}` looks like a field name.
- Reading bodies built by complex code. Not covered in this plan: XHR `send` bodies, `axios.create({baseURL})`, and values passed through functions.

### Critical Files for Implementation
- src/evo/api_model.rs (new)
- src/jsanalyze.rs
- src/crawl.rs
- src/evo/discover.rs
- src/detect/authvuln/mass_assignment.rs
