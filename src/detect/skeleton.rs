//! The body skeleton: a JSON request body that a server is likely to accept, built from the schema
//! of an operation (learned from the site's scripts, or given by a description), with values of our
//! own. A test that sends it is not refused only because other fields are missing.

use std::collections::HashSet;

use serde_json::{Map, Number, Value};

use crate::destructive::has_blocked_word;
use crate::report::AttackSurface;
use crate::surface::{BodyFieldSchema, RestOperation};

/// Objects and arrays below the body.
const MAX_DEPTH: usize = 3;
/// Values of one body, and the bytes of its names and texts: a hostile description or script must
/// not make each of the many writes large.
pub(crate) const MAX_NODES: usize = 256;
const MAX_BYTES: usize = 8 * 1024;
/// Longest text of a description that is sent; a longer one gives the default.
const MAX_TEXT: usize = 256;

const TEXT: &str = "evo";

/// The account rule (amendment-2a-2.md and 2a-3): the body of a write leaves out, unless the schema
/// requires them, the fields that could change the account the scan is signed in with. These words
/// name a login credential or another identifier of the account (so does `format: email`).
const CREDENTIAL_WORDS: &[&str] = &[
    "pass", "pwd", "secret", "token", "key", "mail", "login", "username", "phone", "mobile", "otp", "totp", "mfa",
    "2fa", "pin", "answer", "recovery", "twofactor", "secondfactor", "authenticator", "webauthn", "u2f", "credential",
    "auth",
];

/// Whether the name is that of a credential: a word of [`CREDENTIAL_WORDS`], or `pw` at its end
/// (`pw`, `newPw`, `old_pw`).
pub(crate) fn is_credential(name: &str) -> bool {
    holds_word(name, CREDENTIAL_WORDS) || plain(name).ends_with("pw")
}

/// Words for a role or a right of an account (security-4-1).
const PRIVILEGE_WORDS: &[&str] = &["role", "admin", "permission", "privilege", "superuser", "staff", "scope"];

/// Whether the name is that of a role or a right. `group` counts only at the end of the name
/// (`group`, `userGroups`, `group_id`), so `groupName` does not.
pub fn is_privilege(name: &str) -> bool {
    let name = plain(name);
    PRIVILEGE_WORDS.iter().any(|word| name.contains(word))
        || ["group", "groups", "groupid", "groupids"].iter().any(|end| name.ends_with(end))
}

/// Whether a value of a role or right field names a strong role.
fn raises_rights(value: &str) -> bool {
    ["admin", "super", "root", "owner"].iter().any(|word| plain(value).contains(word))
}

/// Whether the address is that of a password, second factor or email operation: a write to it holds
/// the probed field alone (security-3-3). The long words match inside a path segment; `reset`, `otp`
/// and `mfa` only at an end of a word of it, so `/presets` and `/footprints` are not such addresses.
pub fn is_account_address(url: &str) -> bool {
    let path = url::Url::parse(url).map_or_else(|_| url.to_string(), |u| u.path().to_string());
    path.split('/').any(|segment| {
        let whole = plain(segment);
        // the words of `resetPassword`, `verify-otp`, `mfa_setup`
        let mut spaced = String::new();
        let mut lower = false;
        for c in segment.chars() {
            if !c.is_ascii_alphanumeric() || (lower && c.is_ascii_uppercase()) {
                spaced.push(' ');
            }
            lower = c.is_ascii_lowercase();
            if c.is_ascii_alphanumeric() {
                spaced.push(c.to_ascii_lowercase());
            }
        }
        ["password", "passwd", "pwd", "credential", "email", "mail", "2fa", "totp"].iter().any(|w| whole.contains(w))
            || spaced.split_whitespace().any(|word| {
                word.starts_with("reset") || ["otp", "mfa"].iter().any(|w| word.starts_with(w) || word.ends_with(w))
            })
    })
}

/// Segments of an address that name the scan's own account, or a session of it.
const OWN_ACCOUNT_SEGMENTS: &[&str] = &["me", "self", "my", "account", "profile", "settings", "login", "signin"];

/// The last path segment of these (after [`plain`]) makes a POST a mutation of an existing
/// resource, not a create, whatever the rest of the address (security-5-1).
const MUTATION_VERBS: &[&str] = &["edit", "update", "change", "modify", "save", "current"];

/// Whether a write creates a new resource, so it cannot change the account the scan is signed in
/// with: a POST to an address that is no password, second factor or email operation
/// ([`is_account_address`]), names no own account, does not end in a mutation verb
/// ([`MUTATION_VERBS`]), and does not end in the id of one record.
pub fn is_create(method: &str, url: &str) -> bool {
    let path = url::Url::parse(url).map_or_else(|_| url.to_string(), |u| u.path().to_string());
    let segments: Vec<String> = path.split('/').filter(|s| !s.is_empty()).map(plain).collect();
    let record = segments.last().is_some_and(|last| {
        // a number, or a uuid without its `-`
        last.bytes().all(|b| b.is_ascii_digit()) || (last.len() == 32 && last.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    let verb = segments.last().is_some_and(|last| MUTATION_VERBS.contains(&last.as_str()));
    method.eq_ignore_ascii_case("POST")
        && !is_account_address(url)
        && !record
        && !verb
        && !segments.iter().any(|segment| OWN_ACCOUNT_SEGMENTS.contains(&segment.as_str()))
}

/// The id of a just-created resource, read from its JSON response: a top-level or `data`-nested
/// `id`, `_id`, or `uuid` field. `None` when no such field is there (security review point 3).
pub fn created_id(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let id_in = |object: &serde_json::Map<String, serde_json::Value>| {
        ["id", "_id", "uuid"].iter().find_map(|key| {
            let found = object.get(*key)?;
            found.as_str().map(str::to_string).or_else(|| found.as_u64().map(|n| n.to_string()))
        })
    };
    let top = value.as_object().and_then(id_in);
    top.or_else(|| value.get("data")?.as_object().and_then(id_in))
}

/// The body of `op` that the model learned from the scripts of the site: whether it was only partly
/// read. Without the model of `discover`: a body of an operation that scripts call and no
/// description lists is taken for a learned one; whether it was only partly read is not known.
#[cfg(not(feature = "discover"))]
pub fn learned_body(_: &AttackSurface, op: &RestOperation) -> Option<bool> {
    let described = op.provenance.iter().any(|tag| tag.starts_with("openapi-spec"));
    let called = op.provenance.iter().any(|tag| tag == "js-callsite");
    (called && !described && op.request_body_schema.is_some()).then_some(false)
}

/// The body that the model learned for `op`: whether it was only partly read.
#[cfg(feature = "discover")]
pub fn learned_body(surface: &AttackSurface, op: &RestOperation) -> Option<bool> {
    let origin = url::Url::parse(&op.server).ok()?.origin().ascii_serialization();
    let key = crate::evo::api_model::OpKey { origin, path: op.path.clone(), method: op.method.clone() };
    let learned = surface.evo.api.operations.get(&key)?;
    learned.body.as_ref().map(|_| learned.body_unread)
}

/// Words for the state of an account. A boolean is taken for state whatever its name.
const ACCOUNT_STATE_WORDS: &[&str] =
    &["active", "enabled", "verified", "locked", "status", "state", "banned", "suspended", "blocked", "archived"];

/// Whether the name is that of a role, a right or a state of an account: a value that a write of an
/// existing resource must not replace with a payload.
#[cfg(all(feature = "inject", feature = "proto"))]
pub(crate) fn changes_own_account(name: &str) -> bool {
    is_privilege(name) || holds_word(name, ACCOUNT_STATE_WORDS)
}

/// The field names that mass-assignment probes. A write carries only the one it probes, so the
/// skeleton leaves them out unless the schema requires them (U-2, amendment-2a-3.md).
pub const PROTECTED_FIELDS: &[&str] =
    &["role", "isAdmin", "is_admin", "admin", "owner_id", "user_id", "price", "account_balance"];

/// `name` in lower case without `_` and `-`, so that every spelling of a word matches.
pub fn plain(name: &str) -> String {
    name.chars().filter(|c| !matches!(c, '_' | '-')).map(|c| c.to_ascii_lowercase()).collect()
}

fn holds_word(name: &str, words: &[&str]) -> bool {
    let name = plain(name);
    words.iter().any(|word| name.contains(word))
}

/// Endings of English words in `id` that name no id, and whole words of that kind.
const NOT_ID_ENDINGS: &[&str] = &["valid", "paid", "void", "fluid", "android", "liquid", "rapid", "humid", "rigid", "squid", "hybrid"];
const NOT_ID_WORDS: &[&str] = &["bid", "aid", "lid", "kid", "grid", "acid", "raid"];

/// Names of another account or record, which the client does not choose.
const REFERENCE_WORDS: &[&str] = &[
    "owner", "assignee", "recipient", "parent", "user", "customer", "account", "member", "author", "creator", "sender",
    "tenant", "organization", "org", "team",
];

/// Names of an id that a server assigns, not a client: left out unless the schema requires the field
/// or describes it with an example or a bound (security-2-7), so a probe never sends a guessed id
/// such as `1`. `userID`, `userid` and `user-id` count; `valid` and `paid` do not.
fn is_id_name(name: &str) -> bool {
    let lower = plain(name);
    // a word of its own: `x_id`, `x-id`, `xId`, `xID`
    let lowered = name.to_ascii_lowercase();
    let marked = lowered.ends_with("_id") || lowered.ends_with("-id") || name.ends_with("Id") || name.ends_with("ID");
    // `createdBy`, `updated_by`, `approvedby`: who did something
    let by = ["_by", "-by", "edby"].iter().any(|end| lowered.ends_with(end)) || name.ends_with("By");
    marked
        || by
        || REFERENCE_WORDS.contains(&lower.as_str())
        || (lower.ends_with("id")
            && !NOT_ID_WORDS.contains(&lower.as_str())
            && !NOT_ID_ENDINGS.iter().any(|ending| lower.ends_with(ending)))
}

/// The node that gets the number, when `field` is an integer id or a list of them (judged on the name
/// of the list, without its plural `s`).
fn id_value<'a>(name: &str, field: &'a BodyFieldSchema) -> Option<&'a BodyFieldSchema> {
    match &field.items {
        Some(items) => {
            (items.field_type == "integer" && is_id_name(name.strip_suffix(['s', 'S']).unwrap_or(name))).then_some(items)
        }
        None => (field.field_type == "integer" && is_id_name(name)).then_some(field),
    }
}

/// Whether `field` is an id that the description neither requires nor gives a value or a bound for.
fn is_guessed_id(name: &str, field: &BodyFieldSchema) -> bool {
    !field.required
        && id_value(name, field).is_some_and(|value| !has_example_or_bound(field) && !has_example_or_bound(value))
}

/// Whether the account rule leaves `field` out of a write.
fn changes_account(name: &str, field: &BodyFieldSchema) -> bool {
    !field.required
        && (field.format.as_deref() == Some("email")
            || field.field_type == "boolean"
            || is_credential(name)
            || is_privilege(name)
            || holds_word(name, ACCOUNT_STATE_WORDS))
}

/// Whether a field that only answers show may be probed (`ty`: the type the answers gave it, or
/// `"email"`). Never a credential, an address, or an id or reference to a record. A write that is no
/// create ([`is_create`]) also keeps off the account state and every flag that is no role or right,
/// as its body does: it could lock, hide or delete the account that the scan is signed in with.
pub fn may_probe_answer_field(name: &str, ty: &str, create: bool) -> bool {
    let secret = ty == "email" || is_credential(name);
    let record = is_id_name(name) || is_id_name(name.strip_suffix(['s', 'S']).unwrap_or(name));
    let state = holds_word(name, ACCOUNT_STATE_WORDS) || (ty == "boolean" && !is_privilege(name));
    !secret && !record && (create || !state)
}

/// Whether `field` has an example or a numeric bound of its own: an id described this way is a real
/// value of the description, not a guess, so the id rule (security-2-7) does not apply to it.
fn has_example_or_bound(field: &BodyFieldSchema) -> bool {
    field.example.is_some()
        || field.min.is_some()
        || field.max.is_some()
        || field.exclusive_min.is_some()
        || field.exclusive_max.is_some()
}

/// `marker` (alphanumeric and `-`) as a hex string 12 characters wide, for the last group of a UUID:
/// every byte of `marker` becomes two hex digits, and the group keeps the LAST 12 of them (the end
/// of a [`crate::detect::findings::scan_marker`] is where its counter varies, so two markers differ
/// there even when their prefix and nonce do not).
fn marker_as_hex12(marker: &str) -> String {
    let hex: String = marker.bytes().map(|b| format!("{b:02x}")).collect();
    let hex = format!("{hex:0>12}");
    hex[hex.len() - 12..].to_string()
}

/// A body and what is missing from it.
#[derive(Debug, Clone, Default)]
pub struct Skeleton {
    pub body: Map<String, Value>,
    /// The scripts of the site send fields that could not be read.
    pub body_unread: bool,
    /// Fields that are not in the body: a blocked word in the name, a limit of size, a guessed id,
    /// another protected field, or the account rule.
    pub left_out: usize,
    /// An object or array below the depth limit is not in the body.
    pub depth_cut: bool,
    /// Dotted paths of the fields that the account rule left out (counted in `left_out` too).
    pub credential_left_out: Vec<String>,
    /// The body of a write holds a credential or email field that the schema requires.
    pub requires_credential: bool,
    /// Dotted paths of required role and right fields with no value that cannot raise the rights of
    /// the account: the body must not be sent.
    pub refused: Vec<String>,
    /// Dotted paths of required ids and references with no described value: any number would be a
    /// guess at another record, so the body must not be sent.
    pub guessed: Vec<String>,
}

impl Skeleton {
    pub fn is_incomplete(&self) -> bool {
        self.body_unread || self.left_out > 0 || self.depth_cut
    }

    /// The body with the members of the JSON object `text` set in it.
    pub fn with(mut self, text: &str) -> String {
        if let Ok(Value::Object(own)) = serde_json::from_str(text) {
            self.body.extend(own);
        }
        Value::Object(self.body).to_string()
    }
}

struct Builder<'a> {
    blocked: &'a [String],
    /// A value unique to this write (`None`: the same values for every body of the schema, as the
    /// repeated baselines of bizlogic need).
    unique: Option<&'a str>,
    /// This body is written to the server: the account rule applies, and the protected fields are
    /// left out.
    write: bool,
    /// The write creates a new resource (see [`create_skeleton`]).
    create: bool,
    /// The password of this body: a field that repeats it gets the same.
    password: Option<String>,
    /// The texts of this body so far: no two text fields get one value.
    texts: HashSet<String>,
    nodes: usize,
    bytes: usize,
    left_out: usize,
    depth_cut: bool,
    credential_left_out: Vec<String>,
    requires_credential: bool,
    refused: Vec<String>,
    guessed: Vec<String>,
    /// The value being built is a role or a right, or inside one.
    privileged: bool,
}

/// The skeleton of a body with the schema `schema`. A field whose name holds a word of `blocked` is
/// left out, as is a field that the description marks `readOnly`, and an integer id that the
/// description neither requires nor gives a value or a bound for (security-2-7). A body that is
/// written (`write`, every POST, PUT and PATCH) also leaves out, unless the schema requires them,
/// the fields of the account rule (see [`CREDENTIAL_WORDS`], [`ACCOUNT_STATE_WORDS`] and every
/// boolean, and the role and right names) and the [`PROTECTED_FIELDS`]; a caller that probes one of
/// these sets it afterwards. A required role or right field never gets a strong value
/// ([`Skeleton::refused`]), and a required id or reference without a described value is named in
/// [`Skeleton::guessed`].
/// `unique`: see [`Builder::unique`].
pub fn body_skeleton(
    schema: Option<&BodyFieldSchema>,
    body_unread: bool,
    blocked: &[String],
    write: bool,
    unique: Option<&str>,
) -> Skeleton {
    build(schema, body_unread, blocked, write, false, unique)
}

/// The skeleton of a write that creates a new resource ([`is_create`]): nothing of the account rule
/// is left out, so that a sign-up succeeds. A credential gets a value generated here, never one of
/// the description. The protected names, guessed ids and strong roles are treated as for any write.
pub fn create_skeleton(schema: Option<&BodyFieldSchema>, body_unread: bool, blocked: &[String], unique: &str) -> Skeleton {
    build(schema, body_unread, blocked, true, true, Some(unique))
}

fn build(
    schema: Option<&BodyFieldSchema>,
    body_unread: bool,
    blocked: &[String],
    write: bool,
    create: bool,
    unique: Option<&str>,
) -> Skeleton {
    let mut builder = Builder {
        create,
        password: None,
        blocked,
        unique,
        write,
        texts: HashSet::new(),
        nodes: MAX_NODES,
        bytes: MAX_BYTES,
        left_out: 0,
        depth_cut: false,
        credential_left_out: Vec::new(),
        requires_credential: false,
        refused: Vec::new(),
        guessed: Vec::new(),
        privileged: false,
    };
    let body = schema.map(|root| builder.object(root, 0, "")).unwrap_or_default();
    // a body that is no object (a list) is not built: a probed field cannot be added to it
    let not_an_object = schema.is_some_and(|root| root.items.is_some() || !matches!(root.field_type.as_str(), "object" | ""));
    Skeleton {
        body,
        body_unread,
        left_out: builder.left_out + usize::from(not_an_object),
        depth_cut: builder.depth_cut,
        credential_left_out: builder.credential_left_out,
        requires_credential: builder.requires_credential,
        refused: builder.refused,
        guessed: builder.guessed,
    }
}

impl Builder<'_> {
    /// Take one value of `bytes` from what a body may hold.
    fn take(&mut self, bytes: usize) -> bool {
        let fits = self.nodes > 0 && bytes <= self.bytes;
        if fits {
            self.nodes -= 1;
            self.bytes -= bytes;
        }
        fits
    }

    /// `prefix`: the dotted path of this object itself (empty at the top level), so a left-out field
    /// below the top level is named with its full path, not just its own name (N3, amendment-2a-2.md
    /// applies the credential and account-state rule at every depth, not only at depth 0).
    fn object(&mut self, schema: &BodyFieldSchema, depth: usize, prefix: &str) -> Map<String, Value> {
        let mut object = Map::new();
        let path_of = |name: &str| if prefix.is_empty() { name.to_string() } else { format!("{prefix}.{name}") };
        for (index, (name, field)) in schema.properties.iter().enumerate() {
            if self.nodes == 0 {
                self.left_out += schema.properties.len() - index;
                break;
            }
            if field.read_only {
                continue;
            }
            if self.write && !field.required && PROTECTED_FIELDS.iter().any(|p| plain(p) == plain(name)) {
                self.left_out += 1;
                continue;
            }
            if self.write && !self.create && changes_account(name, field) {
                self.left_out += 1;
                self.credential_left_out.push(path_of(name));
                continue;
            }
            if is_guessed_id(name, field) {
                self.left_out += 1;
                continue;
            }
            if has_blocked_word(name, self.blocked) || !self.take(name.len()) {
                self.left_out += 1;
                continue;
            }
            if self.write && field.required && (field.format.as_deref() == Some("email") || is_credential(name)) {
                self.requires_credential = true;
            }
            let unknown = |value: &BodyFieldSchema| {
                self.described(value).is_none()
                    && [&value.min, &value.max, &value.exclusive_min, &value.exclusive_max].iter().all(|b| b.is_none())
            };
            if self.write && field.required && id_value(name, field).is_some_and(unknown) {
                self.guessed.push(path_of(name));
            }
            let outer = self.privileged;
            self.privileged |= self.write && is_privilege(name);
            // a role of a new record that only a strong value could fill is not needed for the create
            if self.create && self.privileged && !field.required && self.has_no_weak_value(field) {
                self.privileged = outer;
                self.left_out += 1;
                continue;
            }
            if let Some(value) = self.value(field, depth + 1, &path_of(name)) {
                object.insert(name.clone(), value);
            }
            self.privileged = outer;
        }
        object
    }

    /// A value for `schema`; `None` for an object or array below the depth limit. `prefix`: the
    /// dotted path of `schema` itself, carried into a nested object's left-out field names.
    fn value(&mut self, schema: &BodyFieldSchema, depth: usize, prefix: &str) -> Option<Value> {
        let array = schema.field_type == "array" || schema.items.is_some();
        let object = !array && (schema.field_type == "object" || !schema.properties.is_empty());
        if (array || object) && depth > MAX_DEPTH {
            self.depth_cut = true;
            return None;
        }
        if array {
            let element = match &schema.items {
                Some(items) => self.value(items, depth + 1, prefix),
                None => Some(Value::from(self.unlike_the_others(TEXT.to_string(), None))),
            };
            return Some(Value::Array(element.into_iter().collect()));
        }
        if object {
            return Some(Value::Object(self.object(schema, depth, prefix)));
        }
        let name = prefix.rsplit('.').next().unwrap_or(prefix);
        if self.privileged && self.has_no_weak_value(schema) {
            self.refused.push(prefix.to_string());
        }
        let value = self.leaf(schema, name);
        let length = value.as_str().map_or(0, str::len);
        self.bytes = self.bytes.saturating_sub(length);
        Some(value)
    }

    /// For a role or right field: whether every value that could be sent might name a strong role:
    /// the enum list holds no weak value, or a number would be a guess.
    fn has_no_weak_value(&self, schema: &BodyFieldSchema) -> bool {
        schema.field_type != "boolean"
            && self.described(schema).is_none()
            && (!schema.enum_values.is_empty() || matches!(schema.field_type.as_str(), "integer" | "number"))
    }

    /// The value of the field `name`, which holds no fields.
    fn leaf(&mut self, schema: &BodyFieldSchema, name: &str) -> Value {
        if self.privileged && schema.field_type == "boolean" {
            return Value::Bool(false);
        }
        let secret = is_credential(name);
        // a new resource gets a credential of our own: never a value of the description (an enum or
        // an example may be real), even when one is given (security-5-2)
        if self.create
            && secret
            && !matches!(schema.field_type.as_str(), "integer" | "number" | "boolean" | "null")
            && schema.format.as_deref() != Some("email")
            && !plain(name).contains("mail")
        {
            return Value::from(self.credential(schema, name));
        }
        let described = self.described(schema);
        let at_sign = described.as_ref().is_some_and(|(value, _)| value.as_str().is_some_and(|v| v.contains('@')));
        let textual = match &described {
            Some((value, _)) => value.is_string(),
            None => !matches!(schema.field_type.as_str(), "integer" | "number" | "boolean" | "null"),
        };
        // an address is always one of our own, whatever gave the value
        if textual && (schema.format.as_deref() == Some("email") || plain(name).contains("mail") || at_sign) {
            return Value::from(self.address(schema.max_length));
        }
        match described {
            // the enum value is sent exactly as given, for every write (Q1)
            Some((value, true)) => value,
            Some((value, false)) => {
                // a value with a pattern or another format is what the server takes, as it stands
                let exact = schema.pattern.is_some()
                    || schema.format.as_deref().is_some_and(|f| !matches!(f, "uuid" | "ipv4"));
                let Value::String(text) = &value else { return value };
                match (self.unique, schema.format.as_deref()) {
                    // a uuid stays a uuid: one of our own per field
                    (Some(marker), Some("uuid")) => return Value::from(self.own_uuid(&marker_as_hex12(marker))),
                    (None, Some("uuid")) => {
                        let fresh = self.texts.insert(text.clone());
                        return if fresh { value } else { Value::from(self.own_uuid("000000000000")) };
                    }
                    (_, Some("ipv4")) => return value,
                    _ => {}
                }
                if exact && !secret {
                    // `new` and `repeat` never match, even with one example
                    let text = text.clone();
                    return Value::from(self.unlike_the_others(text, schema.max_length));
                }
                let text = match (self.unique, schema.format.as_deref()) {
                    (Some(marker), _) => text_with_suffix(text, marker, schema.max_length),
                    (None, _) => text.clone(),
                };
                Value::from(self.unlike_the_others(text, schema.max_length))
            }
            None => match default_value(schema, self.unique) {
                Value::String(text) if schema.format.as_deref() == Some("uuid") => {
                    // a length bound may have cut it; a whole one is made unlike the others
                    match text.strip_prefix("00000000-0000-4000-8000-").filter(|tail| tail.len() == 12) {
                        Some(tail) => Value::from(self.own_uuid(tail)),
                        None => Value::from(text),
                    }
                }
                Value::String(text) if schema.format.as_deref() != Some("ipv4") => {
                    Value::from(self.unlike_the_others(text, schema.max_length))
                }
                value => value,
            },
        }
    }

    /// A generated text for a credential: unlike the others of the body, except that every password
    /// of one body is the same (a sign-up repeats it). It ends in `Aa1!` for the usual password
    /// rules, and keeps its end when a length bound cuts it.
    fn credential(&mut self, schema: &BodyFieldSchema, name: &str) -> String {
        let password = holds_word(name, &["pass", "pwd"]) || plain(name).ends_with("pw");
        if password && let Some(chosen) = &self.password {
            return chosen.clone();
        }
        let marker = format!("{}Aa1!", self.unique.unwrap_or(TEXT));
        let plain_text = BodyFieldSchema { format: None, example: None, ..schema.clone() };
        let text = text_inside(&plain_text, Some(&marker));
        if password {
            self.password = Some(text.clone());
            self.texts.insert(text.clone());
            return text;
        }
        self.unlike_the_others(text, schema.max_length)
    }

    /// A uuid ending in `tail` that no other field of this body has.
    fn own_uuid(&mut self, tail: &str) -> String {
        let mut number = 0;
        loop {
            let uuid = format!("00000000-0000-4{number:03x}-8000-{tail}");
            if self.texts.insert(uuid.clone()) {
                return uuid;
            }
            number += 1;
        }
    }

    /// `text`, with a number appended when another field of this body has it already: a `new` and a
    /// `repeat` field of a password form never match (security-3-3).
    fn unlike_the_others(&mut self, text: String, max_length: Option<u64>) -> String {
        let text = if self.texts.contains(&text) {
            text_with_suffix(&text, &(self.texts.len() + 1).to_string(), max_length)
        } else {
            text
        };
        self.texts.insert(text.clone());
        text
    }

    /// An address of our own for this body, unlike the ones it already has.
    fn address(&mut self, max_length: Option<u64>) -> String {
        let local = self.unique.unwrap_or(TEXT);
        let mut address = email_value(local, max_length);
        if self.texts.contains(&address) {
            address = email_value(&format!("{local}{}", self.texts.len() + 1), max_length);
        }
        self.texts.insert(address.clone());
        address
    }

    /// The example of the description, else the first value of its `enum` list, without a blocked
    /// word; `true` when the value came from the enum list.
    fn described(&self, schema: &BodyFieldSchema) -> Option<(Value, bool)> {
        let usable = |value: &Value| {
            let text = value.as_str().map_or_else(|| value.to_string(), str::to_string);
            text.len() <= MAX_TEXT.min(self.bytes)
                && !has_blocked_word(&text, self.blocked)
                && !(self.privileged && raises_rights(&text))
        };
        let typed = |text: &String| match schema.field_type.as_str() {
            "integer" | "number" => text.parse::<Number>().map(Value::Number).ok(),
            "boolean" => text.parse::<bool>().map(Value::Bool).ok(),
            "null" => (text == "null").then_some(Value::Null),
            _ => Some(Value::from(text.clone())),
        };
        let example = schema.example.clone().filter(usable).map(|v| (v, false));
        example.or_else(|| schema.enum_values.iter().filter_map(typed).find(usable).map(|v| (v, true)))
    }
}

/// The value of our own for a field of this type, inside the bounds that the description gives.
/// `unique`: see [`body_skeleton`].
fn default_value(schema: &BodyFieldSchema, unique: Option<&str>) -> Value {
    match schema.field_type.as_str() {
        "integer" => whole_inside(schema),
        "number" => number_inside(schema),
        "boolean" => Value::Bool(false),
        "null" => Value::Null,
        _ => Value::String(text_inside(schema, unique)),
    }
}

/// The longest text, email address or uuid a description's bound allows (no more than [`MAX_TEXT`]).
fn length_limit(bound: Option<u64>) -> Option<usize> {
    bound.and_then(|n| usize::try_from(n).ok()).map(|n| n.min(MAX_TEXT))
}

/// A reserved, never-delivered domain of our own (Q2, amendment-2a-2.md; RFC 2606 reserves
/// `.invalid`). Every generated email uses it, never a real one.
const EMAIL_DOMAIN: &str = "evo.invalid";

/// `<local>@evo.invalid`. A `max_length` cuts the front of `local` (the end is where a marker
/// varies), never the domain; when no byte of `local` fits, the plain-text default is sent.
fn email_value(local: &str, max_length: Option<u64>) -> String {
    let full = format!("{local}@{EMAIL_DOMAIN}");
    let Some(most) = length_limit(max_length) else { return full };
    if full.len() <= most {
        return full;
    }
    let room = most.saturating_sub(1 + EMAIL_DOMAIN.len()); // 1 byte for '@'
    if room == 0 {
        return TEXT[..TEXT.len().min(most)].to_string();
    }
    // `local` is our own ASCII text
    format!("{}@{EMAIL_DOMAIN}", &local[local.len().saturating_sub(room)..])
}

/// `text` with `marker` appended, truncated to `max_length` by keeping the END of the result, so the
/// part of the marker that varies between writes survives even a tight limit (security-2-4(b)).
fn text_with_suffix(text: &str, marker: &str, max_length: Option<u64>) -> String {
    let mut combined = format!("{text}{marker}");
    if let Some(most) = length_limit(max_length)
        && combined.len() > most
    {
        let mut start = combined.len() - most;
        // an example may hold characters of several bytes: cut at the next boundary
        while !combined.is_char_boundary(start) {
            start += 1;
        }
        combined = combined[start..].to_string();
    }
    combined
}

fn text_inside(schema: &BodyFieldSchema, unique: Option<&str>) -> String {
    let neutral = match (schema.format.as_deref(), unique) {
        (Some("uuid"), Some(marker)) => format!("00000000-0000-4000-8000-{}", marker_as_hex12(marker)),
        (Some("uuid"), None) => "00000000-0000-4000-8000-000000000000".to_string(),
        (Some("ipv4"), _) => "192.0.2.1".to_string(),
        (_, Some(marker)) => marker.to_string(),
        (_, None) => TEXT.to_string(),
    };
    let mut text = neutral.clone();
    if let Some(least) = length_limit(schema.min_length) {
        while text.len() < least {
            text.push_str(TEXT);
        }
        text.truncate(least.max(neutral.len()));
    }
    if let Some(most) = length_limit(schema.max_length)
        && text.len() > most
    {
        if unique.is_some() {
            // keep the END of the text: the marker's varying part lives there, not at the front
            let start = text.len() - most;
            text = text[start..].to_string();
        } else {
            text.truncate(most);
        }
    }
    text
}

fn bound(text: &Option<String>) -> Option<f64> {
    text.as_deref().and_then(|t| t.parse().ok()).filter(|n: &f64| n.is_finite())
}

/// 1, or the nearest whole number that the bounds allow.
fn whole_inside(schema: &BodyFieldSchema) -> Value {
    // `as` saturates: a bound beyond an i64 gives its end
    let least = bound(&schema.exclusive_min)
        .map(|n| (n.floor() as i64).saturating_add(1))
        .max(bound(&schema.min).map(|n| n.ceil() as i64));
    let most = [
        bound(&schema.exclusive_max).map(|n| (n.ceil() as i64).saturating_sub(1)),
        bound(&schema.max).map(|n| n.floor() as i64),
    ]
    .into_iter()
    .flatten()
    .min();
    let value = least.map_or(1, |n| n.max(1));
    Value::from(most.map_or(value, |n| n.min(value)))
}

/// 1.5, or a number that the bounds allow.
fn number_inside(schema: &BodyFieldSchema) -> Value {
    let mut value = 1.5;
    if let Some(n) = bound(&schema.min).filter(|n| value < *n) {
        value = n;
    }
    if let Some(n) = bound(&schema.max).filter(|n| value > *n) {
        value = n;
    }
    let (low, high) = (bound(&schema.exclusive_min), bound(&schema.exclusive_max));
    if let Some(n) = low.filter(|n| value <= *n) {
        value = high.map_or(n + 1.0, |h| f64::midpoint(n, h));
    }
    if let Some(n) = high.filter(|n| value >= *n) {
        value = low.or(bound(&schema.min)).map_or(n - 1.0, |l| f64::midpoint(l, n));
    }
    Number::from_f64(value).map_or(Value::from(1.5), Value::Number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A schema node from its JSON; what is not given is absent.
    fn node(given: Value) -> BodyFieldSchema {
        let mut node = json!({"field_type": "", "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null, "properties": {}});
        node.as_object_mut().unwrap().extend(given.as_object().unwrap().clone());
        serde_json::from_value(node).unwrap()
    }

    fn object(fields: &[(&str, BodyFieldSchema)]) -> BodyFieldSchema {
        let mut root = node(json!({"field_type": "object"}));
        root.properties = fields.iter().map(|(name, field)| (name.to_string(), field.clone())).collect();
        root
    }

    fn of(given: Value) -> Value {
        let schema = object(&[("f", node(given))]);
        Value::Object(body_skeleton(Some(&schema), false, &[], false, None).body)["f"].clone()
    }

    #[test]
    fn each_type_has_a_value_of_our_own() {
        let table = [
            (json!({"field_type": "string"}), json!("evo")),
            (json!({"field_type": "string", "format": "uuid"}), json!("00000000-0000-4000-8000-000000000000")),
            (json!({"field_type": "string", "format": "email"}), json!("evo@evo.invalid")),
            (json!({"field_type": "string", "format": "ipv4"}), json!("192.0.2.1")),
            (json!({"field_type": "integer"}), json!(1)),
            (json!({"field_type": "number"}), json!(1.5)),
            (json!({"field_type": "boolean"}), json!(false)),
            (json!({"field_type": ""}), json!("evo")),
            (json!({"field_type": "null"}), json!(null)),
            (json!({"field_type": "array"}), json!(["evo"])),
            (json!({"field_type": "object"}), json!({})),
        ];
        for (schema, value) in table {
            assert_eq!(of(schema.clone()), value, "{schema}");
        }
    }

    #[test]
    fn an_example_an_enum_value_or_a_bound_wins() {
        let table = [
            (json!({"field_type": "string", "example": "Ada", "enum_values": ["b"]}), json!("Ada")),
            (json!({"field_type": "string", "enum_values": ["open", "paid"]}), json!("open")),
            (json!({"field_type": "integer", "enum_values": ["7"]}), json!(7)),
            (json!({"field_type": "boolean", "enum_values": ["true"]}), json!(true)),
            (json!({"field_type": "integer", "min": "18"}), json!(18)),
            (json!({"field_type": "integer", "max": "0"}), json!(0)),
            (json!({"field_type": "integer", "exclusive_min": "5"}), json!(6)),
            (json!({"field_type": "integer", "exclusive_max": "1"}), json!(0)),
            (json!({"field_type": "number", "min": "2.5"}), json!(2.5)),
            (json!({"field_type": "number", "max": "0.5"}), json!(0.5)),
            (json!({"field_type": "number", "exclusive_min": "2", "exclusive_max": "3"}), json!(2.5)),
            (json!({"field_type": "string", "min_length": 8}), json!("evoevoev")),
            (json!({"field_type": "string", "max_length": 2}), json!("ev")),
        ];
        for (schema, value) in table {
            assert_eq!(of(schema.clone()), value, "{schema}");
        }
    }

    #[test]
    fn nested_objects_end_at_depth_3_and_arrays_have_one_element() {
        let leaf = node(json!({"field_type": "integer"}));
        let level = |inner: BodyFieldSchema| object(&[("o", inner)]);
        let schema = level(level(level(level(leaf.clone()))));
        let skeleton = body_skeleton(Some(&schema), false, &[], false, None);
        assert_eq!(Value::Object(skeleton.body.clone()), json!({"o": {"o": {"o": {"o": 1}}}}));
        assert!(!skeleton.is_incomplete());
        let deeper = body_skeleton(Some(&level(schema)), false, &[], false, None);
        assert_eq!(Value::Object(deeper.body.clone()), json!({"o": {"o": {"o": {}}}}));
        assert!(deeper.depth_cut && deeper.is_incomplete());
        let mut list = node(json!({"field_type": "array"}));
        list.items = Some(Box::new(level(leaf)));
        let skeleton = body_skeleton(Some(&object(&[("list", list)])), false, &[], false, None);
        assert_eq!(Value::Object(skeleton.body), json!({"list": [{"o": 1}]}));
    }

    #[test]
    fn a_blocked_word_leaves_the_field_or_the_value_out() {
        let blocked = vec!["delete".to_string()];
        let schema = object(&[
            ("deleteAll", node(json!({"field_type": "boolean"}))),
            ("action", node(json!({"field_type": "string", "example": "delete", "enum_values": ["delete", "keep"]}))),
            ("id", node(json!({"field_type": "integer", "read_only": true}))),
        ]);
        let skeleton = body_skeleton(Some(&schema), false, &blocked, false, None);
        assert_eq!(Value::Object(skeleton.body.clone()), json!({"action": "keep"}));
        assert_eq!(skeleton.left_out, 1);
        assert!(skeleton.is_incomplete());
    }

    #[test]
    fn a_unique_marker_sets_the_default_text_email_and_uuid_but_not_a_described_enum_value() {
        let schema = object(&[
            ("plain", node(json!({"field_type": "string"}))),
            ("mail", node(json!({"field_type": "string", "format": "email"}))),
            ("id", node(json!({"field_type": "string", "format": "uuid"}))),
            ("kind", node(json!({"field_type": "string", "enum_values": ["open"]}))),
        ]);
        let a = body_skeleton(Some(&schema), false, &[], false, Some("evo1a2b3"));
        let b = body_skeleton(Some(&schema), false, &[], false, Some("evo4c5d6"));
        assert_eq!(a.body["plain"], json!("evo1a2b3"));
        assert_eq!(a.body["mail"], json!("evo1a2b3@evo.invalid"));
        assert_ne!(a.body["id"], b.body["id"], "{:?} vs {:?}", a.body["id"], b.body["id"]);
        assert!(a.body["id"].as_str().unwrap().starts_with("00000000-0000-4000-8000-"));
        assert_ne!(a.body["plain"], b.body["plain"]);
        assert_ne!(a.body["mail"], b.body["mail"]);
        // the described enum value is the same for every write: only our own default varies
        assert_eq!(a.body["kind"], json!("open"));
        assert_eq!(b.body["kind"], json!("open"));
    }

    /// Q1 (amendment-2a-2.md): an operator-supplied text or email example is unique per write too,
    /// so a described create with a unique field does not always collide with itself.
    #[test]
    fn a_unique_marker_also_varies_a_described_text_or_email_example() {
        let schema = object(&[
            ("username", node(json!({"field_type": "string", "example": "theUser"}))),
            ("email", node(json!({"field_type": "string", "format": "email", "example": "john@realmail.test"}))),
        ]);
        let a = body_skeleton(Some(&schema), false, &[], false, Some("evo1a2b3"));
        let b = body_skeleton(Some(&schema), false, &[], false, Some("evo4c5d6"));
        assert_ne!(a.body["username"], b.body["username"]);
        assert!(a.body["username"].as_str().unwrap().starts_with("theUser"));
        assert_ne!(a.body["email"], b.body["email"]);
        // the example's domain is never sent: every write lands on the reserved domain (Q2)
        assert!(a.body["email"].as_str().unwrap().ends_with("@evo.invalid"), "{:?}", a.body["email"]);
    }

    /// Q2 (amendment-2a-2.md): a tight `maxLength` shortens the local part of the generated address,
    /// never the domain; when even an empty local part would not fit, the plain-text default is sent.
    #[test]
    fn a_short_max_length_shortens_the_email_local_part_not_the_domain() {
        let roomy = node(json!({"field_type": "string", "format": "email", "max_length": 20}));
        let tight = node(json!({"field_type": "string", "format": "email", "max_length": 8}));
        let schema = object(&[("mail", roomy)]);
        let a = body_skeleton(Some(&schema), false, &[], false, Some("evo1a2b3"));
        assert!(a.body["mail"].as_str().unwrap().ends_with("@evo.invalid"));
        assert!(a.body["mail"].as_str().unwrap().len() <= 20);
        let schema = object(&[("mail", tight)]);
        let b = body_skeleton(Some(&schema), false, &[], false, Some("evo1a2b3"));
        assert_eq!(b.body["mail"], json!("evo"), "no room even for an empty local part: {:?}", b.body["mail"]);
    }

    #[test]
    fn a_credential_name_is_left_out_of_a_sensitive_body_unless_required() {
        let schema = object(&[
            ("name", node(json!({"field_type": "string"}))),
            ("password", node(json!({"field_type": "string"}))),
            ("email", node(json!({"field_type": "string", "required": true}))),
        ]);
        let skeleton = body_skeleton(Some(&schema), false, &[], true, None);
        assert_eq!(Value::Object(skeleton.body.clone()), json!({"email": "evo@evo.invalid", "name": "evo"}));
        assert_eq!(skeleton.credential_left_out, vec!["password".to_string()]);
        assert!(skeleton.is_incomplete());
        // a body that is not written keeps every field (every detector writes its bodies)
        let open = body_skeleton(Some(&schema), false, &[], false, None);
        assert_eq!(open.body.len(), 3);
        assert!(open.credential_left_out.is_empty());
    }

    /// The account rule: a non-required boolean and a field named for account state are left out of
    /// a written body unless required.
    #[test]
    fn a_write_leaves_out_booleans_and_state_words_unless_required() {
        let schema = object(&[
            ("name", node(json!({"field_type": "string"}))),
            ("newsletter", node(json!({"field_type": "boolean"}))),
            ("verified", node(json!({"field_type": "string"}))),
            ("required_flag", node(json!({"field_type": "boolean", "required": true}))),
        ]);
        let skeleton = body_skeleton(Some(&schema), false, &[], true, None);
        assert_eq!(Value::Object(skeleton.body.clone()), json!({"name": "evo", "required_flag": false}));
        assert_eq!(skeleton.credential_left_out, vec!["newsletter".to_string(), "verified".to_string()]);
        // a body that is not written keeps every field
        assert_eq!(body_skeleton(Some(&schema), false, &[], false, None).body.len(), 4);
    }

    /// security-2-7 (amendment-2a-2.md): an id a server assigns is never guessed; it is sent only
    /// when the schema requires it or describes it with an example or a bound.
    #[test]
    fn an_id_like_integer_is_left_out_unless_required_or_described() {
        let schema = object(&[
            ("id", node(json!({"field_type": "integer"}))),
            ("user_id", node(json!({"field_type": "integer"}))),
            ("ownerId", node(json!({"field_type": "integer"}))),
            ("valid", node(json!({"field_type": "integer"}))),
            ("required_id", node(json!({"field_type": "integer", "required": true}))),
            ("bounded_id", node(json!({"field_type": "integer", "min": "5"}))),
        ]);
        let skeleton = body_skeleton(Some(&schema), false, &[], false, None);
        assert_eq!(
            Value::Object(skeleton.body.clone()),
            json!({"valid": 1, "required_id": 1, "bounded_id": 5})
        );
        assert_eq!(skeleton.left_out, 3);
    }

    #[test]
    fn an_unread_body_is_incomplete_and_a_huge_schema_makes_a_small_body() {
        assert!(body_skeleton(None, true, &[], false, None).is_incomplete());
        let fields: Vec<(String, BodyFieldSchema)> =
            (0..10_000).map(|n| (format!("f{n}"), node(json!({"field_type": "string", "min_length": u64::MAX})))).collect();
        let mut schema = object(&[]);
        schema.properties = fields.into_iter().collect();
        let skeleton = body_skeleton(Some(&schema), false, &[], false, None);
        let text = Value::Object(skeleton.body).to_string();
        assert!(text.len() < 2 * MAX_BYTES && skeleton.left_out > 0, "{} bytes, {} left out", text.len(), skeleton.left_out);
    }

    /// The skeleton of one write, as the detectors ask for it for a POST.
    fn write(fields: &[(&str, Value)], unique: Option<&str>) -> Skeleton {
        let fields: Vec<(&str, BodyFieldSchema)> = fields.iter().map(|(name, given)| (*name, node(given.clone()))).collect();
        body_skeleton(Some(&object(&fields)), false, &[], true, unique)
    }

    fn sent_names(names: &[&str], given: Value) -> Vec<String> {
        let fields: Vec<(&str, Value)> = names.iter().map(|n| (*n, given.clone())).collect();
        write(&fields, None).body.keys().cloned().collect()
    }

    #[test]
    fn an_email_format_field_is_a_credential() {
        let skeleton = write(&[("contact", json!({"field_type": "string", "format": "email"}))], None);
        assert_eq!(skeleton.credential_left_out, vec!["contact".to_string()]);
    }

    #[test]
    fn every_spelling_of_a_credential_word_is_left_out() {
        let names = [
            "mail", "e_mail", "e-mail", "user-name", "UserName", "twofactor", "two_factor", "TWO-FACTOR", "secondFactor",
            "authenticator", "webauthn", "u2f", "credentials", "auth",
        ];
        assert_eq!(sent_names(&names, json!({"field_type": "string"})), Vec::<String>::new());
    }

    #[test]
    fn account_state_is_left_out_of_a_post_too() {
        let names = ["status", "state", "banned", "suspended", "blocked", "archived", "isActive", "verified"];
        assert_eq!(sent_names(&names, json!({"field_type": "string"})), Vec::<String>::new());
        assert_eq!(sent_names(&["newsletter"], json!({"field_type": "boolean"})), Vec::<String>::new());
    }

    #[test]
    fn an_id_is_recognised_in_every_spelling_and_in_an_array() {
        let ids = ["userID", "userid", "user-id", "CUSTOMER_ID", "owner", "assignee", "recipient", "parent"];
        assert_eq!(sent_names(&ids, json!({"field_type": "integer"})), Vec::<String>::new());
        let words = ["valid", "paid", "isPaid", "android"];
        assert_eq!(sent_names(&words, json!({"field_type": "integer"})).len(), words.len());
        let list = json!({"field_type": "array", "items": {"field_type": "integer", "required": false, "min": null,
            "max": null, "exclusive_min": null, "exclusive_max": null, "multiple_of": null, "pattern": null,
            "enum_values": [], "items": null, "properties": {}}});
        assert_eq!(sent_names(&["userIds", "user_ids", "ids", "owners"], list.clone()), Vec::<String>::new());
        assert_eq!(sent_names(&["counts"], list), vec!["counts".to_string()]);
    }

    #[test]
    fn the_other_protected_names_are_left_out_unless_required() {
        let names = ["role", "isAdmin", "is_admin", "admin", "owner_id", "user_id", "price", "account_balance"];
        assert_eq!(sent_names(&names, json!({"field_type": "string"})), Vec::<String>::new());
        assert_eq!(sent_names(&["role"], json!({"field_type": "string", "required": true})), vec!["role".to_string()]);
    }

    #[test]
    fn a_non_ascii_example_is_cut_at_a_character_boundary() {
        let given = json!({"field_type": "string", "max_length": 15, "example": "Zoë Müller"});
        let value = write(&[("name", given)], Some("evo1a2b001")).body["name"].clone();
        let text = value.as_str().unwrap();
        assert!(text.len() <= 15 && text.ends_with("evo1a2b001"), "{text}");
    }

    #[test]
    fn a_shortened_email_keeps_the_end_of_the_marker_or_gives_plain_text() {
        let mail = |most: u64, marker: &str| {
            let given = json!({"field_type": "string", "format": "email", "required": true, "max_length": most});
            write(&[("mail", given)], Some(marker)).body["mail"].clone()
        };
        let (a, b) = (mail(20, "evo1a2b3001"), mail(20, "evo1a2b3002"));
        assert!(a.as_str().unwrap().len() <= 20 && a.as_str().unwrap().ends_with("001@evo.invalid"), "{a}");
        assert_ne!(a, b);
        assert_eq!(mail(12, "evo1a2b3001"), json!("evo"));
    }

    #[test]
    fn an_email_from_an_example_or_an_enum_is_sent_on_the_reserved_domain() {
        let given = [
            json!({"field_type": "string", "format": "email", "required": true, "example": "john@realmail.test"}),
            json!({"field_type": "string", "format": "email", "required": true, "enum_values": ["ann@realmail.test"]}),
        ];
        for schema in given {
            for unique in [None, Some("evo1a2b3001")] {
                let value = write(&[("mail", schema.clone())], unique).body["mail"].clone();
                assert!(value.as_str().unwrap().ends_with("@evo.invalid"), "{unique:?}: {value}");
            }
        }
    }

    #[test]
    fn an_example_with_a_pattern_or_another_format_is_sent_as_described() {
        let dated = json!({"field_type": "string", "format": "other", "example": "2000-01-01"});
        let coded = json!({"field_type": "string", "pattern": "^[0-9]+$", "example": "123"});
        let skeleton = write(&[("day", dated), ("code", coded)], Some("evo1a2b3001"));
        assert_eq!(Value::Object(skeleton.body), json!({"day": "2000-01-01", "code": "123"}));
    }

    #[test]
    fn two_text_fields_of_one_body_never_get_one_value() {
        let text = json!({"field_type": "string", "required": true});
        let example = json!({"field_type": "string", "required": true, "example": "S3cret"});
        for unique in [None, Some("evo1a2b3001")] {
            for schema in [&text, &example] {
                let body = write(&[("new", schema.clone()), ("repeat", schema.clone())], unique).body;
                assert_ne!(body["new"], body["repeat"], "{unique:?}");
            }
        }
        // a bizlogic body is the same each time it is built
        assert_eq!(write(&[("new", text.clone()), ("repeat", text.clone())], None).body, write(&[("new", text.clone()), ("repeat", text)], None).body);
    }

    #[test]
    fn every_field_past_the_node_limit_is_counted() {
        let fields: Vec<(String, BodyFieldSchema)> = (0..300).map(|n| (format!("f{n:03}"), node(json!({"field_type": "string"})))).collect();
        let mut schema = object(&[]);
        schema.properties = fields.into_iter().collect();
        let skeleton = body_skeleton(Some(&schema), false, &[], false, None);
        assert_eq!(skeleton.body.len() + skeleton.left_out, 300);
    }

    #[test]
    fn a_nested_credential_is_left_out_and_named_with_its_path() {
        let inner = object(&[("password", node(json!({"field_type": "string"}))), ("city", node(json!({"field_type": "string"})))]);
        let skeleton = body_skeleton(Some(&object(&[("profile", inner)])), false, &[], true, None);
        assert_eq!(Value::Object(skeleton.body), json!({"profile": {"city": "evo"}}));
        assert_eq!(skeleton.credential_left_out, vec!["profile.password".to_string()]);
    }

    #[test]
    fn a_described_text_over_the_bound_is_not_sent() {
        let given = json!({"field_type": "string", "example": "a".repeat(MAX_TEXT + 1)});
        assert_eq!(of(given), json!("evo"));
    }

    #[test]
    fn a_body_that_is_a_list_is_incomplete() {
        let list = node(json!({"field_type": "array"}));
        assert!(body_skeleton(Some(&list), false, &[], false, None).is_incomplete());
    }

    // ── amendment-2a-4 ──

    fn sent(fields: &[(&str, Value)]) -> Value {
        Value::Object(write(fields, Some("evo1a2b001")).body)
    }

    #[test]
    fn a_privilege_field_is_left_out_unless_required() {
        let text = || json!({"field_type": "string", "enum_values": ["admin", "user"]});
        let number = || json!({"field_type": "integer"});
        let body = sent(&[("roles", text()), ("Role", number()), ("IsAdmin", number()), ("permission_level", number()),
            ("privileges", text()), ("is_superuser", number()), ("staffFlag", number()), ("scope", text()),
            ("group", text()), ("user_groups", text()), ("groupName", text()), ("Price", number()), ("UserID", number())]);
        assert_eq!(body.as_object().unwrap().keys().collect::<Vec<_>>(), ["groupName"], "{body}");
    }

    #[test]
    fn a_required_privilege_field_never_gets_a_stronger_value() {
        let body = sent(&[
            ("role", json!({"field_type": "string", "required": true, "example": "superadmin", "enum_values": ["ADMIN", "root", "owner", "member"]})),
            ("scopes", json!({"field_type": "array", "required": true, "items": {"field_type": "string", "required": false, "min": null,
                "max": null, "exclusive_min": null, "exclusive_max": null, "min_length": null, "max_length": null, "pattern": null,
                "enum_values": ["admin:all", "read"], "read_only": false, "write_only": false, "properties": {}, "items": null}})),
        ]);
        assert_eq!(body, json!({"role": "member", "scopes": ["read"]}));
    }

    #[test]
    fn a_reference_without_id_in_its_name_is_not_guessed() {
        let number = || json!({"field_type": "integer"});
        let items = json!({"field_type": "integer", "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "min_length": null, "max_length": null, "pattern": null, "enum_values": [],
            "read_only": false, "write_only": false, "properties": {}, "items": null});
        let mut fields: Vec<(&str, Value)> = ["user", "customer", "account", "member", "author", "creator", "sender", "tenant",
            "organization", "org", "team", "createdBy", "updated_by", "approvedby", "quantity", "lobby"]
            .into_iter().map(|n| (n, number())).collect();
        fields.push(("users", json!({"field_type": "array", "items": items})));
        let body = sent(&fields);
        assert_eq!(body, json!({"quantity": 1, "lobby": 1}));
    }

    #[test]
    fn a_required_mail_text_or_an_address_example_is_on_the_reserved_domain() {
        let body = sent(&[
            ("mail", json!({"field_type": "string", "required": true})),
            ("contact", json!({"field_type": "string", "example": "jane@realmail.test"})),
        ]);
        for field in ["mail", "contact"] {
            assert!(body[field].as_str().unwrap().ends_with("@evo.invalid"), "{body}");
        }
    }

    #[test]
    fn two_exact_examples_never_match() {
        let same = || json!({"field_type": "string", "pattern": ".*", "example": "Hunter22"});
        let body = sent(&[("new", same()), ("repeat", same())]);
        assert_ne!(body["new"], body["repeat"], "{body}");
    }

    #[test]
    fn a_singular_credential_or_a_pw_name_is_left_out() {
        let text = || json!({"field_type": "string"});
        let body = sent(&[("credential", text()), ("pw", text()), ("newPw", text()), ("old_pw", text()), ("name", text())]);
        assert_eq!(body.as_object().unwrap().keys().collect::<Vec<_>>(), ["name"], "{body}");
    }

    #[test]
    fn two_uuid_fields_stay_two_uuids() {
        let uuid = || json!({"field_type": "string", "format": "uuid", "example": "3fa85f64-5717-4562-b3fc-2c963f66afa6"});
        for unique in [Some("evo1a2b001"), None] {
            let body = write(&[("a", uuid()), ("b", uuid()), ("c", json!({"field_type": "string", "format": "uuid"}))], unique).body;
            let values: Vec<&str> = body.values().map(|v| v.as_str().unwrap()).collect();
            let is_uuid = |v: &&str| v.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && v.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit());
            assert!(values.iter().all(is_uuid), "{values:?}");
            assert_eq!(values.iter().collect::<HashSet<_>>().len(), 3, "{values:?}");
        }
    }
}
