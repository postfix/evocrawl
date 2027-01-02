//! What `crawl --evo` learns about an API: the operations that scripts, forms and answers name,
//! with the names and types of their query, request body and answer fields.
//!
//! **No value is kept.** A [`Shape`] has no place for one: it holds names, types and counts. Ids in
//! a path are replaced by `{id}` before the path is stored.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::protocol::DiscoveryEvidence;
use crate::surface::{BodyFieldSchema, Form, RestOperation, RestParam};

/// The type of a field. Strings are told apart as in [`crate::evo::discover::detect_type`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Object,
    Array,
    String,
    Uuid,
    Email,
    Ipv4,
    Integer,
    Number,
    Boolean,
    Null,
    Unknown,
}

/// The names and types of a value, without the value.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Shape {
    pub types: BTreeSet<FieldType>,
    /// How many of the observations had this field.
    pub seen: u32,
    /// The fields of an object, or of the elements of an array.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Shape>,
    /// The keys of the object are data: none of them is a field name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub map: bool,
    /// The merged observations had more than 128 nodes: only the 128 smallest names are kept,
    /// without their own fields.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
}

impl Shape {
    /// A value of the one type `ty`, seen once.
    pub fn of(ty: FieldType) -> Self {
        Self { types: BTreeSet::from([ty]), seen: 1, ..Self::default() }
    }

    /// Remove each name that `text` changes, and mark its object as one with data for keys.
    #[cfg(feature = "secretscan")]
    fn redact(&mut self, text: &dyn Fn(&mut String)) {
        // types and counts hold no text
        let Self { types: _, seen: _, fields, map, cut: _ } = self;
        let before = fields.len();
        fields.retain(|name, _| unchanged(name, text));
        *map |= fields.len() != before;
        fields.values_mut().for_each(|field| field.redact(text));
    }

    fn nodes(&self) -> usize {
        1 + self.fields.values().map(Shape::nodes).sum::<usize>()
    }

    /// Drop the names under objects whose keys are data. Done once, after all merging: a name is
    /// kept until then, so that the result does not depend on the order of the observations.
    fn drop_map_names(&mut self) {
        if self.map {
            self.fields.clear();
        }
        self.fields.values_mut().for_each(Shape::drop_map_names);
    }

    /// Add the types and fields of `other`, a part of the same observation: nothing is counted
    /// twice.
    fn unite(&mut self, other: Shape) {
        self.types.extend(other.types);
        self.map |= other.map;
        self.seen = self.seen.max(other.seen);
        for (name, field) in other.fields {
            self.fields.entry(name).or_default().unite(field);
        }
    }

    /// Add what `other` saw: the counts add up and the types unite, so the order does not matter.
    pub fn merge(&mut self, other: Shape) {
        self.add(other);
        // The union only grows, so whether it passes the limit does not depend on the order, and
        // a name that is dropped here is larger than 128 others and never comes back.
        if self.cut || self.nodes() > MAX_NODES {
            self.cut = true;
            while self.fields.len() > MAX_NODES {
                self.fields.pop_last();
            }
            self.fields.values_mut().for_each(|field| field.fields.clear());
        }
    }

    fn add(&mut self, other: Shape) {
        self.types.extend(other.types);
        self.map |= other.map;
        self.cut |= other.cut;
        self.seen = self.seen.saturating_add(other.seen);
        for (name, field) in other.fields {
            self.fields.entry(name).or_default().add(field);
        }
    }
}

/// Levels of an answer that are read; a deeper value gives only its type.
const MAX_DEPTH: usize = 4;
/// Nodes of one shape.
const MAX_NODES: usize = 128;
/// Elements of an array that are read.
const MAX_ELEMENTS: usize = 20;
/// Largest answer that is read.
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;
/// Operations that are kept of those that read, and of those that write: those with the smallest
/// keys. Each kind has its own limit, so that reads cannot push writes out.
const MAX_OPERATIONS: usize = 1000;
/// Query names of one operation: the smallest.
const MAX_QUERY_NAMES: usize = 128;
/// Longest path that is learned.
const MAX_PATH: usize = 2048;
/// Longest action of a form that is read.
const MAX_ACTION: usize = 2 * MAX_PATH;

/// Is `content_type` JSON?
pub fn is_json_media(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    essence == "application/json" || (essence.starts_with("application/") && essence.ends_with("+json"))
}

/// The shape of a JSON answer of at most [`MAX_ANSWER_BYTES`]; `None` when it is not learned.
pub fn answer_shape(content_type: &str, body: &str) -> Option<Shape> {
    if !is_json_media(content_type) || body.len() > MAX_ANSWER_BYTES {
        return None;
    }
    shape_of(&serde_json::from_str(body).ok()?)
}

/// The names and types of `value`; `None` when it has more than 128 nodes. Linear in the value.
pub fn shape_of(value: &serde_json::Value) -> Option<Shape> {
    let shape = value_shape(value, 0)?;
    (shape.nodes() <= MAX_NODES).then_some(shape)
}

fn value_shape(value: &serde_json::Value, depth: usize) -> Option<Shape> {
    use serde_json::Value;
    Some(match value {
        Value::Null => Shape::of(FieldType::Null),
        Value::Bool(_) => Shape::of(FieldType::Boolean),
        Value::Number(n) if n.is_f64() => Shape::of(FieldType::Number),
        Value::Number(_) => Shape::of(FieldType::Integer),
        Value::String(text) => Shape::of(string_type(text)),
        Value::Array(elements) => {
            let mut shape = Shape::of(FieldType::Array);
            if depth < MAX_DEPTH {
                for element in elements.iter().take(MAX_ELEMENTS) {
                    let element = value_shape(element, depth)?;
                    shape.map |= element.map;
                    for (name, field) in element.fields {
                        shape.fields.entry(name).or_default().unite(field);
                    }
                }
            }
            shape
        }
        Value::Object(object) => {
            let mut shape = Shape::of(FieldType::Object);
            if depth < MAX_DEPTH {
                if keys_are_data(object) {
                    shape.map = true;
                    return Some(shape);
                }
                if object.len() > MAX_NODES {
                    return None;
                }
                for (name, value) in object {
                    shape.fields.insert(name.clone(), value_shape(value, depth + 1)?);
                }
            }
            shape
        }
    })
}

/// A name of a field or a parameter, as code writes one: `[A-Za-z_$][A-Za-z0-9_$-]{0,63}`, not a
/// UUID and not a token. Anything else may be data.
pub fn is_field_name(text: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_$-".contains(&b);
    let start = |b: u8| b.is_ascii_alphabetic() || b"_$".contains(&b);
    text.len() <= 64
        && text.bytes().next().is_some_and(start)
        && text.bytes().all(plain)
        && !token_like(text)
        && !crate::surface::is_uuid(text)
}

/// Are the keys of `object` data rather than field names? One that is no field name says so, and so
/// do two or more members that are all objects with the same keys.
fn keys_are_data(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    if !object.keys().all(|key| is_field_name(key)) {
        return true;
    }
    // a generated key among members of one kind: all objects, or all scalars of one type
    let kind = |value: &serde_json::Value| (!value.is_array() && !value.is_null()).then(|| std::mem::discriminant(value));
    let mut kinds = object.values().map(kind);
    if let Some(Some(first)) = kinds.next()
        && kinds.all(|other| other == Some(first))
        && object.keys().any(|key| id_key(key))
    {
        return true;
    }
    let mut members = object.values().map(serde_json::Value::as_object);
    let Some(Some(first)) = members.next() else { return false };
    object.len() > 1 && !first.is_empty() && members.all(|m| m.is_some_and(|m| m.keys().eq(first.keys())))
}

/// The type of a string value.
pub fn string_type(text: &str) -> FieldType {
    use crate::evo::discover::{InferredType, detect_type};
    match detect_type(&serde_json::Value::from(text)) {
        InferredType::Uuid => FieldType::Uuid,
        InferredType::Email => FieldType::Email,
        InferredType::Ipv4 => FieldType::Ipv4,
        InferredType::Int | InferredType::String => FieldType::String,
    }
}

/// How a request body is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Media {
    Json,
    Form,
    Multipart,
}

/// A request body: its encoding and the shape of its fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Body {
    pub media: Media,
    pub shape: Shape,
}

impl Media {
    /// Which body is kept when an operation is sent in more than one encoding: the lowest.
    fn rank(self) -> u8 {
        match self {
            Media::Json => 0,
            Media::Multipart => 1,
            Media::Form => 2,
        }
    }
}

/// The request that `form` makes, by the names and kinds of its controls; never their values.
pub fn form_call(form: &Form) -> Option<ObservedCall> {
    let method = form.method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST") || form.action.len() > MAX_ACTION {
        return None;
    }
    let named = form.inputs.iter().filter(|input| is_field_name(&input.name));
    let (mut query, mut body) = (Vec::new(), None);
    if method == "GET" {
        query = named.map(|input| input.name.clone()).collect();
    } else {
        let mut shape = Shape::of(FieldType::Object);
        for input in named {
            let ty = match input.kind.to_ascii_lowercase().as_str() {
                "number" | "range" => FieldType::Number,
                "email" => FieldType::Email,
                "checkbox" => FieldType::Boolean,
                "file" => FieldType::Unknown,
                _ => FieldType::String,
            };
            shape.fields.insert(input.name.clone(), Shape::of(ty));
        }
        let media = if form.is_multipart() { Media::Multipart } else { Media::Form };
        body = Some(Body { media, shape });
    }
    Some(ObservedCall { method, url: form.action.to_string(), query, body, body_unread: false, host_assumed: false })
}

/// One request that a script or a form of a page makes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObservedCall {
    pub method: String,
    /// The address. It may hold an id: it is used in memory only and never stored as it is.
    pub url: String,
    pub query: Vec<String>,
    pub body: Option<Body>,
    /// Some of the body could not be read (a variable, a spread or a computed key).
    pub body_unread: bool,
    /// The script does not name the host: it is assumed to be the page's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_assumed: bool,
}

impl ObservedCall {
    /// The bytes of the address and of the names: what the call is charged with.
    pub(crate) fn stored_len(&self) -> usize {
        fn names(shape: &Shape) -> usize {
            shape.fields.iter().map(|(name, field)| name.len() + names(field)).sum()
        }
        self.url.len() + self.query.iter().map(String::len).sum::<usize>() + self.body.as_ref().map_or(0, |b| names(&b.shape))
    }
}

/// What one operation is known by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OpKey {
    pub origin: String,
    /// The path, with every id-like or placeholder segment as `{id}`.
    pub path: String,
    pub method: String,
}

/// What is known about one operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiOperation {
    /// `js-callsite`, `form`, `observed`.
    pub sources: BTreeSet<String>,
    /// Calls of scripts and forms (identical calls of one page count once).
    pub calls: u32,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub query: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body_unread: bool,
    /// Every call that was learned left the host unnamed, and no form or answer names it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_assumed: bool,
    /// JSON answers that were learned.
    pub answers: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Shape>,
    pub status: DiscoveryEvidence,
}

#[cfg(feature = "secretscan")]
fn unchanged(name: &str, text: &dyn Fn(&mut String)) -> bool {
    let mut shown = name.to_string();
    text(&mut shown);
    shown == name
}

impl ApiOperation {
    /// Add what `other` knows about the same operation.
    #[cfg(feature = "secretscan")]
    fn merge(&mut self, other: ApiOperation) {
        self.sources.extend(other.sources);
        self.calls = self.calls.saturating_add(other.calls);
        self.answers = self.answers.saturating_add(other.answers);
        self.body_unread |= other.body_unread;
        self.host_assumed &= other.host_assumed;
        add_query(&mut self.query, other.query.into_iter());
        if let Some(body) = other.body {
            self.add_body(body);
        }
        if let Some(shape) = other.response {
            self.add_response(shape);
        }
        self.status = if self.answers > 0 { DiscoveryEvidence::Inferred } else { DiscoveryEvidence::Unconfirmed };
    }

    /// Of bodies in several encodings, the one of the lowest rank is kept.
    fn add_body(&mut self, body: Body) {
        let known = self.body.get_or_insert_with(|| Body { media: body.media, shape: Shape::default() });
        if body.media.rank() < known.media.rank() {
            *known = Body { media: body.media, shape: Shape::default() };
        }
        if body.media == known.media {
            known.shape.merge(body.shape);
        }
    }

    fn add_response(&mut self, shape: Shape) {
        self.response.get_or_insert_with(Shape::default).merge(shape);
    }
}

/// The learned operations, in the order of their keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiModel {
    #[serde(default, with = "operation_list")]
    pub operations: BTreeMap<OpKey, ApiOperation>,
    /// A limit left calls, forms or operations out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// The keys of `operations` that read, and those that write, for the limits.
    #[serde(skip)]
    kinds: Kinds,
}

/// An index of the keys of a model while it is filled. It is not part of what the model says.
#[derive(Debug, Clone, Default)]
struct Kinds([BTreeSet<OpKey>; 2]);

impl PartialEq for Kinds {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Kinds {}

/// The description of a body that the detectors read. A type is given only when one was seen.
fn schema(shape: &Shape) -> BodyFieldSchema {
    let mut types = shape.types.iter().filter(|t| !matches!(t, FieldType::Null | FieldType::Unknown));
    let (first, second) = (types.next(), types.next());
    let format = match (first, second) {
        (Some(FieldType::Uuid), None) => Some("uuid"),
        (Some(FieldType::Email), None) => Some("email"),
        (Some(FieldType::Ipv4), None) => Some("ipv4"),
        _ => None,
    };
    let field_type = match (first, second) {
        (Some(FieldType::Object), None) => "object",
        (Some(FieldType::Array), None) => "array",
        (Some(FieldType::String | FieldType::Uuid | FieldType::Email | FieldType::Ipv4), None) => "string",
        (Some(FieldType::Integer), None) => "integer",
        (Some(FieldType::Number), None) => "number",
        (Some(FieldType::Boolean), None) => "boolean",
        (None, None) if shape.types.iter().eq([&FieldType::Null]) => "null",
        _ => "",
    };
    let fields: BTreeMap<String, BodyFieldSchema> = shape.fields.iter().map(|(name, field)| (name.clone(), schema(field))).collect();
    // the fields of an array are those of its elements
    let (properties, items) = if field_type == "array" {
        let element = Shape { types: BTreeSet::from([FieldType::Object]), fields: shape.fields.clone(), ..Shape::default() };
        (BTreeMap::new(), (!fields.is_empty()).then(|| Box::new(schema(&element))))
    } else {
        (fields, None)
    };
    BodyFieldSchema {
        field_type: field_type.to_string(),
        required: false,
        min: None,
        max: None,
        exclusive_min: None,
        exclusive_max: None,
        multiple_of: None,
        pattern: None,
        enum_values: Vec::new(),
        items,
        properties,
        read_only: false,
        example: None,
        format: format.map(str::to_string),
        min_length: None,
        max_length: None,
    }
}

/// The part of an answer that holds the fields of a record: its `data`, when that has fields and the
/// answer has no id of its own (an envelope, as `{"status": .., "data": ..}`), else the answer.
fn record_of(answer: &Shape) -> &Shape {
    let own_id = ["id", "_id", "uuid"].iter().any(|id| answer.fields.contains_key(*id));
    answer.fields.get("data").filter(|data| !own_id && !data.fields.is_empty()).unwrap_or(answer)
}

/// The operations are written as a list: each entry holds its key and what is known about it.
mod operation_list {
    use super::*;

    #[derive(Serialize)]
    struct Written<'a> {
        #[serde(flatten)]
        key: &'a OpKey,
        #[serde(flatten)]
        operation: &'a ApiOperation,
    }

    #[derive(Deserialize)]
    struct Read {
        #[serde(flatten)]
        key: OpKey,
        #[serde(flatten)]
        operation: ApiOperation,
    }

    pub fn serialize<S: serde::Serializer>(map: &BTreeMap<OpKey, ApiOperation>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(map.iter().map(|(key, operation)| Written { key, operation }))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<OpKey, ApiOperation>, D::Error> {
        // an entry with a method or a source that is never learned is not one of ours
        let known = |r: &Read| {
            ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&r.key.method.as_str())
                && r.operation.sources.iter().all(|s| ["js-callsite", "form", "observed"].contains(&s.as_str()))
        };
        Ok(Vec::<Read>::deserialize(d)?.into_iter().filter(known).map(|r| (r.key, r.operation)).collect())
    }
}

/// Longer than this, with a digit: a token, not a name.
const MAX_WORD: usize = 24;

/// Could `text` be a token or another generated value?
fn token_like(text: &str) -> bool {
    text.len() > MAX_WORD && text.bytes().any(|b| b.is_ascii_digit()) && !words(text)
}

/// Is `text` words that `-` or `_` join (`oauth2-authorization-server`)? Each is letters, with
/// digits only at its end.
fn words(text: &str) -> bool {
    let word = |part: &str| {
        let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
        !letters.is_empty() && part.len() <= MAX_WORD / 2 + 4 && letters.bytes().all(|b| b.is_ascii_alphabetic())
            || part.strip_prefix('v').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let parts: Vec<&str> = text.split(['-', '_']).collect();
    parts.len() > 1 && parts.iter().all(|part| word(part))
}

/// Could a key of an answer be a generated id: 12 or more characters that mix upper and lower case
/// letters and at least two separate runs of digits (`address2Line` has one)?
fn id_key(key: &str) -> bool {
    let has = |test: fn(&u8) -> bool| key.bytes().any(|b| test(&b));
    let digit_runs = key.split(|c: char| !c.is_ascii_digit()).filter(|run| !run.is_empty()).count();
    key.len() >= 12 && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && digit_runs > 1
}

/// Is this path segment an id, a token, an address of a person or an unfilled slot? A URL holds
/// the braces of a slot, and may hold an `@`, percent-encoded.
pub(crate) fn id_like(segment: &str) -> bool {
    crate::surface::is_dynamic(segment)
        || token_like(segment)
        || ["{", "%7B", "%7b", "@", "%40"].iter().any(|mark| segment.contains(mark))
}

fn add_query(query: &mut BTreeSet<String>, names: impl Iterator<Item = String>) {
    for name in names {
        query.insert(name);
        if query.len() > MAX_QUERY_NAMES {
            query.pop_last();
        }
    }
}

fn query_names(url: &Url) -> impl Iterator<Item = String> + '_ {
    url.query_pairs().map(|(name, _)| name.into_owned()).filter(|name| is_field_name(name))
}

/// The origin and the path template of `url`.
fn address(url: &Url) -> Option<(String, String)> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let path: Vec<&str> = url.path().split('/').map(|s| if id_like(s) { "{id}" } else { s }).collect();
    let path = path.join("/");
    (path.len() <= MAX_PATH).then(|| (url.origin().ascii_serialization(), path))
}

impl ApiModel {
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty() && !self.truncated
    }

    /// Withhold what holds a reported credential: `address` replaces an origin or a path, and a
    /// name that `text` changes is removed. Operations whose keys become equal are merged.
    #[cfg(feature = "secretscan")]
    pub fn redact(&mut self, address: &dyn Fn(&mut String), text: &dyn Fn(&mut String)) {
        let Self { operations, truncated: _, kinds: _ } = self;
        for (mut key, mut operation) in std::mem::take(operations) {
            // the method is one of HTTP
            let OpKey { origin, path, method: _ } = &mut key;
            address(origin);
            address(path);
            // fixed labels, counts and a status hold no text of the target
            let ApiOperation { sources: _, calls: _, query, body, body_unread: _, host_assumed: _, answers: _, response, status: _ } = &mut operation;
            query.retain(|name| unchanged(name, text));
            let shapes = body.iter_mut().map(|Body { media: _, shape }| shape).chain(response);
            shapes.for_each(|shape| shape.redact(text));
            match operations.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(operation);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => entry.get_mut().merge(operation),
            }
        }
    }

    /// Finish the model after the last observation.
    pub fn finalize(&mut self) {
        for op in self.operations.values_mut() {
            op.status = if op.answers > 0 { DiscoveryEvidence::Inferred } else { DiscoveryEvidence::Unconfirmed };
            let shapes = op.body.iter_mut().map(|b| &mut b.shape).chain(&mut op.response);
            shapes.for_each(Shape::drop_map_names);
        }
    }

    /// List the learned operations in `ops`, where the detectors read them. An operation that is
    /// listed with the same method, server and path stays as it is, and one that only a form names
    /// is left out: its form is tested as a form.
    ///
    /// Only a JSON body of a POST, PUT or PATCH is listed: a detector sends a listed body as JSON,
    /// and EvoCrawl sends no DELETE with a body. No field is marked required.
    pub fn project(&self, ops: &mut Vec<RestOperation>) {
        let listed: std::collections::HashSet<(String, String, String)> =
            ops.iter().map(|o| (o.method.clone(), o.server.clone(), o.path.clone())).collect();
        for (key, op) in &self.operations {
            let OpKey { origin, path, method } = key;
            if op.sources.iter().all(|s| s == "form") || listed.contains(&(method.clone(), origin.clone(), path.clone())) {
                continue;
            }
            let param = |name: &str, location: &str| RestParam {
                name: name.to_string(),
                location: location.to_string(),
                required: location == "path",
            };
            let slot = path.contains("{id}").then(|| param("id", "path"));
            let body = op.body.as_ref().filter(|b| b.media == Media::Json && ["POST", "PUT", "PATCH"].contains(&method.as_str()));
            ops.push(RestOperation {
                method: method.clone(),
                path: path.clone(),
                server: origin.clone(),
                params: slot.into_iter().chain(op.query.iter().map(|name| param(name, "query"))).collect(),
                has_request_body: body.is_some(),
                request_body_media_types: body.map(|_| "application/json".to_string()).into_iter().collect(),
                security: Vec::new(),
                provenance: {
                    let mut tags: Vec<String> = op.sources.iter().filter(|s| *s != "form").cloned().collect();
                    if op.host_assumed {
                        tags.push("host-assumed".to_string());
                        tags.sort();
                    }
                    tags
                },
                reachable: op.answers > 0,
                mutating: !["GET", "HEAD", "OPTIONS"].contains(&method.as_str()),
                request_body_schema: body.map(|b| schema(&b.shape)),
                answer_fields: body.map(|_| self.answer_fields(key)).unwrap_or_default(),
            });
        }
    }

    /// The top-level fields that answers showed of the resource that the write `write` is about,
    /// each with its type: those of the reads of its path, and, for a POST, which may create a
    /// record there, of the reads of one record below it.
    fn answer_fields(&self, write: &OpKey) -> BTreeMap<String, String> {
        let record = (write.method == "POST").then(|| format!("{}/{{id}}", write.path.trim_end_matches('/')));
        let reads = std::iter::once(write.path.clone()).chain(record).filter_map(|path| {
            let read = OpKey { origin: write.origin.clone(), path, method: "GET".to_string() };
            self.operations.get(&read)?.response.as_ref()
        });
        let mut fields = BTreeMap::new();
        for (name, shape) in reads.flat_map(|answer| &record_of(answer).fields) {
            let described = schema(shape);
            // an address says more than "string": it is the one of an account
            let ty = described.format.filter(|f| f == "email").unwrap_or(described.field_type);
            fields.insert(name.clone(), ty);
        }
        fields
    }

    /// The entry of the operation `method` at `url`.
    fn operation(&mut self, method: &str, url: &Url) -> Option<&mut ApiOperation> {
        let (origin, path) = address(url)?;
        let key = OpKey { origin, path, method: method.to_string() };
        if !self.operations.contains_key(&key) {
            let kind = &mut self.kinds.0[usize::from(!["GET", "HEAD", "OPTIONS"].contains(&method))];
            if kind.len() >= MAX_OPERATIONS {
                self.truncated = true;
                // the largest key of the kind makes room, unless the new one is larger still
                if kind.last().is_some_and(|last| *last < key) {
                    return None;
                }
                if let Some(last) = kind.pop_last() {
                    self.operations.remove(&last);
                }
            }
            kind.insert(key.clone());
        }
        Some(self.operations.entry(key).or_default())
    }

    /// Learn one JSON answer that a GET of `url` gave.
    pub fn add_answer(&mut self, url: &Url, shape: Shape) {
        let Some(op) = self.operation("GET", url) else { return };
        op.sources.insert("observed".to_string());
        op.host_assumed = false;
        op.answers = op.answers.saturating_add(1);
        add_query(&mut op.query, query_names(url));
        op.add_response(shape);
    }

    /// Learn one request that a script makes.
    pub fn add_call(&mut self, call: ObservedCall) {
        self.add_request(call, "js-callsite");
    }

    /// Learn one request that a form makes (see [`form_call`]).
    pub fn add_form(&mut self, call: ObservedCall) {
        self.add_request(call, "form");
    }

    fn add_request(&mut self, call: ObservedCall, source: &str) {
        let Ok(url) = Url::parse(&call.url) else { return };
        let Some(op) = self.operation(&call.method, &url) else { return };
        let first = op.calls == 0 && op.answers == 0;
        op.host_assumed = call.host_assumed && (first || op.host_assumed);
        op.sources.insert(source.to_string());
        op.calls = op.calls.saturating_add(1);
        add_query(&mut op.query, call.query.into_iter().filter(|name| is_field_name(name)));
        add_query(&mut op.query, query_names(&url));
        op.body_unread |= call.body_unread;
        if let Some(body) = call.body {
            op.add_body(body);
        }
    }
}
