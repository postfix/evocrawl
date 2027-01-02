//! v11.0 P68 BIZLOGIC-07 — the cross-field consistency differential oracle.
//!
//! Detects a DECLARED inter-field invariant violation (e.g. `quantity * unitPrice ==
//! totalPrice`, `endDate >= startDate`) via a **solver-free declaration-driven typed-AST
//! eval** ([FORK:cross-field-solver] resolved in-band at P68 discuss → SHIP-FULL). The
//! declared relation is parsed into a small typed AST (sum-of-products equality OR a
//! two-field comparison), the boundary corpus is constructed so the relation is EXACTLY
//! violated (i128/`dec`-verified — never f64), and the probe rides the EXISTING
//! [`Harness::inject`] door through [`super::probe::differential_probe`] (single-field
//! value substitution into a body skeleton built from the P66 `request_body_schema`
//! carrier).
//!
//! **Unparseable relations ⇒ family `Unavailable` (never a guess).** Operators the parser
//! doesn't recognize (`/`, `%`, parens, functions) or fields not in the body schema ⇒ the
//! candidate is dropped; if NO candidate resolves ⇒ family `Unavailable`.
//!
//! Fires **Tentative** (acceptance-only; Firm deferred). CWE-20 (improper input validation).
//!
//! Replaces the P65 reserved `cross-field` detector (honest `Unavailable`) with a real oracle.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use parking_lot::Mutex;

use super::coverage::FamilyCoverage;
use super::op_index::OpIndex;
use super::probe::{differential_probe, build_candidate, LocusKind, ProbeOutcome, ProbeSpec};
use super::reserved::FAMILY_CROSS_FIELD;
use crate::capability::{CapabilityStatus, honest_status};
use crate::detect::Detector;
use crate::detect::candidate::Candidate;
use crate::detect::findings::{Confidence, Finding, Severity};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{BodyFieldSchema, DeclaredInvariant, InvariantKind};

/// Deterministic probe counter (SEC-13 hygiene — self-identifying, no captured secret/PII leak).
static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

// ── The typed-AST relation model (solver-free; integer/decimal-exact) ──────────

/// A comparison operator in a two-field relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Ge,
    Le,
    Gt,
    Lt,
    Eq,
    Ne,
}

/// A factor in a product term: a field reference or an integer literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Factor {
    Field(String),
    Lit(i128),
}

/// A product term: the product of one or more factors (`a * b * 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Term(Vec<Factor>);

/// An expression: a sum of product terms (`a * b + c * d`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expr(Vec<Term>);

impl Expr {
    /// Evaluate to an exact integer, given field→value bindings. `None` if a field is
    /// unbound or non-integer.
    fn eval_i128(&self, vals: &HashMap<String, i128>) -> Option<i128> {
        let mut acc: i128 = 0;
        for Term(factors) in &self.0 {
            let mut prod: i128 = 1;
            for f in factors {
                match f {
                    Factor::Lit(n) => prod = prod.checked_mul(*n)?,
                    Factor::Field(name) => prod = prod.checked_mul(*vals.get(name)?)?,
                }
            }
            acc = acc.checked_add(prod)?;
        }
        Some(acc)
    }

    /// The set of field names this expression references.
    fn fields(&self) -> Vec<String> {
        let mut out = Vec::new();
        for Term(factors) in &self.0 {
            for f in factors {
                if let Factor::Field(n) = f
                    && !out.contains(n)
                {
                    out.push(n.clone());
                }
            }
        }
        out
    }
}

/// A parsed cross-field relation: either an equality `<expr> == <field>` or a two-field
/// comparison `<fieldA> <op> <fieldB>`.
#[derive(Debug, Clone)]
enum CrossFieldRelation {
    /// `<expr> == out_field` — the output field must equal the expression's value.
    /// `out_field` is the field the probe varies (the "dependent" variable).
    Eq { expr: Expr, out_field: String },
    /// `<lhs_field> <op> <rhs_field>` — a two-field ordering/equality relation. `out_field`
    /// is the field the probe varies (the rhs for `>=`/`>`; the lhs for `<=`/`<`).
    Cmp {
        op: CmpOp,
        lhs_field: String,
        rhs_field: String,
        out_field: String,
    },
}

impl CrossFieldRelation {
    /// All field names referenced (inputs + output).
    fn all_fields(&self) -> Vec<String> {
        match self {
            CrossFieldRelation::Eq { expr, out_field } => {
                let mut v = expr.fields();
                if !v.contains(out_field) {
                    v.push(out_field.clone());
                }
                v
            }
            CrossFieldRelation::Cmp { lhs_field, rhs_field, .. } => {
                vec![lhs_field.clone(), rhs_field.clone()]
            }
        }
    }
}

/// Parse a declared relation string into a [`CrossFieldRelation`]. `None` ⇒ unparseable
/// (the family reports Unavailable; never a guess).
///
/// Supported shapes:
/// - `<expr> == <field>` | `<field> == <expr>` where `<expr>` is a sum-of-products of field
///   refs + integer literals (`a * b`, `a + b`, `2 * a + b`, …).
/// - `<fieldA> <op> <fieldB>` where `<op>` ∈ `{>=, <=, >, <, ==, !=}`.
///
/// Rejected (⇒ None): `/`, `%`, parentheses, function calls, unknown operators, relations
/// where neither side is a bare field name.
fn parse_relation(s: &str) -> Option<CrossFieldRelation> {
    let s = s.trim();
    // Try equality first (the `==` form). A bare-field-vs-expr equality is Eq; a
    // field-vs-field equality falls through to Cmp{Eq}.
    if let Some((lhs, rhs)) = split_top_eq(s) {
        let lt = lhs.trim();
        let rt = rhs.trim();
        // If one side is a bare field and the other is an expression ⇒ Eq.
        if let Some(expr) = parse_expr(lt)
            && is_bare_field(rt)
            && !is_trivial_field_expr(lt)
        {
            return Some(CrossFieldRelation::Eq { expr, out_field: rt.to_string() });
        }
        if let Some(expr) = parse_expr(rt)
            && is_bare_field(lt)
            && !is_trivial_field_expr(rt)
        {
            return Some(CrossFieldRelation::Eq { expr, out_field: lt.to_string() });
        }
        // field == field (both bare fields) ⇒ Cmp{Eq}.
        if is_bare_field(lt) && is_bare_field(rt) {
            return Some(CrossFieldRelation::Cmp {
                op: CmpOp::Eq,
                lhs_field: lt.to_string(),
                rhs_field: rt.to_string(),
                out_field: rt.to_string(),
            });
        }
        return None; // unparseable equality
    }
    // Try a two-field comparison operator.
    if let Some((op, lhs, rhs)) = split_top_cmp(s) {
        let lt = lhs.trim();
        let rt = rhs.trim();
        if is_bare_field(lt) && is_bare_field(rt) {
            // Vary the rhs for Ge/Gt (keep lhs fixed, push rhs down); the lhs for Le/Lt.
            let out_field = match op {
                CmpOp::Ge | CmpOp::Gt => rt.to_string(),
                CmpOp::Le | CmpOp::Lt => lt.to_string(),
                CmpOp::Eq | CmpOp::Ne => rt.to_string(),
            };
            return Some(CrossFieldRelation::Cmp {
                op,
                lhs_field: lt.to_string(),
                rhs_field: rt.to_string(),
                out_field,
            });
        }
        return None;
    }
    None
}

/// `true` iff `s` is a bare field name (alphanumeric + underscore, not a pure integer).
fn is_bare_field(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() {
        return false;
    }
    if s.parse::<i128>().is_ok() {
        return false; // a pure integer literal, not a field
    }
    s.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// `true` iff the expression text is a trivial single-field reference (so `a == b` should be
/// Cmp, not Eq with a one-field expr). An expr with ANY operator (`+`,`*`) or a literal is
/// non-trivial.
fn is_trivial_field_expr(s: &str) -> bool {
    let s = s.trim();
    !s.contains('+') && !s.contains('-') && !s.contains('*') && is_bare_field(s)
}

/// Split on the FIRST top-level `==` (there should be exactly one in an equality relation).
fn split_top_eq(s: &str) -> Option<(&str, &str)> {
    let idx = s.find("==")?;
    // Ensure it's not `>=`/`<=`/`!=` (those contain no `==` but be safe).
    Some((&s[..idx], &s[idx + 2..]))
}

/// Split on a top-level comparison operator (`>=`, `<=`, `!=`, `>`, `<`). Returns
/// `(op, lhs, rhs)`. Tries two-char operators before one-char.
fn split_top_cmp(s: &str) -> Option<(CmpOp, &str, &str)> {
    for (pat, op) in [(">=", CmpOp::Ge), ("<=", CmpOp::Le), ("!=", CmpOp::Ne)] {
        if let Some(idx) = s.find(pat) {
            return Some((op, &s[..idx], &s[idx + 2..]));
        }
    }
    for (pat, op) in [(">", CmpOp::Gt), ("<", CmpOp::Lt)] {
        if let Some(idx) = s.find(pat) {
            // Skip a leading `<` in `<field` (shouldn't happen after trim, but be safe).
            if idx == 0 {
                continue;
            }
            return Some((op, &s[..idx], &s[idx + 1..]));
        }
    }
    None
}

/// Parse a sum-of-products expression: `a * b + c * d - e`. Returns None on `/`, `%`, parens,
/// or any unrecognized token.
fn parse_expr(s: &str) -> Option<Expr> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.contains('/') || s.contains('%') || s.contains('(') || s.contains(')') {
        return None;
    }
    let mut terms = Vec::new();
    // Split on top-level + and -, preserving the sign. We split on `+` or `-` that is NOT
    // part of a negative literal at the start.
    let mut current = String::new();
    let mut sign: i128 = 1;
    let mut first = true;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if (c == '+' || c == '-') && !first {
            // Flush the current term.
            if let Some(t) = parse_term(&current, sign) {
                terms.push(t);
            } else {
                return None;
            }
            current.clear();
            sign = if c == '+' { 1 } else { -1 };
        } else {
            current.push(c);
        }
        first = false;
        i += 1;
    }
    if let Some(t) = parse_term(&current, sign) {
        terms.push(t);
    } else {
        return None;
    }
    if terms.is_empty() {
        return None;
    }
    Some(Expr(terms))
}

/// Parse a product term (`a * b * 2`), applying the leading `sign` to the first literal.
fn parse_term(s: &str, sign: i128) -> Option<Term> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let parts: Vec<&str> = s.split('*').map(str::trim).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut factors = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if let Ok(n) = p.parse::<i128>() {
            // Apply the term sign to the first literal (or wrap into a -1 factor if the first
            // factor is a field).
            let val = if i == 0 { n.checked_mul(sign)? } else { n };
            factors.push(Factor::Lit(val));
        } else if is_bare_field(p) {
            if i == 0 && sign == -1 {
                factors.push(Factor::Lit(-1));
            }
            factors.push(Factor::Field(p.to_string()));
        } else {
            return None; // unrecognized token (e.g. a decimal, a function)
        }
    }
    Some(Term(factors))
}

// ── The boundary corpus construction ──────────────────────────────────────────

/// The field-type hint from the body schema (integer / number / string-date).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldType {
    Integer,
    Number,
    StringDate,
    String,
}

/// Resolve a field's type from the body schema (if present).
fn field_type(schema: Option<&BodyFieldSchema>, field: &str) -> FieldType {
    if let Some(s) = schema
        && let Some(f) = s.properties.get(field)
    {
        return match f.field_type.as_str() {
            "integer" => FieldType::Integer,
            "number" => FieldType::Number,
            "string" if field.to_ascii_lowercase().contains("date") => FieldType::StringDate,
            _ => FieldType::String,
        };
    }
    // Heuristic default by name.
    if field.to_ascii_lowercase().contains("date") {
        FieldType::StringDate
    } else {
        FieldType::Integer
    }
}

/// Build the cross-field probe spec from a declared relation + the REST op's body schema.
/// Returns None if the relation is unparseable, the body is absent, or the output field
/// can't be resolved.
fn build_crossfield_spec(
    inv: &DeclaredInvariant,
    ops: &OpIndex<'_>,
) -> Option<ProbeSpec> {
    let op = ops.find(inv)?;
    if !op.has_request_body {
        return None; // body-absent ⇒ no cross-field skeleton ⇒ Unavailable (BIZLOGIC-07 SC3)
    }
    let obj = inv.constraint.as_object()?;
    let relation_str = obj.get("relation")?.as_str()?;
    let rel = parse_relation(relation_str)?;

    let schema = op.request_body_schema.as_ref();
    let all_fields = rel.all_fields();

    // Choose DISTINCT concrete values per field based on its type + position (distinct values
    // make the differential meaningful — avoids degenerate zero/identity products). The output
    // field's value is overwritten below (Eq) or chosen for the comparison (Cmp).
    let int_defaults = [2_i128, 10, 100, 7, 13];
    let mut field_vals: HashMap<String, String> = HashMap::new();
    let mut field_types: HashMap<String, FieldType> = HashMap::new();
    for (i, f) in all_fields.iter().enumerate() {
        let ft = field_type(schema, f);
        field_types.insert(f.clone(), ft);
        let v = match ft {
            FieldType::Integer => int_defaults[i % int_defaults.len()].to_string(),
            FieldType::Number => int_defaults[i % int_defaults.len()].to_string(),
            FieldType::StringDate => {
                // Distinct dates ascending by position.
                format!("2024-0{}-01", (i + 1).min(9))
            }
            FieldType::String => format!("v{i}"),
        };
        field_vals.insert(f.clone(), v);
    }

    match &rel {
        CrossFieldRelation::Eq { expr, out_field } => {
            // The output field must equal expr(inputs). Fix inputs at chosen values; compute
            // the valid output, then construct two DISTINCT invalid outputs.
            let input_vals: HashMap<String, i128> = field_vals
                .iter()
                .filter(|(k, _)| *k != out_field)
                .filter_map(|(k, v)| Some((k.clone(), v.parse::<i128>().ok()?)))
                .collect();
            // If any input is non-integer (a date/string), we can't eval ⇒ Unavailable.
            if input_vals.len()
                != all_fields
                    .iter()
                    .filter(|f| *f != out_field)
                    .count()
            {
                return None;
            }
            let valid = expr.eval_i128(&input_vals)?;
            let breach_a = valid.checked_add(979)?;
            let breach_b = valid.checked_add(878)?;
            debug_assert_ne!(breach_a, breach_b, "breach sentinels must be DISTINCT");
            debug_assert_ne!(
                breach_a, valid,
                "breach_a must violate the equality"
            );

            // Build the base body: all fields at their values, with out_field at `valid`.
            let mut body = serde_json::Map::new();
            for (k, v) in &field_vals {
                body.insert(k.clone(), json_value(field_types[k], v));
            }
            let out_type = field_types.get(out_field).copied().unwrap_or(FieldType::Integer);
            body.insert(out_field.clone(), json_value(out_type, &valid.to_string()));
            let base_body = serde_json::to_string(&serde_json::Value::Object(body)).ok()?;

            Some(ProbeSpec {
                field: out_field.clone(),
                locus_kind: LocusKind::Body,
                base_body,
                in_bounds: valid.to_string(),
                breach_a: breach_a.to_string(),
                breach_b: breach_b.to_string(),
                boundary_desc: format!("cross-field equality `{relation_str}` (i128-exact)"),
                schema: None,
                facts: Default::default(),
            })
        }
        CrossFieldRelation::Cmp { op, lhs_field, rhs_field, out_field } => {
            // A two-field comparison. Fix the non-output field; choose a valid baseline +
            // two DISTINCT violations for the output field.
            let (lhs_t, rhs_t) = (
                *field_types.get(lhs_field).unwrap_or(&FieldType::Integer),
                *field_types.get(rhs_field).unwrap_or(&FieldType::Integer),
            );
            let is_date = lhs_t == FieldType::StringDate || rhs_t == FieldType::StringDate;

            let (in_bounds, breach_a, breach_b, fixed_field, fixed_val) = if is_date {
                // Date comparison: out_field is the rhs for Ge/Gt (keep lhs fixed at a date,
                // push rhs BEFORE lhs); out_field is the lhs for Le/Lt.
                let lhs_date = "2024-06-15";
                match op {
                    CmpOp::Ge | CmpOp::Gt => {
                        // lhs >= rhs ⇒ violation when rhs > lhs. Fix lhs; vary rhs.
                        (lhs_date.to_string(), "2025-01-01".to_string(), "2024-12-31".to_string(), lhs_field.clone(), lhs_date.to_string())
                    }
                    CmpOp::Le | CmpOp::Lt => {
                        // lhs <= rhs ⇒ violation when lhs > rhs. Fix rhs; vary lhs.
                        (lhs_date.to_string(), "2025-01-01".to_string(), "2024-12-31".to_string(), rhs_field.clone(), lhs_date.to_string())
                    }
                    CmpOp::Ne => {
                        // `!=` is broken only by equality, one date. The two breaches are that date
                        // written two ways: equal to a server that compares dates, distinct to one
                        // that echoes the text.
                        ("2024-06-16".to_string(), lhs_date.to_string(), format!("{lhs_date}T00:00:00Z"), lhs_field.clone(), lhs_date.to_string())
                    }
                    CmpOp::Eq => {
                        // lhs == rhs ⇒ violation when they differ. Fix lhs; vary rhs.
                        (lhs_date.to_string(), "2023-01-01".to_string(), "2025-03-03".to_string(), lhs_field.clone(), lhs_date.to_string())
                    }
                }
            } else {
                // Integer comparison.
                let lhs_val: i128 = 10;
                match op {
                    CmpOp::Ge | CmpOp::Gt => {
                        // lhs >= rhs ⇒ violation when rhs > lhs. Fix lhs=10; vary rhs.
                        (10_i128.to_string(), 11.to_string(), 99.to_string(), lhs_field.clone(), lhs_val.to_string())
                    }
                    CmpOp::Le | CmpOp::Lt => {
                        // lhs <= rhs ⇒ violation when lhs > rhs. Fix rhs=10; vary lhs.
                        (10_i128.to_string(), 11.to_string(), 99.to_string(), rhs_field.clone(), lhs_val.to_string())
                    }
                    CmpOp::Eq => {
                        // lhs == rhs ⇒ violation when they differ. Fix lhs=10; vary rhs.
                        (10_i128.to_string(), 11.to_string(), 99.to_string(), lhs_field.clone(), lhs_val.to_string())
                    }
                    CmpOp::Ne => {
                        // lhs != rhs is broken only by equality, one number. The two breaches are that
                        // number written two ways ("10", "010"): equal to a server that compares
                        // numbers, distinct to a response that echoes the text.
                        (11_i128.to_string(), 10.to_string(), "010".to_string(), lhs_field.clone(), lhs_val.to_string())
                    }
                }
            };

            let mut body = serde_json::Map::new();
            let type_of = |f: &String| field_types.get(f).copied().unwrap_or(FieldType::Integer);
            body.insert(fixed_field.clone(), json_value(type_of(&fixed_field), &fixed_val));
            body.insert(out_field.clone(), json_value(type_of(out_field), &in_bounds));
            let base_body = serde_json::to_string(&serde_json::Value::Object(body)).ok()?;

            Some(ProbeSpec {
                field: out_field.clone(),
                locus_kind: LocusKind::Body,
                base_body,
                in_bounds,
                breach_a,
                breach_b,
                boundary_desc: format!("cross-field comparison `{relation_str}`"),
                schema: None,
                facts: Default::default(),
            })
        }
    }
}

/// The JSON value of a field of type `ft` holding `text`: a number for an integer or number field when
/// `text` reads as a JSON number (a server that takes only numbers is then tested; the probe sends the
/// text form after a refusal), text for everything else (`010`, dates).
fn json_value(ft: FieldType, text: &str) -> serde_json::Value {
    match (ft, text.parse::<i64>()) {
        (FieldType::Integer | FieldType::Number, Ok(n)) if n.to_string() == text => serde_json::Value::from(n),
        _ => serde_json::Value::String(text.to_string()),
    }
}

// ── The detector ──────────────────────────────────────────────────────────────

/// One oracle's observed coverage state.
#[derive(Default)]
struct Obs {
    /// What the probes concluded (for the coverage row).
    tally: super::probe::Tally,
    has_surface: bool,
    probed: bool,
    fired: bool,
}

/// The cross-field consistency oracle (BIZLOGIC-07).
pub struct CrossFieldDetector {
    specs: Mutex<super::probe::SpecStore<ProbeSpec>>,
    budgets: OnceLock<super::budget::FamilyBudgets>,
    obs: Mutex<Obs>,
}

impl CrossFieldDetector {
    pub fn new() -> Self {
        Self {
            specs: Mutex::new(Default::default()),
            budgets: OnceLock::new(),
            obs: Mutex::new(Obs::default()),
        }
    }

    fn budgets(&self) -> &super::budget::FamilyBudgets {
        self.budgets.get_or_init(super::budget::FamilyBudgets::with_defaults)
    }

    fn spend_probe(&self) -> bool {
        match self.budgets().probe_budget(FAMILY_CROSS_FIELD) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Default for CrossFieldDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for CrossFieldDetector {
    fn name(&self) -> &str {
        FAMILY_CROSS_FIELD
    }

    /// One candidate per sourced `CrossField` invariant with a parseable relation + a
    /// matching REST op that has a request body.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        let mut cands = Vec::new();
        let mut specs = self.specs.lock();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut unfilled: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut no_probe: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut blocked_money = 0usize;
        #[cfg_attr(not(feature = "proto"), allow(unused_mut))]
        let mut deleted = 0usize;
        #[cfg(feature = "proto")]
        let index = OpIndex::new(&surface.rest_operations, &surface.seed);
        #[cfg(feature = "proto")]
        let mut schemas = super::probe::SchemaCache::new();
        #[cfg(feature = "proto")]
        let soap = super::probe::soap_operation_names(surface);
        #[cfg(feature = "proto")]
        for inv in &surface.declared_invariants {
            if !matches!(inv.kind, InvariantKind::CrossField) {
                continue;
            }
            if super::probe::is_delete(inv) {
                deleted += 1;
                continue;
            }
            if super::probe::money_blocked(inv, &index) {
                blocked_money += 1;
                continue;
            }
            match build_crossfield_spec(inv, &index) {
                Some(mut spec) => {
                    let url = join_op_url(inv, &index);
                    let Some(url) = url else { continue };
                    if url.contains('{') {
                        // An unfilled variable in the address: no concrete resource, nothing is sent.
                        unfilled.push(format!("{} {}", inv.method.to_uppercase(), inv.path));
                        continue;
                    }
                    spec.schema = super::probe::share_schema(&mut schemas, &index, inv, &url);
                    spec.facts.unread = super::probe::body_unread(surface, &index, inv);
                    let candidate = build_candidate(&inv.method, &url, &spec);
                    let key = ProbeSpec::key(&inv.method, &url, &candidate.locus);
                    specs.insert(key, spec);
                    cands.push(candidate);
                }
                None => {
                    no_probe.push(super::probe::unprobed_rule(inv, &soap));
                }
            }
        }
        let _ = surface;
        {
            let mut o = self.obs.lock();
            o.has_surface = !cands.is_empty() || !unfilled.is_empty() || blocked_money > 0 || deleted > 0 || !no_probe.is_empty();
            o.tally.not_sent = unfilled;
            o.tally.money = blocked_money;
            o.tally.delete = deleted;
            o.tally.no_probe = no_probe;
        }
        // The reserved budget grows with the operations (a long surface is not left untested).
        let _ = self.budgets.set(super::budget::FamilyBudgets::for_operations(cands.len()));
        cands
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let key = ProbeSpec::key(&candidate.method, &candidate.url, &candidate.locus);
            let mut spec = {
                let mut specs = self.specs.lock();
                match specs.take(&key) {
                    Some(s) => s,
                    None => return Ok(Vec::new()),
                }
            };
            {
                self.obs.lock().probed = true;
            }
            let candidate = &spec.with_skeleton(candidate, &harness.config.destructive_blocklist);
            if self.obs.lock().tally.forbids(candidate, &spec.facts) {
                return Ok(Vec::new());
            }
            let me: &Self = self;
            let spend = move || me.spend_probe();
            let (outcome, sent) = differential_probe(harness, candidate, &spec, Box::new(spend)).await;
            self.obs.lock().tally.record(&outcome);
            if sent {
                self.obs.lock().tally.sent(candidate, &spec.facts);
            }
            match outcome {
                ProbeOutcome::Violation(b) => {
                    let (breach_a, _breach_b) = *b;
                    self.obs.lock().fired = true;
                    let id = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
                    Ok(vec![Finding {
                        kind: "cross-field-violation".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Tentative,
                        cwe: Some(20),
                        endpoint: candidate.endpoint_template.clone(),
                        param: format!("cross-field:{}", spec.field),
                        payload: format!(
                            "{} (sentinels {} / {})",
                            spec.boundary_desc, spec.breach_a, spec.breach_b
                        ),
                        evidence: format!(
                            "cross-field-violation (Tentative, acceptance-only): a request body \
                             VIOLATING the declared relation `{desc}` was ACCEPTED (2xx) — the \
                             output field `{field}` was set to `{breach_a}` (expected `{expected}`), \
                             while the valid baseline behaved; a DISTINCT violating value \
                             `{breach_b}` was also accepted and produced a DISTINCT response \
                             (sentinel-asymmetry — the server did NOT enforce the declared \
                             inter-field relation). Firm confirmation needs the destructive-gated \
                             persistence readback (v11.x). CWE-20. [probe#{id:x}]",
                            desc = spec.boundary_desc,
                            field = spec.field,
                            breach_a = spec.breach_a,
                            expected = spec.in_bounds,
                            breach_b = spec.breach_b,
                        ),
                        request: breach_a.request,
                    }])
                }
                ProbeOutcome::PolicyBlocked => {
                    self.obs.lock().tally.method += 1;
                    Ok(Vec::new())
                }
                ProbeOutcome::BudgetExhausted => {
                    self.obs.lock().tally.limit += 1;
                    Ok(Vec::new())
                }
                ProbeOutcome::Silence
                | ProbeOutcome::Coerced
                | ProbeOutcome::Inconclusive
                | ProbeOutcome::Cut
                | ProbeOutcome::OutOfScope
                | ProbeOutcome::AddressBlocked => Ok(Vec::new()),
                ProbeOutcome::Error(e) => Err(e),
            }
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        let obs = self.obs.lock();
        let refusal = if obs.fired { None } else { obs.tally.refusal_status() };
        let status = if !obs.has_surface {
            honest_status(true, false, false, false) // Unavailable
        } else if let Some(s) = refusal {
            s // the refusal table: Degraded, PolicyBlocked or Unassessed
        } else if !obs.fired && !obs.tally.complete() {
            CapabilityStatus::Unassessed // some probed candidates could not be tested
        } else {
            honest_status(false, false, false, obs.fired) // Supported | NotObserved
        };
        let note = if !obs.has_surface {
            "no sourced cross-field invariant (no --invariants declaration) — family Unavailable".to_string()
        } else if refusal.is_some() {
            format!("not every candidate could be tested: {}", obs.tally.summary())
        } else if obs.fired {
            obs.tally.annotate(
                "a request body violating the declared cross-field relation was accepted \
                 (acceptance-only Tentative; Firm deferred)",
            )
        } else if !obs.tally.complete() {
            format!("not every probed candidate could be tested: {}", obs.tally.summary())
        } else {
            obs.tally.no_violation_note(
                "probed valid + violating bodies; the endpoint enforced the relation (no violation)",
            )
        };
        vec![FamilyCoverage::new(FAMILY_CROSS_FIELD, status, obs.tally.with_left_out(note))]
    }
}

// ── Shared helpers ────────────────────────────────────────────────────────────

fn join_op_url(inv: &DeclaredInvariant, ops: &OpIndex<'_>) -> Option<String> {
    let op = ops.find(inv)?;
    Some(format!(
        "{}/{}",
        op.server.trim_end_matches('/'),
        op.path.trim_start_matches('/')
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::RestOperation;

    // ── Relation parser unit tests ──

    #[test]
    fn parse_product_equality() {
        let r = parse_relation("quantity * unitPrice == totalPrice").unwrap();
        match r {
            CrossFieldRelation::Eq { expr, out_field } => {
                assert_eq!(out_field, "totalPrice");
                let mut vals = HashMap::new();
                vals.insert("quantity".to_string(), 2_i128);
                vals.insert("unitPrice".to_string(), 10_i128);
                assert_eq!(expr.eval_i128(&vals), Some(20));
            }
            _ => panic!("expected Eq"),
        }
    }

    #[test]
    fn parse_sum_equality() {
        let r = parse_relation("a + b == total").unwrap();
        match r {
            CrossFieldRelation::Eq { expr, out_field } => {
                assert_eq!(out_field, "total");
                let mut vals = HashMap::new();
                vals.insert("a".to_string(), 3_i128);
                vals.insert("b".to_string(), 4_i128);
                assert_eq!(expr.eval_i128(&vals), Some(7));
            }
            _ => panic!("expected Eq"),
        }
    }

    #[test]
    fn parse_mixed_expr_equality() {
        let r = parse_relation("2 * qty + base == sum").unwrap();
        match r {
            CrossFieldRelation::Eq { expr, out_field } => {
                assert_eq!(out_field, "sum");
                let mut vals = HashMap::new();
                vals.insert("qty".to_string(), 5_i128);
                vals.insert("base".to_string(), 3_i128);
                assert_eq!(expr.eval_i128(&vals), Some(13)); // 2*5 + 3
            }
            _ => panic!("expected Eq"),
        }
    }

    #[test]
    fn parse_ge_comparison() {
        let r = parse_relation("endDate >= startDate").unwrap();
        match r {
            CrossFieldRelation::Cmp { op, lhs_field, rhs_field, out_field } => {
                assert_eq!(op, CmpOp::Ge);
                assert_eq!(lhs_field, "endDate");
                assert_eq!(rhs_field, "startDate");
                assert_eq!(out_field, "startDate"); // vary the rhs for Ge
            }
            _ => panic!("expected Cmp"),
        }
    }

    #[test]
    fn parse_field_eq_field_is_cmp() {
        let r = parse_relation("a == b").unwrap();
        match r {
            CrossFieldRelation::Cmp { op, .. } => assert_eq!(op, CmpOp::Eq),
            _ => panic!("field==field should be Cmp Eq"),
        }
    }

    #[test]
    fn division_is_unparseable() {
        assert!(parse_relation("a / b == c").is_none());
    }

    #[test]
    fn modulo_is_unparseable() {
        assert!(parse_relation("a % b == c").is_none());
    }

    #[test]
    fn parens_are_unparseable() {
        assert!(parse_relation("(a + b) == c").is_none());
    }

    #[test]
    fn no_operator_is_unparseable() {
        assert!(parse_relation("foo").is_none());
    }

    #[test]
    fn le_comparison_varies_lhs() {
        let r = parse_relation("startDate <= endDate").unwrap();
        match r {
            CrossFieldRelation::Cmp { op, out_field, .. } => {
                assert_eq!(op, CmpOp::Le);
                assert_eq!(out_field, "startDate"); // vary the lhs for Le
            }
            _ => panic!("expected Cmp"),
        }
    }

    // ── Spec construction ──

    fn mk_op(has_body: bool, schema: Option<BodyFieldSchema>) -> RestOperation {
        RestOperation {
            method: "POST".into(),
            path: "/orders".into(),
            server: "http://x".into(),
            params: vec![],
            has_request_body: has_body,
            request_body_media_types: vec![],
            security: vec![],
            provenance: vec!["observed".into()],
            reachable: true,
            mutating: true,
            request_body_schema: schema,
            answer_fields: Default::default(),
        }
    }

    fn mk_inv(relation: &str) -> DeclaredInvariant {
        DeclaredInvariant {
            method: "POST".into(),
            path: "/orders".into(),
            server: String::new(),
            field: "totalPrice".into(),
            kind: InvariantKind::CrossField,
            source: crate::surface::InvariantSource::Declared,
            constraint: serde_json::json!({"relation": relation}),
        }
    }

    #[test]
    fn build_spec_product_equality() {
        let inv = mk_inv("quantity * unitPrice == totalPrice");
        let ops = vec![mk_op(true, None)];
        let spec = build_crossfield_spec(&inv, &OpIndex::new(&ops, "")).unwrap();
        assert_eq!(spec.field, "totalPrice");
        assert_eq!(spec.locus_kind, LocusKind::Body);
        // quantity=2, unitPrice=10 ⇒ valid totalPrice=20.
        assert_eq!(spec.in_bounds, "20");
        assert_ne!(spec.breach_a, spec.breach_b);
        assert_ne!(spec.breach_a, "20");
        assert_ne!(spec.breach_b, "20");
    }

    #[test]
    fn build_spec_body_absent_is_none() {
        let inv = mk_inv("quantity * unitPrice == totalPrice");
        let ops = vec![mk_op(false, None)]; // no request body
        assert!(build_crossfield_spec(&inv, &OpIndex::new(&ops, "")).is_none());
    }

    #[test]
    fn build_spec_unparseable_is_none() {
        let inv = mk_inv("a / b == c");
        let ops = vec![mk_op(true, None)];
        assert!(build_crossfield_spec(&inv, &OpIndex::new(&ops, "")).is_none());
    }
}
