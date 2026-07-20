//! v12.0 P71 MULTISTEP-01 — user-declaration JSON parser for multi-step workflow flows.
//!
//! Pure parse, NO I/O. Parses a `--flows <path>` JSON file into a typed
//! [`crate::surface::DeclaredFlow`] vector with `source: FlowSource::Declared`. The user NEVER
//! carries a `source` field — the parser STAMPS `Declared` (the JSON IS the provenance; proving
//! the MULTISTEP-08 sourcing-honesty spine at the parser boundary, mirroring
//! `bizlogic::invariants::parse_declarations`). Invalid declarations are rejected with a clear
//! [`ParseError`] message — NEVER a silent drop.
//!
//! # Schema
//!
//! ```jsonc
//! {
//!   "flows": [
//!     {
//!       "id": "checkout",
//!       "steps": [
//!         { "id": "login",   "order": 0, "method": "POST", "url": "/login",
//!           "field": "user", "authTransition": true },
//!         { "id": "cart",    "order": 1, "method": "POST", "url": "/cart",
//!           "field": "item" },
//!         { "id": "checkout","order": 2, "method": "POST", "url": "/checkout",
//!           "field": "item", "privileged": true, "prerequisites": ["cart"],
//!           "witness": { "readbackUrl": "/orders" } },
//!         { "id": "confirm", "order": 3, "method": "POST", "url": "/confirm",
//!           "field": "confirm", "privileged": true, "prerequisites": ["checkout"] }
//!       ],
//!       "variants": [
//!         { "id": "guest", "steps": ["cart", "checkout", "confirm"] }
//!       ]
//!     }
//!   ]
//! }
//! ```
//!
//! `body` (optional, JSON base body) switches the step locus from `FormField` to `JsonBody`.
//! Deterministic output (sorted by flow id, then step order).

use serde_json::Value;

use crate::surface::{DeclaredFlow, FlowSource, FlowVariant, Step, WitnessSpec};

/// A user-declaration parse error — clear, actionable, never a silent drop. Carries a stable
/// string message (no internal types leak).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parse a `--flows <path>` JSON document into typed declared flows. The output is deterministic
/// (sorted by flow `id`; steps within a flow sorted by `order`). `source` is forced to `Declared`
/// — a user-supplied `source` field is IGNORED (provenance honesty: the JSON IS the declaration).
///
/// # Errors
///
/// Returns [`ParseError`] on:
/// - malformed JSON
/// - missing top-level `flows` array
/// - a flow/step missing a required field (`id`, `method`, `url`, `field`)
/// - a step whose `prerequisites` reference a non-existent step id
/// - a privileged step with no prerequisites (nothing to skip/reorder)
/// - duplicate step ids within a flow
/// - duplicate flow ids
pub fn parse_flows(json: &str) -> Result<Vec<DeclaredFlow>, ParseError> {
    let root: Value =
        serde_json::from_str(json).map_err(|e| ParseError(format!("invalid JSON: {e}")))?;
    let arr = root
        .get("flows")
        .ok_or_else(|| ParseError("missing top-level `flows` array".to_string()))?
        .as_array()
        .ok_or_else(|| ParseError("`flows` must be an array".to_string()))?;

    let mut out: Vec<DeclaredFlow> = Vec::with_capacity(arr.len());
    for (i, entry) in arr.iter().enumerate() {
        out.push(parse_flow(entry, i)?);
    }

    // Deterministic ordering (sorted by flow id). Steps within each flow are already sorted by
    // order during parse_one.
    out.sort_by(|a, b| a.id.cmp(&b.id));

    // Reject duplicate flow ids (ambiguous probe target).
    let mut seen_ids = std::collections::HashSet::new();
    for f in &out {
        if !seen_ids.insert(&f.id) {
            return Err(ParseError(format!("duplicate flow id `{}`", f.id)));
        }
    }

    Ok(out)
}

/// Parse one flow entry. `i` is the array index for error messages.
fn parse_flow(entry: &Value, i: usize) -> Result<DeclaredFlow, ParseError> {
    let ctx = |what: &str| format!("flows[{i}]: {what}");

    let id = entry
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `id` string")))?
        .to_string();
    if id.is_empty() {
        return Err(ParseError(ctx("`id` is empty")));
    }

    let steps_arr = entry
        .get("steps")
        .ok_or_else(|| ParseError(ctx("missing `steps` array")))?
        .as_array()
        .ok_or_else(|| ParseError(ctx("`steps` must be an array")))?;

    if steps_arr.is_empty() {
        return Err(ParseError(ctx("`steps` is empty (a flow needs at least one step)")));
    }

    let mut steps: Vec<Step> = Vec::with_capacity(steps_arr.len());
    for (j, step_entry) in steps_arr.iter().enumerate() {
        steps.push(parse_step(step_entry, i, j)?);
    }

    // Sort steps by declared order (deterministic).
    steps.sort_by_key(|s| s.order);

    // Validate step references: no duplicate ids; prerequisites reference existing step ids.
    let step_ids: std::collections::HashSet<&str> =
        steps.iter().map(|s| s.id.as_str()).collect();
    let mut seen_step_ids = std::collections::HashSet::new();
    for s in &steps {
        if !seen_step_ids.insert(s.id.as_str()) {
            return Err(ParseError(ctx(&format!(
                "duplicate step id `{}` within flow `{}`",
                s.id, id
            ))));
        }
        for prereq in &s.prerequisites {
            if !step_ids.contains(prereq.as_str()) {
                return Err(ParseError(ctx(&format!(
                    "step `{}` prerequisite `{}` references a non-existent step id",
                    s.id, prereq
                ))));
            }
        }
        // A privileged step with no prerequisites has nothing to skip/reorder — reject (a
        // privileged step MUST declare what it depends on, else the oracle has no probe target).
        if s.privileged && s.prerequisites.is_empty() {
            return Err(ParseError(ctx(&format!(
                "privileged step `{}` has no `prerequisites` — nothing to skip/reorder",
                s.id
            ))));
        }
    }

    // Parse optional variants.
    let variants = entry
        .get("variants")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| parse_variant(v, i))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or(Ok(Vec::new()))?;

    // Provenance honesty: stamp Declared regardless of any user-supplied `source` field.
    Ok(DeclaredFlow {
        id,
        source: FlowSource::Declared,
        steps,
        variants,
    })
}

/// Parse one step entry. `fi` is the flow index, `si` the step index (both for error messages).
fn parse_step(entry: &Value, fi: usize, si: usize) -> Result<Step, ParseError> {
    let ctx = |what: &str| format!("flows[{fi}].steps[{si}]: {what}");

    let id = entry
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `id` string")))?
        .to_string();
    if id.is_empty() {
        return Err(ParseError(ctx("`id` is empty")));
    }

    let order = entry
        .get("order")
        .and_then(Value::as_u64)
        .ok_or_else(|| ParseError(ctx("missing numeric `order`")))?
        as usize;

    let method = entry
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `method` string")))?
        .to_uppercase();
    if method.is_empty() {
        return Err(ParseError(ctx("`method` is empty")));
    }

    let url = entry
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `url` string")))?
        .to_string();
    if url.is_empty() {
        return Err(ParseError(ctx("`url` is empty")));
    }

    let field = entry
        .get("field")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `field` string (the injectable parameter)")))?
        .to_string();
    if field.is_empty() {
        return Err(ParseError(ctx("`field` is empty")));
    }

    let body = entry
        .get("body")
        .and_then(Value::as_str)
        .map(|s| s.to_string());

    let privileged = entry
        .get("privileged")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let prerequisites = entry
        .get("prerequisites")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let auth_transition = entry
        .get("authTransition")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let witness = entry
        .get("witness")
        .map(|w| parse_witness(w, &ctx))
        .transpose()?;

    Ok(Step {
        id,
        order,
        method,
        url,
        field,
        body,
        privileged,
        prerequisites,
        auth_transition,
        witness,
    })
}

/// Parse a `witness` object: requires `readbackUrl`.
fn parse_witness(entry: &Value, ctx: &impl Fn(&str) -> String) -> Result<WitnessSpec, ParseError> {
    let readback_url = entry
        .get("readbackUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("witness: missing `readbackUrl` string")))?
        .to_string();
    if readback_url.is_empty() {
        return Err(ParseError(ctx("witness: `readbackUrl` is empty")));
    }
    // P72 MULTISTEP-06: optional sinkClass — tells the chain-* detector which execution witness
    // to check at the sink. Validated against the 5 known classes; unknown ⇒ ParseError (never
    // a silent drop, mirroring the provenance-honesty spine).
    let sink_class = entry
        .get("sinkClass")
        .and_then(Value::as_str)
        .map(|s| s.to_string());
    if let Some(ref sc) = sink_class
        && !matches!(
            sc.as_str(),
            "sqli" | "cmdi" | "ssrf" | "redirect" | "authz"
        )
    {
        return Err(ParseError(ctx(&format!(
            "witness: `sinkClass` must be one of sqli|cmdi|ssrf|redirect|authz (got `{sc}`)"
        ))));
    }
    Ok(WitnessSpec {
        readback_url,
        sink_class,
    })
}

/// Parse a `variants` entry: requires `id` + `steps` array.
fn parse_variant(entry: &Value, fi: usize) -> Result<FlowVariant, ParseError> {
    let ctx = |what: &str| format!("flows[{fi}].variants: {what}");
    let id = entry
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `id` string")))?
        .to_string();
    if id.is_empty() {
        return Err(ParseError(ctx("`id` is empty")));
    }
    let steps = entry
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| ParseError(ctx("missing `steps` array")))?
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    Ok(FlowVariant { id, steps })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkout_flow() -> &'static str {
        r#"{
          "flows": [
            {
              "id": "checkout",
              "steps": [
                { "id": "login",    "order": 0, "method": "post", "url": "/login",
                  "field": "user", "authTransition": true },
                { "id": "cart",     "order": 1, "method": "POST", "url": "/cart",
                  "field": "item" },
                { "id": "checkout", "order": 2, "method": "POST", "url": "/checkout",
                  "field": "item", "privileged": true, "prerequisites": ["cart"],
                  "witness": { "readbackUrl": "/orders" } },
                { "id": "confirm",  "order": 3, "method": "POST", "url": "/confirm",
                  "field": "confirm", "privileged": true, "prerequisites": ["checkout"] }
              ],
              "variants": [
                { "id": "guest", "steps": ["cart", "checkout", "confirm"] }
              ]
            }
          ]
        }"#
    }

    #[test]
    fn parses_checkout_flow() {
        let flows = parse_flows(checkout_flow()).unwrap();
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.id, "checkout");
        assert_eq!(f.source, FlowSource::Declared);
        assert_eq!(f.steps.len(), 4);
        assert_eq!(f.steps[0].id, "login");
        assert_eq!(f.steps[0].order, 0);
        assert!(f.steps[0].auth_transition);
        assert!(!f.steps[0].privileged);
        assert_eq!(f.steps[2].id, "checkout");
        assert!(f.steps[2].privileged);
        assert_eq!(f.steps[2].prerequisites, vec!["cart"]);
        assert_eq!(
            f.steps[2].witness.as_ref().unwrap().readback_url,
            "/orders"
        );
        assert_eq!(f.variants.len(), 1);
        assert_eq!(f.variants[0].id, "guest");
    }

    #[test]
    fn method_is_uppercased() {
        let flows = parse_flows(checkout_flow()).unwrap();
        assert_eq!(flows[0].steps[0].method, "POST");
    }

    #[test]
    fn source_is_always_declared() {
        // Even if the user puts a "source" field, it's ignored (provenance honesty).
        let json = r#"{"flows":[{"id":"x","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f","privileged":true,"prerequisites":["b"]},{"id":"b","order":1,"method":"GET","url":"/b","field":"f"}]}],"source":"SpecDerived"}"#;
        let flows = parse_flows(json).unwrap();
        assert_eq!(flows[0].source, FlowSource::Declared);
    }

    #[test]
    fn body_switches_to_json_locus() {
        let json = r#"{"flows":[{"id":"x","steps":[
          {"id":"a","order":0,"method":"POST","url":"/a","field":"name","body":"{\"name\":\"x\"}","privileged":true,"prerequisites":["b"]},
          {"id":"b","order":1,"method":"POST","url":"/b","field":"q"}
        ]}]}"#;
        let flows = parse_flows(json).unwrap();
        assert!(flows[0].steps[0].body.is_some());
        assert!(flows[0].steps[1].body.is_none());
    }

    #[test]
    fn output_is_deterministic_sorted() {
        let json = r#"{"flows":[
          {"id":"z","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f"}]},
          {"id":"a","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f"}]}
        ]}"#;
        let flows = parse_flows(json).unwrap();
        assert_eq!(flows[0].id, "a");
        assert_eq!(flows[1].id, "z");
    }

    // ── Rejection paths (MULTISTEP-01: invalid declarations NEVER silently drop) ──

    #[test]
    fn rejects_missing_flows_key() {
        let e = parse_flows(r#"{"foo":[]}"#).unwrap_err();
        assert!(e.0.contains("missing top-level `flows`"));
    }

    #[test]
    fn rejects_flows_not_array() {
        let e = parse_flows(r#"{"flows":"x"}"#).unwrap_err();
        assert!(e.0.contains("must be an array"));
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(parse_flows("{not json").is_err());
    }

    #[test]
    fn rejects_flow_missing_id() {
        let e = parse_flows(r#"{"flows":[{"steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f"}]}]}"#).unwrap_err();
        assert!(e.0.contains("missing `id`"));
    }

    #[test]
    fn rejects_flow_empty_steps() {
        let e = parse_flows(r#"{"flows":[{"id":"x","steps":[]}]}"#).unwrap_err();
        assert!(e.0.contains("needs at least one step"));
    }

    #[test]
    fn rejects_step_missing_required_field() {
        let e = parse_flows(r#"{"flows":[{"id":"x","steps":[{"id":"a","order":0,"method":"GET","field":"f"}]}]}"#).unwrap_err();
        assert!(e.0.contains("missing `url`"));
    }

    #[test]
    fn rejects_prerequisite_nonexistent() {
        let e = parse_flows(r#"{"flows":[{"id":"x","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f","privileged":true,"prerequisites":["nope"]}]}]}"#).unwrap_err();
        assert!(e.0.contains("non-existent step id"));
    }

    #[test]
    fn rejects_privileged_without_prerequisites() {
        let e = parse_flows(r#"{"flows":[{"id":"x","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f","privileged":true}]}]}"#).unwrap_err();
        assert!(e.0.contains("no `prerequisites`"));
    }

    #[test]
    fn rejects_duplicate_step_id() {
        let e = parse_flows(r#"{"flows":[{"id":"x","steps":[
          {"id":"a","order":0,"method":"GET","url":"/a","field":"f"},
          {"id":"a","order":1,"method":"GET","url":"/b","field":"f"}
        ]}]}"#).unwrap_err();
        assert!(e.0.contains("duplicate step id"));
    }

    #[test]
    fn rejects_duplicate_flow_id() {
        let e = parse_flows(r#"{"flows":[
          {"id":"x","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f"}]},
          {"id":"x","steps":[{"id":"a","order":0,"method":"GET","url":"/a","field":"f"}]}
        ]}"#).unwrap_err();
        assert!(e.0.contains("duplicate flow id"));
    }

    #[test]
    fn rejects_witness_missing_readback_url() {
        let e = parse_flows(r#"{"flows":[{"id":"x","steps":[
          {"id":"a","order":0,"method":"POST","url":"/a","field":"f","privileged":true,"prerequisites":["b"],"witness":{}},
          {"id":"b","order":1,"method":"POST","url":"/b","field":"f"}
        ]}]}"#).unwrap_err();
        assert!(e.0.contains("missing `readbackUrl`"));
    }

    #[test]
    fn empty_flows_array_parses_to_empty_vec() {
        let v = parse_flows(r#"{"flows":[]}"#).unwrap();
        assert!(v.is_empty());
    }

    #[test]
    fn flow_with_no_privileged_steps_parses() {
        // A flow with only non-privileged steps (context-only) is valid — the oracle just has
        // no probe targets (NotObserved coverage).
        let json = r#"{"flows":[{"id":"browse","steps":[
          {"id":"home","order":0,"method":"GET","url":"/","field":"q"},
          {"id":"search","order":1,"method":"GET","url":"/search","field":"q"}
        ]}]}"#;
        let flows = parse_flows(json).unwrap();
        assert_eq!(flows[0].steps.len(), 2);
        assert!(!flows[0].steps.iter().any(|s| s.privileged));
    }
}
