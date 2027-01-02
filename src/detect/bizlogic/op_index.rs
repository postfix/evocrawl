//! The operation of a declared invariant, found by its key.
//!
//! Each of the four detectors resolves several things for every invariant (the locus of the field,
//! the URL, the body skeleton), and each of them needs the REST operation of the invariant. Searching
//! all operations for each one costs time with the product of the numbers of invariants and
//! operations (60,000 operations took minutes). One index per call of `candidates` makes each lookup
//! constant.
//!
//! Several operations can share a method and a path: a page `GET /users` and the described
//! `GET /users` of an API below `/api`, or one operation seen on two hosts. An invariant that was
//! written for one of them names its address (`server`) and finds that one. An invariant without an
//! address (a user's `--invariants`) finds the described operation of its method and path first.

use std::collections::HashMap;

use crate::surface::{DeclaredInvariant, RestOperation};

/// Provenance of an operation that a description names at its own address (see `openapi.rs`).
const DESCRIBED: &str = "openapi-spec";
/// Provenance of an operation that took over what a description says of another host.
const DESCRIBED_ELSEWHERE: &str = "openapi-spec-other-host";

/// Operations by (lower-cased method, path), in the order given. Built once per call of `candidates`.
pub(super) struct OpIndex<'o> {
    /// For each operation also whether it is at the seed's origin.
    by_key: HashMap<(String, &'o str), Vec<(bool, &'o RestOperation)>>,
}

impl<'o> OpIndex<'o> {
    /// Index `ops` of a surface whose seed is `seed`.
    pub(super) fn new(ops: &'o [RestOperation], seed: &str) -> Self {
        let origin = |address: &str| url::Url::parse(address).ok().map(|url| url.origin());
        let seed = origin(seed);
        let mut by_key: HashMap<(String, &'o str), Vec<(bool, &'o RestOperation)>> = HashMap::with_capacity(ops.len());
        for op in ops {
            let at_seed = seed.is_some() && origin(&op.server) == seed;
            by_key.entry((op.method.to_ascii_lowercase(), op.path.as_str())).or_default().push((at_seed, op));
        }
        Self { by_key }
    }

    /// The operation of `inv`: same method (ignoring case) and the same path, and when the
    /// invariant names an address, the same server (no other operation is taken for it). Without an
    /// address: an operation at the seed's origin before one of any other host (the hosts are named
    /// by the target, and the scope starts at the seed); then
    /// the operation that a description names at its own address, then one that took over a
    /// description from another host, then any; among equals the one that was also seen (it is on
    /// the target), then the first in the given order.
    pub(super) fn find(&self, inv: &DeclaredInvariant) -> Option<&'o RestOperation> {
        let candidates = self.by_key.get(&(inv.method.to_ascii_lowercase(), inv.path.as_str()))?;
        if !inv.server.is_empty() {
            return candidates.iter().map(|(_, op)| *op).find(|op| op.server == inv.server);
        }
        candidates.iter().min_by_key(|(at_seed, op)| (!at_seed, rank(op))).map(|(_, op)| *op)
    }
}

/// Smaller is better; `min_by_key` keeps the first of equals.
fn rank(op: &RestOperation) -> (u8, bool) {
    let has = |tag: &str| op.provenance.iter().any(|p| p == tag);
    let described = if has(DESCRIBED) {
        0
    } else if has(DESCRIBED_ELSEWHERE) {
        1
    } else {
        2
    };
    let seen = op.provenance.iter().any(|p| !p.starts_with(DESCRIBED) && p != "discriminator-probe");
    (described, !seen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::{InvariantKind, InvariantSource};

    fn op(server: &str, path: &str, provenance: &[&str]) -> RestOperation {
        RestOperation {
            method: "GET".into(),
            path: path.into(),
            server: server.into(),
            params: Vec::new(),
            has_request_body: false,
            request_body_media_types: Vec::new(),
            security: Vec::new(),
            provenance: provenance.iter().map(|p| p.to_string()).collect(),
            reachable: false,
            mutating: false,
            #[cfg(feature = "proto")]
            request_body_schema: None,
            #[cfg(feature = "proto")]
            answer_fields: Default::default(),
        }
    }

    fn inv(server: &str, path: &str) -> DeclaredInvariant {
        DeclaredInvariant {
            method: "get".into(),
            path: path.into(),
            server: server.into(),
            field: "limit".into(),
            kind: InvariantKind::NumericBounds,
            source: InvariantSource::Declared,
            constraint: serde_json::Value::Null,
        }
    }

    #[test]
    fn an_invariant_with_an_address_finds_the_operation_at_that_address_only() {
        let ops = [op("http://t", "/users", &["observed"]), op("http://t/api", "/users", &["openapi-spec"])];
        let index = OpIndex::new(&ops, "");
        assert_eq!(index.find(&inv("http://t/api", "/users")).map(|o| o.server.as_str()), Some("http://t/api"));
        assert_eq!(index.find(&inv("http://t", "/users")).map(|o| o.server.as_str()), Some("http://t"));
        // an address that no operation has is no operation: nothing is sent to another one
        assert!(index.find(&inv("http://elsewhere", "/users")).is_none());
    }

    #[test]
    fn an_invariant_without_an_address_finds_the_described_operation_first() {
        // the observed one comes first in the list, as fusion sorts it
        let ops = [
            op("http://t", "/acc", &["js-callsite"]),
            op("http://other", "/acc", &["js-callsite", "openapi-spec-other-host"]),
            op("http://t/v1", "/acc", &["openapi-spec"]),
        ];
        let index = OpIndex::new(&ops, "");
        assert_eq!(index.find(&inv("", "/acc")).map(|o| o.server.as_str()), Some("http://t/v1"));
        // without a described one, the one that took a description over
        let ops = [op("http://t", "/acc", &["js-callsite"]), op("http://other", "/acc", &["js-callsite", "openapi-spec-other-host"])];
        assert_eq!(OpIndex::new(&ops, "").find(&inv("", "/acc")).map(|o| o.server.as_str()), Some("http://other"));
        // among described ones, one that was also seen; with nothing to tell them apart, the first
        let ops = [op("http://a", "/acc", &["openapi-spec"]), op("http://b", "/acc", &["observed", "openapi-spec"])];
        assert_eq!(OpIndex::new(&ops, "").find(&inv("", "/acc")).map(|o| o.server.as_str()), Some("http://b"));
        let ops = [op("http://a", "/acc", &["observed"]), op("http://b", "/acc", &["observed"])];
        assert_eq!(OpIndex::new(&ops, "").find(&inv("", "/acc")).map(|o| o.server.as_str()), Some("http://a"));
    }
}
