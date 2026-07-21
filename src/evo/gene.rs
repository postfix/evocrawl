//! Gene / Sequence / Population model — the paper's genetic representation (EVO-01).
//!
//! Grounded in the NDSS 2025 EvoCrawl paper §III-B-1: a **gene** is a *(web-element,
//! interaction)* pair; a **chromosome / sequence** is an ordered list of genes with the
//! **submit buttons placed at the end**; the **population** is `{sequence, fitness}` pairs.
//!
//! [`ElementRef`] is deliberately opaque (a field name / selector identity) so both the
//! default HTTP-form backend (Phase 15) and the opt-in sidecar backend (Phase 19) fit the
//! same GA without changing this model. The GA core only ever *orders* and *compares*
//! element refs; it never interprets them.

use serde::{Deserialize, Serialize};

/// Abstract identity of an interactable element.
///
/// Default path: a form-field `name` / synthetic locus id. Sidecar path: a CSS selector
/// (the paper's exact element identity, §III-A). The GA treats it as an opaque key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ElementRef(pub String);

impl ElementRef {
    /// Wrap a raw element identity.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Borrow the underlying identity string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The interaction vocabulary — the "action" half of an (element, action) gene (§III-B-1).
///
/// Kept minimal and backend-agnostic. The default path realizes `TypeText`/`Select`/`Upload`/
/// `Submit` over HTTP form fields (multipart when a file field is present); the sidecar path adds
/// faithful DOM `Click` cascades. Remaining actions (hover/drag) are additive later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    /// Type a value into a text-like control.
    TypeText,
    /// Click a non-submit interactable element (link/button/handler trigger).
    Click,
    /// Choose an option in a `<select>`.
    Select,
    /// Attach a synthesized file to a `<input type=file>` control (multipart/form-data). A
    /// fill-class action (sorts **before** submit, like `TypeText`/`Select`); its value carries the
    /// synthesized `esm_upload{n}` canary filename resolved by [`super::default_executor::UploadGen`].
    Upload,
    /// Submit the enclosing form. Submit genes sort **last** within a sequence.
    Submit,
    /// Invoke a discovered protocol operation (v13.0 DISCOVER-04; `discover` feature only).
    ///
    /// A submit-class gene: its `ElementRef` names the operation as `"op:<adapter>:<op-id>"`
    /// (e.g. `"op:openapi:GET /users/{id}"`), and its `value` carries the serialized bindings
    /// (a JSON object string, e.g. `{"id":"42"}`). The executor realizes it via
    /// `ProtocolAdapter::synthesize` → `execute(msg, &Harness)` — the v6 adapter→harness path,
    /// unchanged (no new send-class/door). Schema-blind in P74 (explicit bindings); P75's
    /// `normalize` makes `synthesize` draw bindings from the inferred schema. Sorts last
    /// alongside `Submit` (submit-genes-last invariant preserved).
    #[cfg(feature = "discover")]
    Invoke,
}

impl Action {
    /// Is this a submit-class action (sorted last within a sequence)? Submit genes AND (under
    /// the `discover` feature) Invoke genes are submit-class (paper §III-B-1; DISCOVER-04).
    pub fn is_submit(self) -> bool {
        #[cfg(feature = "discover")]
        { matches!(self, Action::Submit | Action::Invoke) }
        #[cfg(not(feature = "discover"))]
        { matches!(self, Action::Submit) }
    }
}


/// A gene: an *(element, action)* pair plus an optional value (typed text / chosen option).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gene {
    /// The element this gene interacts with.
    pub element_ref: ElementRef,
    /// The interaction performed on it.
    pub action: Action,
    /// The value supplied (for `TypeText`/`Select`); `None` for value-less actions.
    pub value: Option<String>,
}

impl Gene {
    /// Construct a gene.
    pub fn new(element_ref: ElementRef, action: Action, value: Option<String>) -> Self {
        Self {
            element_ref,
            action,
            value,
        }
    }

    /// Is this a submit gene (ordered last within a sequence)?
    pub fn is_submit(&self) -> bool {
        self.action.is_submit()
    }
}

/// A chromosome: an ordered gene sequence with the **submit-genes-last** invariant.
///
/// The invariant is enforced on every mutating entry point ([`Sequence::new`],
/// [`Sequence::push`], [`Sequence::enforce_submit_last`]) via a **stable** partition, so
/// non-submit genes keep their relative order and submit genes keep theirs — deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Sequence {
    genes: Vec<Gene>,
}

impl Sequence {
    /// Build a sequence from genes, enforcing the submit-genes-last invariant.
    pub fn new(genes: Vec<Gene>) -> Self {
        let mut seq = Self { genes };
        seq.enforce_submit_last();
        seq
    }

    /// Borrow the genes in order (submit genes last).
    pub fn genes(&self) -> &[Gene] {
        &self.genes
    }

    /// Number of genes.
    pub fn len(&self) -> usize {
        self.genes.len()
    }

    /// Is the sequence empty?
    pub fn is_empty(&self) -> bool {
        self.genes.is_empty()
    }

    /// Append a gene, then re-enforce submit-genes-last.
    pub fn push(&mut self, gene: Gene) {
        self.genes.push(gene);
        self.enforce_submit_last();
    }

    /// Consume the sequence, returning its genes (submit genes last).
    pub fn into_genes(self) -> Vec<Gene> {
        self.genes
    }

    /// Stable-partition genes so all submit genes come last (paper §III-B-1). Idempotent.
    pub fn enforce_submit_last(&mut self) {
        // Stable sort by the submit flag: `false` (0) < `true` (1), so non-submit genes
        // keep their order and land first; submit genes keep their order and land last.
        self.genes.sort_by_key(|g| g.is_submit());
    }

    /// Does the submit-genes-last invariant currently hold (no submit before a non-submit)?
    pub fn submit_last_holds(&self) -> bool {
        let first_submit = self.genes.iter().position(Gene::is_submit);
        match first_submit {
            None => true,
            Some(i) => self.genes[i..].iter().all(Gene::is_submit),
        }
    }
}

/// A candidate paired with its fitness score (the population element, §III-B-1 `{seq, fitness}`).
///
/// Generic over the scored item so the same shape covers a `Sequence` (a population member)
/// or, later, a scored gene/frontier seed. `f64` fitness precludes `Eq`/`Hash`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scored<T> {
    /// The scored item (a [`Sequence`] in a [`Population`]).
    pub item: T,
    /// Its fitness under the active [`crate::evo::fitness::Fitness`] scorer.
    pub fitness: f64,
}

impl<T> Scored<T> {
    /// Pair an item with its fitness.
    pub fn new(item: T, fitness: f64) -> Self {
        Self { item, fitness }
    }
}

/// A population: scored sequences (paper §III-B-1 "population = {sequence, fitness}").
pub type Population = Vec<Scored<Sequence>>;

#[cfg(test)]
mod tests {
    use super::*;

    fn g(name: &str, action: Action) -> Gene {
        Gene::new(
            ElementRef::new(name),
            action,
            action.is_submit().then(String::new),
        )
    }

    #[test]
    fn new_enforces_submit_last() {
        // Submit gene in the middle must be moved to the end.
        let seq = Sequence::new(vec![
            g("a", Action::TypeText),
            g("submit", Action::Submit),
            g("b", Action::TypeText),
        ]);
        assert!(seq.submit_last_holds());
        assert_eq!(seq.genes().last().unwrap().action, Action::Submit);
        // Non-submit genes keep their relative order (stable).
        assert_eq!(seq.genes()[0].element_ref.as_str(), "a");
        assert_eq!(seq.genes()[1].element_ref.as_str(), "b");
    }

    #[test]
    fn push_re_enforces_submit_last() {
        let mut seq = Sequence::new(vec![g("a", Action::TypeText), g("s", Action::Submit)]);
        seq.push(g("b", Action::TypeText)); // added after a submit gene
        assert!(seq.submit_last_holds());
        assert_eq!(seq.genes().last().unwrap().action, Action::Submit);
    }

    #[test]
    fn multiple_submits_all_sort_last_stably() {
        let seq = Sequence::new(vec![
            g("s1", Action::Submit),
            g("a", Action::TypeText),
            g("s2", Action::Submit),
        ]);
        assert!(seq.submit_last_holds());
        // Both submits at the tail, in original relative order.
        assert_eq!(seq.genes()[0].element_ref.as_str(), "a");
        assert_eq!(seq.genes()[1].element_ref.as_str(), "s1");
        assert_eq!(seq.genes()[2].element_ref.as_str(), "s2");
    }

    #[test]
    fn empty_sequence_invariant_holds() {
        assert!(Sequence::default().submit_last_holds());
        assert!(Sequence::default().is_empty());
    }
}
