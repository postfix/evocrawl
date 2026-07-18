//! Reveal-map interface for dependency-ordered mutation (EVO-02 shape; real tracking = Phase 16).
//!
//! The paper's mutation "enforces tracked dependencies (adds revealed elements after their
//! trigger)" (§III-B-2). The *dependency source* — which gene reveals which elements — is
//! injected through the [`RevealMap`] trait so the GA core stays substrate-blind: the default
//! path (Phase 16) builds it from executor side-effects, the sidecar path (Phase 19) from a
//! real DOM `MutationObserver`.
//!
//! Phase 14 ships the trait + a [`NoReveal`] stub (reveals nothing) and a [`StaticRevealMap`]
//! (an explicit table) so dependency-ordered mutation can be unit-tested deterministically.

use std::collections::HashMap;

use super::gene::{ElementRef, Gene};

/// Maps a trigger gene to the elements it reveals.
///
/// Dependency-ordered mutation inserts a revealed element's gene immediately **after** its
/// trigger, pruning impossible orderings (paper §III-B-2). `Sync` so `&dyn RevealMap` can be held
/// across an await inside a `Send` ESM task spawned on the coordinator's JoinSet (P17).
pub trait RevealMap: Sync {
    /// Elements revealed by interacting via `trigger` (empty when none / unknown).
    fn revealed_by(&self, trigger: &Gene) -> Vec<ElementRef>;
}

/// A reveal-map that reveals nothing — the deterministic Phase-14 default.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoReveal;

impl RevealMap for NoReveal {
    fn revealed_by(&self, _trigger: &Gene) -> Vec<ElementRef> {
        Vec::new()
    }
}

/// A canned reveal-map keyed by the **trigger element's identity** — for tests and, later, a
/// concrete Phase-16 map populated from observed reveals.
#[derive(Debug, Default, Clone)]
pub struct StaticRevealMap {
    table: HashMap<ElementRef, Vec<ElementRef>>,
}

impl StaticRevealMap {
    /// Empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that interacting with `trigger` reveals `revealed` (builder-style).
    pub fn reveal(mut self, trigger: impl Into<String>, revealed: &[&str]) -> Self {
        self.table.insert(
            ElementRef::new(trigger),
            revealed.iter().map(|r| ElementRef::new(*r)).collect(),
        );
        self
    }
}

impl RevealMap for StaticRevealMap {
    fn revealed_by(&self, trigger: &Gene) -> Vec<ElementRef> {
        self.table
            .get(&trigger.element_ref)
            .cloned()
            .unwrap_or_default()
    }
}

/// A reveal-map **built up from observed executor side-effects** (Phase 16, EVO-06).
///
/// When executing a sequence surfaces new interactable elements (new form fields / endpoints in
/// the response) after a trigger gene, [`ObservedRevealMap::observe`] records the `trigger →
/// revealed` edge. Feeding the accumulated map into [`super::dependency_ordered`]/[`super::mutate`]
/// then drives the paper's dependency-ordered mutation from real observations rather than a canned
/// table. Accumulation is order-preserving + deduped, so a fixed seed + canned responses yields a
/// deterministic map (EVO-03).
#[derive(Debug, Default, Clone)]
pub struct ObservedRevealMap {
    table: HashMap<ElementRef, Vec<ElementRef>>,
}

impl ObservedRevealMap {
    /// Empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that interacting via `trigger` revealed `revealed` (accumulate; dedup, preserving
    /// first-seen order so the map stays deterministic).
    pub fn observe(&mut self, trigger: &ElementRef, revealed: &[ElementRef]) {
        let entry = self.table.entry(trigger.clone()).or_default();
        for r in revealed {
            if !entry.contains(r) {
                entry.push(r.clone());
            }
        }
    }

    /// Number of triggers with at least one recorded reveal (observability for tests).
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether any reveal edge has been recorded.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// All reveal edges (trigger → revealed elements), SORTED by trigger ref so enumeration is
    /// deterministic (the table is a `HashMap`). Feeds the P17 enriched-surface provenance.
    pub fn edges(&self) -> Vec<(ElementRef, Vec<ElementRef>)> {
        let mut edges: Vec<(ElementRef, Vec<ElementRef>)> = self
            .table
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        edges.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        edges
    }
}

impl RevealMap for ObservedRevealMap {
    fn revealed_by(&self, trigger: &Gene) -> Vec<ElementRef> {
        self.table
            .get(&trigger.element_ref)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evo::gene::Action;

    #[test]
    fn no_reveal_is_empty() {
        let g = Gene::new(ElementRef::new("a"), Action::Click, None);
        assert!(NoReveal.revealed_by(&g).is_empty());
    }

    #[test]
    fn static_map_returns_recorded_reveals() {
        let map = StaticRevealMap::new().reveal("trigger", &["revealed1", "revealed2"]);
        let g = Gene::new(ElementRef::new("trigger"), Action::Click, None);
        assert_eq!(
            map.revealed_by(&g),
            vec![ElementRef::new("revealed1"), ElementRef::new("revealed2")]
        );
        // Unknown trigger reveals nothing.
        let other = Gene::new(ElementRef::new("other"), Action::Click, None);
        assert!(map.revealed_by(&other).is_empty());
    }

    #[test]
    fn observed_map_accumulates_and_dedupes_edges() {
        let mut map = ObservedRevealMap::new();
        assert!(map.is_empty());
        let trigger = ElementRef::new("submit#0");
        map.observe(
            &trigger,
            &[ElementRef::new("reply"), ElementRef::new("rating")],
        );
        // A second observation adds a new element but dedupes the repeated one, order-preserving.
        map.observe(
            &trigger,
            &[ElementRef::new("reply"), ElementRef::new("tags")],
        );
        let g = Gene::new(trigger, Action::Submit, None);
        assert_eq!(
            map.revealed_by(&g),
            vec![
                ElementRef::new("reply"),
                ElementRef::new("rating"),
                ElementRef::new("tags"),
            ]
        );
        assert_eq!(map.len(), 1);
        // Unknown trigger reveals nothing.
        let other = Gene::new(ElementRef::new("nope"), Action::Submit, None);
        assert!(map.revealed_by(&other).is_empty());
    }

    #[test]
    fn observed_map_drives_dependency_ordered_mutation() {
        // An observed reveal edge inserts the revealed gene immediately after its trigger.
        let mut map = ObservedRevealMap::new();
        map.observe(&ElementRef::new("trigger"), &[ElementRef::new("revealed")]);
        let seq = crate::evo::Sequence::new(vec![
            Gene::new(ElementRef::new("trigger"), Action::Click, None),
            Gene::new(
                ElementRef::new("other"),
                Action::TypeText,
                Some("x".to_string()),
            ),
        ]);
        let out = crate::evo::dependency_ordered(&seq, &map);
        let names: Vec<&str> = out.genes().iter().map(|g| g.element_ref.as_str()).collect();
        assert_eq!(names, vec!["trigger", "revealed", "other"]);
    }
}
