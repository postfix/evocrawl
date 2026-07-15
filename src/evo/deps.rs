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
/// trigger, pruning impossible orderings (paper §III-B-2).
pub trait RevealMap {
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
}
