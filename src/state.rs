//! Control-state vs actor-overlay — the one new v5 semantic primitive (STATE-01..04).
//!
//! A [`ControlState`] is an **actor-independent** model of *where in the workflow / what structure*
//! the target is, under one target revision (§6.3). Per-actor observation differences are recorded
//! as an [`ActorStateOverlay`] layered over a **shared** `state_id` — an actor-visible difference
//! NEVER splits the control state.
//!
//! ## The fatal-if-wrong rule (RT:MAJOR-5)
//! Collapse is by `structure_signature` **EQUALITY**: two observations collapse iff their normalized
//! `structure_signature` strings are EQUAL ⇒ equal `state_id`. [`crate::detect::idor::normalize`]
//! strips cosmetic value variation BEFORE the structure is templated; τ
//! ([`crate::detect::idor`]'s `SIMILARITY_THRESHOLD`) governs CONTENT similarity in the BOLA
//! differential ONLY and NEVER touches structure-signature collapse. The index is a
//! `HashMap<state_id, ControlState>` giving equality collapse only — no fuzzy clustering.
//!
//! Content AND actor-visible differences are IGNORED for collapse. A SPLIT occurs ONLY when a
//! FIXED-ACTOR replay yields a divergent `structure_signature`. Over-splitting on an actor-visible
//! difference is impossible **by construction**: [`ActorStateOverlay::observe`] takes the shared
//! [`ControlState`]'s `state_id` directly, and no code path lets `visible_actions`/`visible_fields`
//! reach a `state_id`. This preserves the v4 BOLA differential invariant — owner and peer occupy one
//! control state so the only free variable is the actor.
//!
//! ## No new crate, no default-graph serde-edge (RT:MINOR-6)
//! `state_id` uses the SAME `std` hashing machinery as [`crate::persist::config_hash`] /
//! [`crate::revision`] ([`std::collections::hash_map::DefaultHasher`], SipHash with fixed keys ⇒
//! stable across processes). Serde derives on [`ControlState`]/[`ActorStateOverlay`] are gated behind
//! `#[cfg_attr(feature = "persist", …)]` (the v4 `QueueItemWire` / RT:MAJOR-4 pattern) so the default
//! build links no serde impls for them.

use std::hash::{Hash, Hasher};

#[cfg(feature = "persist")]
use serde::{Deserialize, Serialize};
use url::Url;

use crate::detect::idor;
use crate::detect::relation::RelationClass;
use crate::extract::{extract_forms, extract_links};
use crate::ladder::Signals;
use crate::surface::{Form, canonical};

/// An actor-independent workflow location + structural class under one target revision (§6.3,
/// STATE-01). Two observations collapse to one `ControlState` iff their `structure_signature` strings
/// are equal ⇒ equal `state_id` (RT:MAJOR-5).
///
/// No `Eq`/`Hash` derive — `confidence: f64` precludes it, and the control-state index is keyed on
/// the `u64` [`state_id`](ControlState::state_id), not on the struct.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "persist", derive(Serialize, Deserialize))]
pub struct ControlState {
    /// `hash(target_revision, route_class, structure_signature, client_class)` — the collapse key.
    pub state_id: u64,
    /// The revision this state belongs to; control-states NEVER span revisions (§6.1). This is
    /// P28's [`crate::revision::TargetRevision::revision_id`] (a 16-hex `String`).
    pub target_revision: String,
    /// Normalized route/location class — `surface::canonical(url).0` (shipped route templating).
    pub route_class: String,
    /// Discriminating signature: the sorted, deduped, `\n`-joined set of normalized interaction keys
    /// (links + forms), content-stripped (§2.1). The COLLAPSE key — equality only.
    pub structure_signature: String,
    /// Coarse client-state class bitset from [`Signals`] (SPA / route-manifest / data-endpoints / …).
    pub client_class: u8,
    /// Optional workflow-phase label (a declared-only advisory — MULTISTEP-08, [FORK:workflow-phase-
    /// collapse]). **ALWAYS `None` until v12** (RT:MINOR-2, [RT:workflow-phase-stale-v10-comment]):
    /// v10/v11 shipped without promoting it. v12 promotes it to a declared-only advisory — sourced
    /// exclusively from Declared|SpecDerived flows (anti-inference: a trace-inferred state machine
    /// can never set it). **Kept OUT of `state_id`** (compute_state_id does NOT hash it) so the v5
    /// equality-collapse invariant is preserved (over-split impossible by construction).
    pub workflow_phase: Option<String>,
    /// `0.0..=1.0` — confirmed-by-observation confidence. First observation = 0.5; each collapsing
    /// re-observation halves the remaining gap toward 1.0 (deterministic, monotone).
    pub confidence: f64,
}

impl ControlState {
    /// Assign a fresh `ControlState` from the shipped signals. `workflow_phase` is `None`
    /// (RT:MINOR-2); `confidence` starts at 0.5 (one confirming observation).
    pub fn new(
        target_revision: impl Into<String>,
        route_class: impl Into<String>,
        structure_signature: impl Into<String>,
        client_class: u8,
    ) -> Self {
        let target_revision = target_revision.into();
        let route_class = route_class.into();
        let structure_signature = structure_signature.into();
        let state_id = compute_state_id(
            &target_revision,
            &route_class,
            &structure_signature,
            client_class,
        );
        Self {
            state_id,
            target_revision,
            route_class,
            structure_signature,
            client_class,
            workflow_phase: None,
            confidence: 0.5,
        }
    }

    /// Register one more collapsing observation of this state, raising `confidence` monotonically
    /// toward 1.0 (gap-halving). Deterministic and exact across a persist round-trip.
    pub fn confirm(&mut self) {
        self.confidence += (1.0 - self.confidence) * 0.5;
    }
}

/// A per-actor observation layer over a **shared** [`ControlState`] (§6.3, STATE-03). It records
/// what THIS principal can see/do at the shared `state_id` — the overlay delta. It NEVER triggers a
/// control-state split: `state_id` comes from the shared [`ControlState`], and `visible_actions` /
/// `visible_fields` cannot reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "persist", derive(Serialize, Deserialize))]
pub struct ActorStateOverlay {
    /// The shared control state this overlay observes — copied from [`ControlState::state_id`].
    pub state_id: u64,
    /// Principal label (the harness identity).
    pub principal: String,
    /// The §13.3 relation-matrix row this overlay represents (P27 [`RelationClass`]).
    pub relation: RelationClass,
    /// Operator-declared role attribute, when present.
    pub role: Option<String>,
    /// Operator-declared tenant attribute, when present.
    pub tenant: Option<String>,
    /// What THIS actor can see/do at `state_id` — the overlay delta (NEVER a split trigger).
    pub visible_actions: Vec<String>,
    /// Form control names this actor observed.
    pub visible_fields: Vec<String>,
    /// Evidence handle for the honesty contract (a reproducible-request ref / normalized body).
    pub observation_evidence: Option<String>,
}

impl ActorStateOverlay {
    /// Layer a per-actor observation over a SHARED [`ControlState`]. `state_id` is taken from `state`
    /// — the `visible_actions`/`visible_fields`/relation arguments describe the actor's view and
    /// CANNOT influence `state_id` (over-split impossible by construction, STATE-03).
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        state: &ControlState,
        principal: impl Into<String>,
        relation: RelationClass,
        role: Option<String>,
        tenant: Option<String>,
        visible_actions: Vec<String>,
        visible_fields: Vec<String>,
        observation_evidence: Option<String>,
    ) -> Self {
        Self {
            state_id: state.state_id,
            principal: principal.into(),
            relation,
            role,
            tenant,
            visible_actions,
            visible_fields,
            observation_evidence,
        }
    }
}

/// `state_id = hash(target_revision, route_class, structure_signature, client_class)` (STATE-01).
/// Domain-separated field tags prevent concatenation collisions. `DefaultHasher` (fixed SipHash keys)
/// ⇒ identical inputs ⇒ identical `state_id` across processes (determinism, no new crate).
pub fn compute_state_id(
    target_revision: &str,
    route_class: &str,
    structure_signature: &str,
    client_class: u8,
) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    "revision".hash(&mut h);
    target_revision.hash(&mut h);
    "route".hash(&mut h);
    route_class.hash(&mut h);
    "structure".hash(&mut h);
    structure_signature.hash(&mut h);
    "client".hash(&mut h);
    client_class.hash(&mut h);
    h.finish()
}

/// The normalized route class of a page URL — `surface::canonical(url).0` (shipped route templating).
pub fn route_class(url: &Url) -> String {
    canonical(url).0
}

/// Pack a [`Signals`] tier bitset into a `u8` `client_class`. The six boolean tier flags occupy bits
/// 0..=5 (`script_bytes` is a count, not a class flag, and is excluded).
pub fn client_class(sig: &Signals) -> u8 {
    (sig.is_javascript as u8)
        | ((sig.has_scripts as u8) << 1)
        | ((sig.spa_markers as u8) << 2)
        | ((sig.route_manifest as u8) << 3)
        | ((sig.data_endpoints as u8) << 4)
        | ((sig.unresolved_routes as u8) << 5)
}

/// One interaction key from a normalized link-href / form-action template + sorted input names,
/// joined `template|name1,name2` (RT:MINOR-1). The href/action is first run through
/// [`idor::normalize`] (strip UUID/epoch/CSRF cosmetic value variation) then [`canonical`] (drop
/// query values, template dynamic path segments) — so cosmetic value variation cannot fragment the
/// signature (the collapse rule).
fn interaction_key(href: &str, input_names: &[String]) -> String {
    let normalized = idor::normalize(href);
    let template = Url::parse(&normalized)
        .map(|u| canonical(&u).0)
        .unwrap_or(normalized);
    let mut names: Vec<&str> = input_names.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    format!("{template}|{}", names.join(","))
}

/// Build the `structure_signature` (the COLLAPSE key) from a page's link hrefs + forms (STATE-01/02,
/// RT:MINOR-1). Each link ⇒ `template|` (no input names); each form ⇒ `action_template|name1,name2`
/// (sorted input names). Keys are sorted lexicographically, deduped, and `\n`-joined; an empty
/// interaction set encodes as `""`. Pure + deterministic; equality of the returned string IS the
/// collapse decision.
pub fn structure_signature(link_hrefs: &[String], forms: &[Form]) -> String {
    let mut keys: Vec<String> = Vec::with_capacity(link_hrefs.len() + forms.len());
    for href in link_hrefs {
        keys.push(interaction_key(href, &[]));
    }
    for form in forms {
        let names: Vec<String> = form
            .inputs
            .iter()
            .filter(|i| !i.name.is_empty())
            .map(|i| i.name.clone())
            .collect();
        keys.push(interaction_key(&form.action, &names));
    }
    keys.sort();
    keys.dedup();
    keys.join("\n")
}

/// Convenience: extract a page's links + forms with the SHIPPED harvesters
/// ([`extract_links`]/[`extract_forms`]) and build its [`structure_signature`]. Used by the golden
/// fixture and the crawl/detect seams.
pub fn signature_for_page(html: &str, base: &Url) -> String {
    // Links and forms parse the same body: one budget for both.
    let _parse = crate::extract::ParseScope::enter();
    let hrefs: Vec<String> = extract_links(html, base)
        .into_iter()
        .map(|l| l.fetch_url.to_string())
        .collect();
    let forms = extract_forms(html, base);
    structure_signature(&hrefs, &forms)
}

/// Compile-time proof that the gated serde derives are present under the `persist` feature (the
/// round-trip contract) — while the default build, which never instantiates this bound, links no
/// serde impls for the new types (RT:MINOR-6).
#[cfg(feature = "persist")]
const _: fn() = || {
    fn assert_serde<T: Serialize + serde::de::DeserializeOwned>() {}
    assert_serde::<ControlState>();
    assert_serde::<ActorStateOverlay>();
    assert_serde::<RelationClass>();
};

#[cfg(test)]
mod tests {
    use super::*;

    // Golden state_id for the fixture below — pinned (DefaultHasher SipHash fixed keys ⇒ stable
    // across processes/runs). A change here means the state_id encoding drifted.
    const GOLDEN_STATE_ID: u64 = 6188742941566735812;

    fn base() -> Url {
        Url::parse("https://app.example.com/").unwrap()
    }

    // ── structure_signature golden fixture (STATE-01, RT:MINOR-1) ──────────────────
    #[test]
    fn structure_signature_golden_fixture() {
        let html = r#"
            <html><body>
              <a href="/dashboard">Dash</a>
              <a href="/item/42">Item</a>
              <form method="post" action="/login">
                <input name="user"><input name="pass">
              </form>
            </body></html>
        "#;
        let sig = signature_for_page(html, &base());
        // Keys (lexicographically sorted, `\n`-joined). Link keys end in `|` (no input names);
        // `/item/42` templates to `/item/{id}`; the form action carries sorted input names.
        let expected = "https://app.example.com/dashboard|\n\
                        https://app.example.com/item/{id}|\n\
                        https://app.example.com/login|pass,user";
        assert_eq!(
            sig, expected,
            "canonical structure_signature encoding drifted"
        );

        // …and it pins a stable state_id (SipHash fixed keys ⇒ cross-process stable).
        let cs = ControlState::new("rev0123456789abcd", "https://app.example.com/", sig, 0);
        assert_eq!(cs.state_id, GOLDEN_STATE_ID);
    }

    #[test]
    fn empty_interaction_set_encodes_empty_string() {
        assert_eq!(structure_signature(&[], &[]), "");
        let html = "<html><body><p>no links, no forms</p></body></html>";
        assert_eq!(signature_for_page(html, &base()), "");
    }

    // ── COLLAPSE by equality: content differs, structure identical (STATE-02) ──────
    #[test]
    fn same_structure_different_content_collapses() {
        let page_a = r#"<a href="/a">x</a><a href="/b">y</a>"#;
        let page_b = r#"<a href="/a">TOTALLY different visible text 12345</a>
                        <a href="/b">and values</a><p>lorem ipsum</p>"#;
        let sig_a = signature_for_page(page_a, &base());
        let sig_b = signature_for_page(page_b, &base());
        assert_eq!(
            sig_a, sig_b,
            "content-only difference must collapse (equal signature)"
        );
        let a = ControlState::new("rev", "/", sig_a, 0);
        let b = ControlState::new("rev", "/", sig_b, 0);
        assert_eq!(
            a.state_id, b.state_id,
            "equal signature ⇒ equal state_id (collapse)"
        );
    }

    // ── COLLAPSE: cosmetic value variation stripped by normalize+canonical (STATE-02)
    #[test]
    fn cosmetic_value_variation_collapses() {
        // Different UUIDs, epochs, and query values — all cosmetic; structure identical.
        let a = r#"<a href="/doc/550e8400-e29b-41d4-a716-446655440000?ts=1700000000">d</a>
                   <a href="/search?q=cats">s</a>"#;
        let b = r#"<a href="/doc/6ba7b810-9dad-11d1-80b4-00c04fd430c8?ts=1699999999">d</a>
                   <a href="/search?q=dogs">s</a>"#;
        assert_eq!(
            signature_for_page(a, &base()),
            signature_for_page(b, &base()),
            "UUID/epoch/query-value variation must collapse"
        );
    }

    // ── SPLIT only on a fixed-actor structural transition (STATE-02) ───────────────
    #[test]
    fn structural_transition_splits() {
        // Same actor, same route; the same action now reveals a NEW form (a workflow gate opened):
        let before = r#"<a href="/home">h</a>"#;
        let after = r#"<a href="/home">h</a>
                       <form method="post" action="/checkout"><input name="card"></form>"#;
        let sig_before = signature_for_page(before, &base());
        let sig_after = signature_for_page(after, &base());
        assert_ne!(
            sig_before, sig_after,
            "a demonstrated structural change must differ"
        );
        let s0 = ControlState::new("rev", "/", sig_before, 0);
        let s1 = ControlState::new("rev", "/", sig_after, 0);
        assert_ne!(
            s0.state_id, s1.state_id,
            "divergent structure ⇒ different state_id (SPLIT)"
        );
    }

    // ── actor-view COLLAPSES, never splits (STATE-02/03 — the fatal rule) ──────────
    #[test]
    fn actor_view_difference_never_splits() {
        // ONE shared control state (one page, one revision, one structure).
        let html = r#"<a href="/orders">o</a>
                      <form method="post" action="/order"><input name="qty"></form>"#;
        let sig = signature_for_page(html, &base());
        let state = ControlState::new("rev", "/", sig, 0);

        // Owner sees an extra admin action + field; peer sees fewer. The DIFFERENCE lands in the
        // overlay, NEVER in state_id.
        let owner = ActorStateOverlay::observe(
            &state,
            "owner",
            RelationClass::Owner,
            None,
            Some("A".into()),
            vec!["/orders".into(), "/admin/delete".into()],
            vec!["qty".into(), "admin_note".into()],
            None,
        );
        let peer = ActorStateOverlay::observe(
            &state,
            "peer",
            RelationClass::PeerSameTenant,
            None,
            Some("A".into()),
            vec!["/orders".into()],
            vec!["qty".into()],
            None,
        );
        assert_ne!(
            owner.visible_actions, peer.visible_actions,
            "actor views differ (overlay delta)"
        );
        assert_eq!(
            owner.state_id, peer.state_id,
            "actor-visible difference must COLLAPSE (shared state_id), never split"
        );
    }

    // ── owner + peer share one state_id (STATE-03 — the BOLA differential invariant)
    #[test]
    fn owner_and_peer_overlays_share_one_state_id() {
        let html = r#"<a href="/x">x</a>"#;
        let state = ControlState::new("rev", "/", signature_for_page(html, &base()), 0);
        let owner = ActorStateOverlay::observe(
            &state,
            "owner",
            RelationClass::Owner,
            None,
            None,
            vec![],
            vec![],
            None,
        );
        let peer = ActorStateOverlay::observe(
            &state,
            "peer",
            RelationClass::PeerSameTenant,
            None,
            None,
            vec![],
            vec![],
            None,
        );
        assert_eq!(owner.state_id, state.state_id);
        assert_eq!(peer.state_id, state.state_id);
        assert_eq!(
            owner.state_id, peer.state_id,
            "owner and peer MUST occupy one control state"
        );
    }

    // over-split impossible by construction: even a wildly different actor view yields the SAME id.
    #[test]
    fn overlay_ctor_ignores_actor_view_for_state_id() {
        let state = ControlState::new("rev", "/", "sig", 3);
        let minimal = ActorStateOverlay::observe(
            &state,
            "a",
            RelationClass::Anonymous,
            None,
            None,
            vec![],
            vec![],
            None,
        );
        let maximal = ActorStateOverlay::observe(
            &state,
            "b",
            RelationClass::Privileged,
            Some("admin".into()),
            Some("T".into()),
            vec!["everything".into(); 50],
            vec!["all_fields".into(); 50],
            Some("evidence-blob".into()),
        );
        assert_eq!(minimal.state_id, maximal.state_id);
        assert_eq!(minimal.state_id, state.state_id);
    }

    // ── workflow_phase == None for every v5 ControlState (RT:MINOR-2) ──────────────
    #[test]
    fn workflow_phase_is_always_none() {
        let cs = ControlState::new("rev", "/", "sig", 7);
        assert_eq!(cs.workflow_phase, None);
        let html = r#"<form action="/f"><input name="n"></form><a href="/l">l</a>"#;
        let cs2 = ControlState::new("rev", "/p", signature_for_page(html, &base()), 1);
        assert_eq!(cs2.workflow_phase, None);
    }

    // ── determinism: identical inputs ⇒ identical assignment (STATE-04) ────────────
    #[test]
    fn state_id_is_deterministic() {
        let sig = structure_signature(&["https://x/a".into()], &[]);
        let a = compute_state_id("rev", "/", &sig, 5);
        let b = compute_state_id("rev", "/", &sig, 5);
        assert_eq!(a, b);
        // Any of the four inputs changing ⇒ a different id.
        assert_ne!(a, compute_state_id("rev2", "/", &sig, 5));
        assert_ne!(a, compute_state_id("rev", "/other", &sig, 5));
        assert_ne!(a, compute_state_id("rev", "/", "other-sig", 5));
        assert_ne!(a, compute_state_id("rev", "/", &sig, 6));
    }

    #[test]
    fn client_class_bitset_packs_flags() {
        assert_eq!(client_class(&Signals::default()), 0);
        let s = Signals {
            is_javascript: true,
            unresolved_routes: true,
            ..Default::default()
        };
        assert_eq!(client_class(&s), 0b0010_0001);
        let all = Signals {
            is_javascript: true,
            has_scripts: true,
            spa_markers: true,
            route_manifest: true,
            data_endpoints: true,
            unresolved_routes: true,
            script_bytes: 9999, // a count — must NOT affect the class
        };
        assert_eq!(client_class(&all), 0b0011_1111);
    }

    #[test]
    fn confirm_raises_confidence_monotonically() {
        let mut cs = ControlState::new("rev", "/", "sig", 0);
        assert_eq!(cs.confidence, 0.5);
        cs.confirm();
        assert_eq!(cs.confidence, 0.75);
        cs.confirm();
        assert_eq!(cs.confidence, 0.875);
        assert!(cs.confidence < 1.0);
    }

    // ── MULTISTEP-08: workflow_phase is a declared-only advisory, OUT of state_id ──────────

    /// [FORK:workflow-phase-collapse] Two ControlStates identical except `workflow_phase` MUST
    /// collapse to the SAME `state_id` — `workflow_phase` is NOT a `compute_state_id` input. This
    /// is the equality-collapse invariant: promoting `workflow_phase` (v12 P70) cannot split a
    /// control state. A regression here would re-open over-splitting.
    #[test]
    fn workflow_phase_not_in_state_id() {
        let mut a = ControlState::new("rev", "/checkout", "sig", 0);
        let mut b = ControlState::new("rev", "/checkout", "sig", 0);
        a.workflow_phase = None; // pre-v12 / non-workflow observation
        b.workflow_phase = Some("payment".to_string()); // v12 declared-only advisory
        assert_eq!(
            a.state_id, b.state_id,
            "workflow_phase MUST NOT be a state_id input — equality-collapse invariant"
        );
        // The fields themselves differ (advisory is advisory, not a collapse key).
        assert_ne!(a.workflow_phase, b.workflow_phase);
    }
}
