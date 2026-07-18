//! Phase 29 — control-state vs actor-overlay (STATE-01..04), default-build integration tests.
//!
//! Net-free, deterministic. These are the LOAD-BEARING invariant tests for the milestone's one new
//! primitive — the collapse/split rule is CATASTROPHIC to the v4 BOLA differential if wrong (owner
//! and peer MUST share one control state). Each test names the invariant it defends:
//!
//! 1. `collapse_by_equality_content_differs`      — STATE-02 / RT:MAJOR-5
//! 2. `actor_view_collapses_never_splits`         — STATE-02 / STATE-03 (the fatal rule)
//! 3. `split_only_on_fixed_actor_structural_transition` — STATE-02
//! 4. `owner_and_peer_share_one_state_id`         — STATE-03 (the BOLA differential invariant)
//! 5. `structure_signature_golden_fixture`        — STATE-01 / RT:MINOR-1
//! 6. `workflow_phase_is_always_none`             — RT:MINOR-2
//! 7. `assignment_is_deterministic`               — STATE-04
//! 8. `default_graph_has_no_serde_edge_for_new_types` — STATE-04 / RT:MINOR-6
//!    (the persist round-trip half of STATE-04 lives in `tests/persist.rs`).

use url::Url;

use evocrawl::detect::relation::RelationClass;
use evocrawl::state::{
    ActorStateOverlay, ControlState, client_class, compute_state_id, route_class,
    signature_for_page, structure_signature,
};

fn base() -> Url {
    Url::parse("https://shop.example.com/").unwrap()
}

/// COLLAPSE by equality (STATE-02, RT:MAJOR-5): same interaction structure, different CONTENT ⇒
/// equal `structure_signature` ⇒ equal `state_id`. The index is a `HashMap<state_id, …>` — equality
/// collapse only, no τ-fuzzy clustering.
#[test]
fn collapse_by_equality_content_differs() {
    let a = r#"<a href="/cart">cart</a>
               <form method="post" action="/buy"><input name="sku"></form>
               <p>Welcome back, Alice! Balance: $12.34</p>"#;
    let b = r#"<a href="/cart">cart</a>
               <form method="post" action="/buy"><input name="sku"></form>
               <p>Welcome back, Bob! Balance: $9,999.00 — order #550e8400</p>"#;
    let sig_a = signature_for_page(a, &base());
    let sig_b = signature_for_page(b, &base());
    assert_eq!(
        sig_a, sig_b,
        "content-only difference must produce an EQUAL signature"
    );

    let rev = "rev-deadbeef";
    let rc = route_class(&base());
    let s_a = ControlState::new(rev, rc.clone(), sig_a, 0);
    let s_b = ControlState::new(rev, rc, sig_b, 0);
    assert_eq!(
        s_a.state_id, s_b.state_id,
        "equal signature ⇒ equal state_id (COLLAPSE)"
    );
}

/// actor-view COLLAPSES, never splits (STATE-02/03 — the fatal rule). Two observations of ONE
/// page differing only in actor-visible actions/fields land in the OVERLAY, never the index key.
#[test]
fn actor_view_collapses_never_splits() {
    let html = r#"<a href="/orders">orders</a>
                  <form method="post" action="/order"><input name="qty"></form>"#;
    let state = ControlState::new(
        "rev1",
        route_class(&base()),
        signature_for_page(html, &base()),
        0,
    );

    // Owner sees an admin action + note field; peer sees only the base surface. Different views…
    let owner = ActorStateOverlay::observe(
        &state,
        "owner",
        RelationClass::Owner,
        Some("admin".into()),
        Some("tenantA".into()),
        vec!["/orders".into(), "/admin/refund".into()],
        vec!["qty".into(), "admin_note".into()],
        Some("owner-evidence".into()),
    );
    let peer = ActorStateOverlay::observe(
        &state,
        "peer",
        RelationClass::PeerSameTenant,
        Some("user".into()),
        Some("tenantA".into()),
        vec!["/orders".into()],
        vec!["qty".into()],
        Some("peer-evidence".into()),
    );
    assert_ne!(
        owner.visible_actions, peer.visible_actions,
        "actor views genuinely differ"
    );
    // …but the SAME control state (COLLAPSE, never split).
    assert_eq!(
        owner.state_id, peer.state_id,
        "an actor-visible difference must COLLAPSE onto one state_id, never split"
    );
    assert_eq!(owner.state_id, state.state_id);
}

/// SPLIT only on a fixed-actor structural transition (STATE-02): the same actor, same route, but
/// the same action now yields a divergent `structure_signature` (a new form appeared) ⇒ new state_id.
#[test]
fn split_only_on_fixed_actor_structural_transition() {
    let before = r#"<a href="/home">home</a>"#;
    let after = r#"<a href="/home">home</a>
                   <form method="post" action="/checkout"><input name="card"><input name="cvv"></form>"#;
    let s_before = ControlState::new("rev1", "/", signature_for_page(before, &base()), 0);
    let s_after = ControlState::new("rev1", "/", signature_for_page(after, &base()), 0);
    assert_ne!(
        s_before.structure_signature, s_after.structure_signature,
        "a demonstrated structural transition changes the signature"
    );
    assert_ne!(
        s_before.state_id, s_after.state_id,
        "divergent structure ⇒ different state_id (SPLIT)"
    );
}

/// owner + peer overlays share ONE state_id (STATE-03 — the v4 BOLA differential invariant: the
/// only free variable across the two overlays is the actor).
#[test]
fn owner_and_peer_share_one_state_id() {
    let html = r#"<a href="/doc/1">doc</a>"#;
    let state = ControlState::new("rev1", "/", signature_for_page(html, &base()), 0);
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
    assert_eq!(owner.state_id, peer.state_id);
    assert_eq!(owner.state_id, state.state_id);
    assert_eq!(peer.state_id, state.state_id);
}

/// `structure_signature` golden fixture (STATE-01, RT:MINOR-1): a pinned page → exact signature
/// string → exact state_id (canonical encoding: `template|name1,name2` keys, lexicographic,
/// `\n`-joined, empty ⇒ "").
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
    let expected = "https://shop.example.com/dashboard|\n\
                    https://shop.example.com/item/{id}|\n\
                    https://shop.example.com/login|pass,user";
    assert_eq!(
        sig, expected,
        "canonical structure_signature encoding drifted"
    );

    // Empty interaction set encodes as "".
    assert_eq!(structure_signature(&[], &[]), "");
    assert_eq!(signature_for_page("<p>nothing</p>", &base()), "");

    // Pinned state_id (DefaultHasher SipHash fixed keys ⇒ cross-process stable).
    let cs = ControlState::new("rev-golden", "https://shop.example.com/", sig, 0);
    assert_eq!(cs.state_id, 16724731833142197197, "golden state_id drifted");
}

/// `workflow_phase == None` for every v5 ControlState (RT:MINOR-2): no transition-inference ships
/// until v10.
#[test]
fn workflow_phase_is_always_none() {
    for sig in ["", "a|", "b|x,y"] {
        let cs = ControlState::new("rev", "/", sig, 0);
        assert_eq!(cs.workflow_phase, None);
    }
    let html = r#"<form action="/f"><input name="n"></form>"#;
    let cs = ControlState::new(
        "rev",
        "/p",
        signature_for_page(html, &base()),
        client_class(&Default::default()),
    );
    assert_eq!(cs.workflow_phase, None);
}

/// Determinism (STATE-04): identical inputs ⇒ identical assignment; any of the four keyed inputs
/// changing ⇒ a different state_id.
#[test]
fn assignment_is_deterministic() {
    let sig = signature_for_page(r#"<a href="/x">x</a>"#, &base());
    let id1 = compute_state_id("rev", "/", &sig, 5);
    let id2 = compute_state_id("rev", "/", &sig, 5);
    assert_eq!(id1, id2, "identical inputs ⇒ identical state_id");
    assert_ne!(
        id1,
        compute_state_id("rev2", "/", &sig, 5),
        "target_revision is keyed"
    );
    assert_ne!(
        id1,
        compute_state_id("rev", "/y", &sig, 5),
        "route_class is keyed"
    );
    assert_ne!(
        id1,
        compute_state_id("rev", "/", "different|", 5),
        "structure_signature is keyed"
    );
    assert_ne!(
        id1,
        compute_state_id("rev", "/", &sig, 6),
        "client_class is keyed"
    );

    // …and full ControlState assignment is stable across re-derivation.
    let a = ControlState::new("rev", route_class(&base()), sig.clone(), 5);
    let b = ControlState::new("rev", route_class(&base()), sig, 5);
    assert_eq!(a.state_id, b.state_id);
    assert_eq!(a, b);
}

/// Default-graph serde-edge check (STATE-04, RT:MINOR-6): under the DEFAULT feature set the new
/// types are fully usable WITHOUT serde — their `Serialize`/`Deserialize` derives are
/// `#[cfg_attr(feature = "persist", …)]`-gated, so the default build links no serde impls for them.
/// (The persist-gated compile-time assertion in `src/state.rs` proves the derives DO exist under
/// `--features persist`; the `cargo tree` diff in VERIFICATION.md corroborates no dependency growth.)
#[test]
fn default_graph_has_no_serde_edge_for_new_types() {
    // If a serde derive had leaked into the default graph this file would still compile — the real
    // proof is structural (gated derives) + the tree diff. Here we exercise the types end-to-end with
    // NO serde call, matching the QueueItemWire / RT:MAJOR-4 default-graph discipline.
    let cs = ControlState::new("rev", "/", "sig|", 3);
    let overlay = ActorStateOverlay::observe(
        &cs,
        "p",
        RelationClass::CrossTenant,
        None,
        None,
        vec![],
        vec![],
        None,
    );
    assert_eq!(overlay.state_id, cs.state_id);
    // Clone + PartialEq work without serde.
    assert_eq!(cs.clone(), cs);
    assert_eq!(overlay.clone(), overlay);
}
