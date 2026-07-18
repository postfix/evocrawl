//! v9.0 auth/session foundation — net-free scaffold (P53, AUTHVULN-01/03).
//!
//! Gated on `authvuln` (a default `cargo test` sees zero tests here → default build untouched). Runs:
//!   cargo test --features authvuln --test authvuln_scaffold
//!
//! Proves the P53 foundation's observable contract beyond the in-crate unit tests: the six reserved
//! families are `--scan`-selectable + honestly `NotObserved`, per-family budgets are sized + bounded,
//! and — the key net-free guarantee — the authvuln budget partitions are PHYSICALLY independent from the
//! shipped `inject`/`oast` partitions, so no family can starve another suite (AUTHVULN-01 / [RT:M1]).

#![cfg(feature = "authvuln")]

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::authvuln::budget::{AUTHVULN_FAMILIES, DEFAULT_PER_FAMILY_PROBES, FamilyBudgets};
use evocrawl::detect::authvuln::reserved::reserved_detectors;

/// The not-yet-implemented families are reserved, `--scan`-selectable by `name()`, each honestly
/// `NotObserved` (never omitted, never "clean"); every reserved name is a known budget partition. The
/// implemented families (`cors`/`csrf`, P54) have real oracles and are NOT reserved.
#[test]
fn reserved_families_selectable_and_honest() {
    let dets = reserved_detectors();
    let names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
    assert!(!names.contains(&"cors"), "cors has a real oracle (P54), not reserved");
    assert!(!names.contains(&"csrf"), "csrf has a real oracle (P54), not reserved");
    for name in &names {
        assert!(
            AUTHVULN_FAMILIES.contains(name),
            "reserved family {name} is a known budget partition"
        );
    }
    for d in &dets {
        let cov = d.family_coverage();
        assert_eq!(cov.len(), 1, "one coverage row per family");
        assert_eq!(
            cov[0].status,
            CapabilityStatus::NotObserved,
            "reserved family {} honestly NotObserved",
            d.name()
        );
    }
}

/// `with_defaults()` sizes every family to `DEFAULT_PER_FAMILY_PROBES`; spends are deterministic and
/// bounded regardless of surface size.
#[test]
fn default_budgets_bounded_and_deterministic() {
    let b = FamilyBudgets::with_defaults();
    for &fam in AUTHVULN_FAMILIES {
        let eb = b.for_family(fam).expect("partition for family");
        assert_eq!(eb.remaining(), DEFAULT_PER_FAMILY_PROBES, "family {fam} sized to default");
    }
    // Bounded: offering 10_000 candidates admits exactly the ceiling, then stops.
    let small = FamilyBudgets::new(8);
    let cors = small.for_family("cors").unwrap();
    let mut spent = 0usize;
    for _ in 0..10_000 {
        if cors.try_spend_one().is_ok() {
            spent += 1;
        }
    }
    assert_eq!(spent, 8, "bounded to the per-family ceiling regardless of surface size");
}

/// [RT:M1] Cross-SUITE non-starvation: the authvuln partitions are physically independent from the
/// shipped `inject` partitions (separate atomics, no shared counter). Exhausting an authvuln family
/// leaves EVERY inject family AND every other authvuln family intact. Net-free + deterministic.
#[test]
fn authvuln_budgets_do_not_starve_inject_or_each_other() {
    let av = FamilyBudgets::new(4);
    let inj = evocrawl::detect::inject::budget::FamilyBudgets::new(4);

    // Drain the authvuln `jwt` partition fully.
    let jwt = av.for_family("jwt").unwrap();
    for _ in 0..4 {
        jwt.try_spend_one().expect("within ceiling");
    }
    assert!(jwt.try_spend_one().is_err(), "jwt bounded at the ceiling");

    // Every inject family (incl. the v8 oast families under `oast`) is untouched.
    for &fam in evocrawl::detect::inject::budget::INJECT_FAMILIES {
        assert_eq!(
            inj.for_family(fam).unwrap().remaining(),
            4,
            "inject family {fam} not starved by authvuln jwt exhaustion"
        );
    }
    // ...and every OTHER authvuln family too.
    for &fam in AUTHVULN_FAMILIES.iter().filter(|&&f| f != "jwt") {
        assert_eq!(
            av.for_family(fam).unwrap().remaining(),
            4,
            "authvuln family {fam} not starved by jwt exhaustion"
        );
    }
}
