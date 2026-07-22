//! Pure race-differential statistical contract (RACE-02, `[FORK:race-burst-mechanism]` + red-team
//! MI-5). Mirrors the v8 `src/oast/timing.rs` discipline: the milestone's #1 soundness risk
//! (concurrency oracles are FP-prone — LB fan-out, eventual consistency, retries) is contained HERE
//! as a PURE function unit-tested on hand-built outcome vectors. The `race-limit-overrun` /
//! `race-duplicate-resource` detectors (P81/P82) only wire the [`super::super::harness::Harness`]
//! burst + baseline to [`RaceContract::verdict`]; the contract SHAPE is fixed, the constants tunable.
//!
//! ## The contract (`[RT:MI-5]`)
//! The decision is a **distinct enum** [`RaceVerdict`] — deliberately NOT [`crate::detect::findings::
//! Confidence`] (which is only `{Firm,Tentative}`): a race with no signal maps to
//! [`RaceVerdict::NotObserved`] ("no finding emitted", `≠` clean). This is the value BUILD-28's
//! byte-identical determinism proof attaches to.
//!
//! 1. **baseline limit** — the legitimate accepted count over a spaced/sequential baseline (e.g. a
//!    coupon that legitimately redeems once ⇒ `limit = 1`).
//! 2. **over-limit round** — a burst round whose accepted count `≥ limit + margin` (a reproducible
//!    limit overrun; `margin ≥ 1` keeps a single borderline extra from firing Firm on noise).
//! 3. **fire** — Firm iff the over-limit anomaly recurs in `≥ min_rounds` of the N burst rounds
//!    (`min_rounds ≥ 2` — a single anomalous batch is `Tentative`, never Firm); NotObserved if no
//!    round over-runs.

/// One recorded request outcome (a burst or baseline response, reduced to the oracle signal). The
/// detector maps a `HarnessResult` to this AFTER the network round-trip, so the verdict is pure and
/// wall-clock-free (MI-3: per-response `Instant` is runtime evidence only, never fed here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// Did the server ACCEPT the state-changing action (the limited resource was granted)?
    pub accepted: bool,
}

impl Outcome {
    /// A convenience constructor.
    pub fn new(accepted: bool) -> Self {
        Self { accepted }
    }
}

/// The race verdict — a **distinct** enum (NOT [`crate::detect::findings::Confidence`], red-team
/// MI-5). `NotObserved` maps to "no finding emitted" and is never conflated with "clean".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaceVerdict {
    /// Reproducible limit overrun — the anomaly recurred in `≥ min_rounds` rounds.
    Firm,
    /// A single / borderline over-limit round — not yet reproducible.
    Tentative,
    /// No burst round exceeded the baseline limit. NOT clean — no finding is emitted.
    NotObserved,
}

/// The pinned race-differential contract parameters (RACE-02). Shape fixed; values tunable (the
/// P81 `--race-margin` / `--race-rounds` knobs feed these). `margin ≥ 1`, `min_rounds ≥ 2` are the
/// honesty floors (constraint 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaceContract {
    /// How far a burst round must exceed the baseline limit to count as an overrun (`≥ 1`).
    pub margin: usize,
    /// How many of the N burst rounds must over-run for Firm (`≥ 2`; a single batch is Tentative).
    pub min_rounds: usize,
}

impl Default for RaceContract {
    fn default() -> Self {
        Self {
            margin: 1,
            min_rounds: 2,
        }
    }
}

/// The number of accepted outcomes in a round (the legitimate-vs-observed count differential input).
pub fn accepted_count(round: &[Outcome]) -> usize {
    round.iter().filter(|o| o.accepted).count()
}

impl RaceContract {
    /// Decide Firm / Tentative / NotObserved from a `baseline` (its accepted count is the legitimate
    /// `limit`) and the `burst_rounds` (RACE-02, constraint 4).
    ///
    /// A round **over-runs** iff `accepted_count(round) ≥ limit + margin`. Firm iff over-run rounds
    /// `≥ min_rounds` (reproducible ≥2-of-N); Tentative iff exactly one over-run round; else
    /// NotObserved. Deterministic over the recorded vectors — no wall-clock, no RNG.
    pub fn verdict(&self, baseline: &[Outcome], burst_rounds: &[&[Outcome]]) -> RaceVerdict {
        let limit = accepted_count(baseline);
        let threshold = limit + self.margin.max(1);
        let over_runs = burst_rounds
            .iter()
            .filter(|round| accepted_count(round) >= threshold)
            .count();
        if over_runs >= self.min_rounds.max(2) {
            RaceVerdict::Firm
        } else if over_runs >= 1 {
            RaceVerdict::Tentative
        } else {
            RaceVerdict::NotObserved
        }
    }
}

/// Whether a round of returned resource ids contains a **uniqueness violation** — two accepted
/// creates that yielded the SAME id (RACE-04 / CWE-362). Empty / all-distinct ⇒ `false`.
pub fn round_has_duplicate(ids: &[String]) -> bool {
    let mut seen = std::collections::HashSet::new();
    ids.iter().any(|id| !seen.insert(id.as_str()))
}

/// The pure duplicate-resource verdict (RACE-04, CWE-362; mirrors [`RaceContract::verdict`], red-team
/// MI-5). `baseline_ids` is the spaced (sequential) baseline — it MUST be collision-free (a
/// correctly-behaving create endpoint yields a fresh id per request); if the baseline itself
/// collides the endpoint is inherently broken (not a *race*), so the verdict is `NotObserved`
/// (inconclusive, never a false positive). A burst round "collides" iff [`round_has_duplicate`].
/// Firm iff collisions recur in `≥ min_rounds` rounds (`≥ 2` floor — a single colliding batch is
/// `Tentative`); else `NotObserved`. Deterministic over the recorded id vectors — no wall-clock.
pub fn duplicate_verdict(
    baseline_ids: &[String],
    burst_rounds: &[&[String]],
    min_rounds: usize,
) -> RaceVerdict {
    if round_has_duplicate(baseline_ids) {
        return RaceVerdict::NotObserved;
    }
    let collisions = burst_rounds
        .iter()
        .filter(|round| round_has_duplicate(round))
        .count();
    if collisions >= min_rounds.max(2) {
        RaceVerdict::Firm
    } else if collisions >= 1 {
        RaceVerdict::Tentative
    } else {
        RaceVerdict::NotObserved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a round of `accepted` trues followed by `denied` falses (accepted count == `accepted`).
    fn round(accepted: usize, denied: usize) -> Vec<Outcome> {
        let mut v: Vec<Outcome> = (0..accepted).map(|_| Outcome::new(true)).collect();
        v.extend((0..denied).map(|_| Outcome::new(false)));
        v
    }

    #[test]
    fn accepted_count_counts_only_accepted() {
        assert_eq!(accepted_count(&round(3, 5)), 3);
        assert_eq!(accepted_count(&round(0, 4)), 0);
    }

    #[test]
    fn firm_on_reproducible_over_limit() {
        // Baseline redeems once (limit=1). Two burst rounds each redeem 3 (≥ 1+1) ⇒ reproducible.
        let c = RaceContract::default();
        let base = round(1, 3);
        let r1 = round(3, 1);
        let r2 = round(3, 1);
        assert_eq!(
            c.verdict(&base, &[&r1, &r2]),
            RaceVerdict::Firm,
            "two over-limit rounds must be Firm"
        );
    }

    #[test]
    fn tentative_on_single_anomalous_round() {
        // Only one of three rounds over-runs ⇒ not yet reproducible ⇒ Tentative (constraint 4).
        let c = RaceContract::default();
        let base = round(1, 3);
        let clean = round(1, 3);
        let anomalous = round(4, 0);
        assert_eq!(
            c.verdict(&base, &[&anomalous, &clean, &clean]),
            RaceVerdict::Tentative
        );
    }

    #[test]
    fn not_observed_when_no_round_over_runs() {
        // The firing NEGATIVE CONTROL: a properly locked endpoint — every burst round stays at the
        // baseline limit ⇒ NotObserved (never conflated with a Firm finding).
        let c = RaceContract::default();
        let base = round(1, 3);
        let locked = round(1, 3);
        assert_eq!(
            c.verdict(&base, &[&locked, &locked, &locked]),
            RaceVerdict::NotObserved
        );
    }

    #[test]
    fn margin_keeps_a_single_extra_from_over_running() {
        // limit=2, margin=2 ⇒ threshold=4. A round accepting exactly 3 does NOT over-run.
        let c = RaceContract {
            margin: 2,
            min_rounds: 2,
        };
        let base = round(2, 2);
        let three = round(3, 1);
        assert_eq!(c.verdict(&base, &[&three, &three]), RaceVerdict::NotObserved);
        // Bumping to 4 over-runs in both rounds ⇒ Firm.
        let four = round(4, 0);
        assert_eq!(c.verdict(&base, &[&four, &four]), RaceVerdict::Firm);
    }

    #[test]
    fn min_rounds_floor_is_two_even_if_configured_lower() {
        // A misconfigured min_rounds=1 is clamped to 2 (constraint 4: a single batch is never Firm).
        let c = RaceContract {
            margin: 1,
            min_rounds: 1,
        };
        let base = round(1, 3);
        let over = round(3, 1);
        let clean = round(1, 3);
        assert_eq!(c.verdict(&base, &[&over, &clean, &clean]), RaceVerdict::Tentative);
    }

    #[test]
    fn verdict_is_byte_identical_under_fixed_vectors() {
        // BUILD-28 determinism spine: the same synthetic vectors yield the same verdict every call.
        let c = RaceContract::default();
        let base = round(1, 2);
        let r1 = round(3, 0);
        let r2 = round(3, 0);
        let first = c.verdict(&base, &[&r1, &r2]);
        for _ in 0..64 {
            assert_eq!(c.verdict(&base, &[&r1, &r2]), first);
        }
        assert_eq!(first, RaceVerdict::Firm);
    }

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn round_has_duplicate_detects_collision() {
        assert!(round_has_duplicate(&ids(&["a", "b", "a"])));
        assert!(!round_has_duplicate(&ids(&["a", "b", "c"])));
        assert!(!round_has_duplicate(&ids(&[])));
    }

    #[test]
    fn duplicate_firm_on_reproducible_collision() {
        // Baseline (spaced) yields unique ids; two burst rounds each collide ⇒ reproducible ⇒ Firm.
        let base = ids(&["r0", "r1", "r2"]);
        let r1 = ids(&["x", "x", "x"]);
        let r2 = ids(&["y", "y", "y"]);
        assert_eq!(
            duplicate_verdict(&base, &[&r1, &r2], 2),
            RaceVerdict::Firm,
            "two colliding rounds must be Firm"
        );
    }

    #[test]
    fn duplicate_tentative_on_single_colliding_round() {
        let base = ids(&["r0", "r1", "r2"]);
        let collide = ids(&["x", "x", "x"]);
        let clean = ids(&["a", "b", "c"]);
        assert_eq!(
            duplicate_verdict(&base, &[&collide, &clean, &clean], 2),
            RaceVerdict::Tentative
        );
    }

    #[test]
    fn duplicate_not_observed_when_unique_per_request() {
        // FIRING NEGATIVE CONTROL: a unique-per-request endpoint — every burst round yields distinct
        // ids ⇒ NotObserved (never conflated with a Firm finding).
        let base = ids(&["r0", "r1", "r2"]);
        let u1 = ids(&["a", "b", "c"]);
        let u2 = ids(&["d", "e", "f"]);
        assert_eq!(
            duplicate_verdict(&base, &[&u1, &u2], 2),
            RaceVerdict::NotObserved
        );
    }

    #[test]
    fn duplicate_inconclusive_when_baseline_collides() {
        // A baseline that already collides ⇒ the endpoint is inherently non-unique, not a race ⇒
        // NotObserved (never a false positive).
        let base = ids(&["dup", "dup"]);
        let collide = ids(&["x", "x"]);
        assert_eq!(
            duplicate_verdict(&base, &[&collide, &collide], 2),
            RaceVerdict::NotObserved
        );
    }

    #[test]
    fn duplicate_min_rounds_floor_is_two() {
        // A misconfigured min_rounds=1 is clamped to 2 (a single colliding batch is never Firm).
        let base = ids(&["r0", "r1"]);
        let collide = ids(&["x", "x"]);
        let clean = ids(&["a", "b"]);
        assert_eq!(
            duplicate_verdict(&base, &[&collide, &clean], 1),
            RaceVerdict::Tentative
        );
    }

    #[test]
    fn duplicate_verdict_byte_identical_under_fixed_vectors() {
        let base = ids(&["r0", "r1"]);
        let r1 = ids(&["x", "x"]);
        let r2 = ids(&["y", "y"]);
        let first = duplicate_verdict(&base, &[&r1, &r2], 2);
        for _ in 0..64 {
            assert_eq!(duplicate_verdict(&base, &[&r1, &r2], 2), first);
        }
        assert_eq!(first, RaceVerdict::Firm);
    }
}
