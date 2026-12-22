//! v11.0 P67 BIZLOGIC-05 — hand-rolled exact-decimal comparator (`dec` module).
//!
//! Compares money/quantity values for the non-negative (and numeric-bounds) oracle. **NEVER f64.**
//! A `Dec` is the exact value `(-1)^neg × (digits as a base-10 integer) × 10^(-scale)`; all
//! comparisons/additions are integer-exact. `serde_json` `arbitrary_precision` is ABSENT in-graph
//! (and must stay out — a global Number flip is a cross-module honesty violation); `rust_decimal`
//! is deferred until decimal multiplication is earned. Integer-boundary probes are textual
//! (the `i64`/`u64` parse helpers live in the oracles); this module owns the DECIMAL path.
//!
//! **[RT:dec-precision-bridge]:** DECLARED invariants (BIZLOGIC-01) are exact to authoring text —
//! `parse("0.1")+parse("0.2") == parse("0.3")` holds here exactly (unlike f64). SPEC-DERIVED decimal
//! bounds are f64-quantized BEFORE this module sees them (serde_json stores non-integers as f64;
//! `Number::to_string()` is ryu shortest-round-trip) — they are exact to ≤15-17 sig digits, and a
//! spec-derived decimal bound >17 sig digits ⇒ honest `Degraded: f64-precision-bound` (handled by the
//! oracle, not here). Integer bounds (`as_i64`/`as_u64`) are exact under both.
//!
//! Representation invariants (enforced by `parse`/`add`, debug-asserted):
//! - `digits` is non-empty, holds `0..=9`, and has NO leading zero UNLESS the value is exactly zero
//!   (`digits == [0]`, `scale == 0`, `neg == false`).
//! - `scale` is the count of digits AFTER the decimal point; trailing fractional zeros are stripped
//!   (so `0.10` ⇒ `Dec{neg:false, digits:[1], scale:1}`), keeping the canonical form unique.

use std::cmp::Ordering;

/// An exact decimal: `(-1)^neg × digits_value × 10^(-scale)`. See the module docs for invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dec {
    neg: bool,
    digits: Vec<u8>,
    scale: u32,
}

impl Dec {
    /// The exact zero (`0`).
    pub fn zero() -> Self {
        Dec {
            neg: false,
            digits: vec![0],
            scale: 0,
        }
    }

    /// Construct from a signed integer (exact).
    pub fn from_i64(n: i64) -> Self {
        if n == 0 {
            return Self::zero();
        }
        let (neg, mag) = if n < 0 {
            (true, (n as i128).unsigned_abs())
        } else {
            (false, n as u128)
        };
        let digits: Vec<u8> = mag.to_string().bytes().map(|b| b - b'0').collect();
        Dec {
            neg,
            digits,
            scale: 0,
        }
    }

    /// Parse an exact decimal from a textual form: `[-]?[0-9]+(\.[0-9]+)?`. Accepts an optional
    /// leading `+`, a leading dot (`.5`), and a trailing dot (`5.`). Rejects empty, non-numeric,
    /// double-sign, multiple dots, or surrounding whitespace ⇒ `None`. NEVER panics on hostile input.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.is_empty() {
            return None;
        }
        let mut i = 0;
        let neg = match b[0] {
            b'-' => {
                i += 1;
                true
            }
            b'+' => {
                i += 1;
                false
            }
            _ => false,
        };
        if i >= b.len() {
            return None; // bare sign
        }
        // Integer part (may be empty if leading dot, e.g. ".5").
        let int_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let int_end = i; // index just past the integer digits (before any dot)
        let has_int = int_end > int_start;
        // Optional fractional part.
        let mut scale = 0u32;
        let mut frac_digits: Vec<u8> = Vec::new();
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let frac_start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i == frac_start && !has_int {
                return None; // a dot with no digits anywhere (e.g. ".") is invalid; "5." is fine
            }
            frac_digits = b[frac_start..i]
                .iter()
                .map(|&c| c - b'0')
                .collect();
            scale = frac_digits.len() as u32;
        }
        if !has_int && frac_digits.is_empty() {
            return None; // a lone "." is invalid
        }
        if i != b.len() {
            return None; // trailing junk
        }
        let mut digits: Vec<u8> = b[int_start..int_end]
            .iter()
            .map(|&c| c - b'0')
            .collect();
        digits.extend(frac_digits);
        if digits.is_empty() {
            digits.push(0);
        }
        Some(Self::canonical(neg, digits, scale))
    }

    /// Normalize to the canonical form: strip leading zeros (unless zero), strip trailing fractional
    /// zeros, and force zero to `{neg:false, digits:[0], scale:0}`.
    fn canonical(neg: bool, mut digits: Vec<u8>, mut scale: u32) -> Self {
        // Strip trailing fractional zeros.
        while scale > 0 && *digits.last().unwrap() == 0 {
            digits.pop();
            scale -= 1;
            if digits.is_empty() {
                break;
            }
        }
        // Strip leading zeros.
        // Count them first and drop them in one move: removing one at a time shifts the whole
        // vector each time (quadratic in the number of zeros).
        let zeros = digits.iter().take(digits.len().saturating_sub(1)).take_while(|&&d| d == 0).count();
        digits.drain(..zeros);
        if digits.is_empty() || (digits.len() == 1 && digits[0] == 0) {
            return Self::zero();
        }
        Dec {
            neg: neg && !(digits.len() == 1 && digits[0] == 0),
            digits,
            scale,
        }
    }

    /// `true` iff strictly negative (`< 0`). Zero is NOT negative.
    pub fn is_negative(&self) -> bool {
        self.neg && !self.is_zero()
    }

    /// `true` iff exactly zero.
    pub fn is_zero(&self) -> bool {
        self.digits.len() == 1 && self.digits[0] == 0
    }

    /// Exact comparison. Aligns scales by padding the smaller-scale operand's magnitude with trailing
    /// zeros, then compares sign → magnitude. ` Ordering` never consults f64.
    pub fn cmp_exact(&self, other: &Dec) -> Ordering {
        use Ordering as O;
        // Zero is signless.
        let lz = self.is_zero();
        let rz = other.is_zero();
        if lz && rz {
            return O::Equal;
        }
        if lz {
            return if other.neg {
                O::Greater
            } else {
                O::Less
            };
        }
        if rz {
            return if self.neg {
                O::Less
            } else {
                O::Greater
            };
        }
        // Both nonzero: sign first.
        match (self.neg, other.neg) {
            (false, true) => return O::Greater,
            (true, false) => return O::Less,
            _ => {}
        }
        // Same sign — compare aligned magnitudes.
        let order = cmp_magnitude(&self.digits, self.scale, &other.digits, other.scale);
        if self.neg {
            order.reverse()
        } else {
            order
        }
    }

    /// Exact addition. Aligns scales, grade-school adds the magnitudes, fixes the sign. Never f64.
    pub fn add(&self, other: &Dec) -> Dec {
        if self.is_zero() {
            return other.clone();
        }
        if other.is_zero() {
            return self.clone();
        }
        let max_scale = self.scale.max(other.scale);
        let a = shift_to_scale(&self.digits, self.scale, max_scale);
        let b = shift_to_scale(&other.digits, other.scale, max_scale);
        if self.neg == other.neg {
            // same sign: add magnitudes, keep sign.
            let sum = add_bytes(&a, &b);
            Dec::canonical(self.neg, sum, max_scale)
        } else {
            // opposite signs: subtract smaller magnitude from larger.
            let ord = cmp_bytes(&a, &b);
            match ord {
                O::Equal => Self::zero(),
                O::Greater => {
                    let diff = sub_bytes(&a, &b);
                    Dec::canonical(self.neg, diff, max_scale)
                }
                O::Less => {
                    let diff = sub_bytes(&b, &a);
                    Dec::canonical(other.neg, diff, max_scale)
                }
            }
        }
    }

    /// Canonical textual form (no trailing fractional zeros, no leading integer zeros, `-0` ⇒ `0`).
    /// Used for evidence/echo checks.
    pub fn to_canonical_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut s = String::new();
        if self.neg {
            s.push('-');
        }
        let int_len = self.digits.len().saturating_sub(self.scale as usize);
        if int_len == 0 {
            s.push('0');
        } else {
            for &d in &self.digits[..int_len] {
                s.push((b'0' + d) as char);
            }
        }
        if self.scale > 0 {
            s.push('.');
            if int_len == 0 {
                for _ in 0..(self.scale as usize - self.digits.len()) {
                    s.push('0');
                }
                for &d in &self.digits {
                    s.push((b'0' + d) as char);
                }
            } else {
                for &d in &self.digits[int_len..] {
                    s.push((b'0' + d) as char);
                }
            }
        }
        s
    }
}

use Ordering as O;

/// Compare two magnitudes given their scales, aligning by padding the smaller-scale one. Returns the
/// ordering of `lhs` vs `rhs` as unsigned decimals.
fn cmp_magnitude(ld: &[u8], ls: u32, rd: &[u8], rs: u32) -> Ordering {
    let a = shift_to_scale(ld, ls, ls.max(rs));
    let b = shift_to_scale(rd, rs, ls.max(rs));
    cmp_bytes(&a, &b)
}

/// Pad `digits` (magnitude) so it represents the same value at `target_scale` by appending trailing
/// zeros. E.g. magnitude `[1,2]` at scale 1 (`1.2`) → at scale 3 → `[1,2,0,0]` (`1.200`).
fn shift_to_scale(digits: &[u8], scale: u32, target_scale: u32) -> Vec<u8> {
    let pad = target_scale.saturating_sub(scale) as usize;
    let mut v = digits.to_vec();
    v.extend(std::iter::repeat_n(0u8, pad));
    v
}

/// Compare two unsigned digit vectors (no leading zeros expected, but handled). Longer ⇒ larger.
fn cmp_bytes(a: &[u8], b: &[u8]) -> Ordering {
    let a = strip_leading(a);
    let b = strip_leading(b);
    if a.len() != b.len() {
        return a.len().cmp(&b.len());
    }
    a.cmp(b)
}

fn strip_leading(v: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < v.len() - 1 && v[start] == 0 {
        start += 1;
    }
    &v[start..]
}
/// Grade-school addition of two unsigned digit vectors (BE). Returns BE.
fn add_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(a.len().max(b.len()) + 1);
    let mut carry = 0u8;
    let mut i = a.len() as isize - 1;
    let mut j = b.len() as isize - 1;
    while i >= 0 || j >= 0 || carry > 0 {
        let x = if i >= 0 { a[i as usize] } else { 0 };
        let y = if j >= 0 { b[j as usize] } else { 0 };
        let s = x + y + carry;
        out.push(s % 10);
        carry = s / 10;
        i -= 1;
        j -= 1;
    }
    out.reverse();
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// `a - b` for unsigned `a >= b` (caller guarantees via `cmp_bytes`). BE in/out.
fn sub_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(a.len());
    let mut borrow = 0i8;
    let mut i = a.len() as isize - 1;
    let mut j = b.len() as isize - 1;
    while i >= 0 {
        let x = a[i as usize] as i8;
        let y = if j >= 0 { b[j as usize] as i8 } else { 0 };
        let d = x - y - borrow;
        if d < 0 {
            out.push((d + 10) as u8);
            borrow = 1;
        } else {
            out.push(d as u8);
            borrow = 0;
        }
        i -= 1;
        j -= 1;
    }
    out.reverse();
    if out.is_empty() {
        out.push(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Dec {
        Dec::parse(s).unwrap()
    }

    // ── parse + canonical form ───────────────────────────────────────────────

    #[test]
    fn parse_whole_negative() {
        let d = p("-1");
        assert!(d.is_negative());
        assert!(!d.is_zero());
        assert_eq!(d.to_canonical_string(), "-1");
    }

    #[test]
    fn parse_zero_is_signless_and_canonical() {
        for s in ["0", "-0", "0.0", "0.00", "+0", ".0"] {
            let d = p(s);
            assert!(d.is_zero(), "{s} ⇒ zero");
            assert!(!d.is_negative(), "{s} ⇒ not negative");
            assert_eq!(d.to_canonical_string(), "0", "{s} ⇒ canonical 0");
        }
    }

    #[test]
    fn parse_strips_trailing_fractional_zeros() {
        let d = p("0.10");
        assert_eq!(d.to_canonical_string(), "0.1");
        let d = p("1.200");
        assert_eq!(d.to_canonical_string(), "1.2");
    }

    #[test]
    fn parse_leading_and_trailing_dot() {
        assert_eq!(p(".5").to_canonical_string(), "0.5");
        assert_eq!(p("5.").to_canonical_string(), "5");
    }

    #[test]
    fn parse_i64_boundaries_exact() {
        assert_eq!(p("9223372036854775807").to_canonical_string(), "9223372036854775807");
        assert_eq!(p("-9223372036854775808").to_canonical_string(), "-9223372036854775808");
        assert!(p("9223372036854775807").cmp_exact(&p("9223372036854775806")) == O::Greater);
    }

    #[test]
    fn parse_u64_overflow_still_exact() {
        // u64 max — exceeds i64; the dec module handles it (no f64 floor).
        assert_eq!(p("18446744073709551615").to_canonical_string(), "18446744073709551615");
    }

    // ── hostile input never panics ───────────────────────────────────────────

    #[test]
    fn parse_rejects_hostile_without_panic() {
        for bad in ["", "abc", "--1", "1.2.3", ".", "+", "-", "1e3", " 1", "1 ", "NaN", "1,000"] {
            assert!(Dec::parse(bad).is_none(), "{bad:?} must reject");
        }
    }

    // ── comparison ───────────────────────────────────────────────────────────

    #[test]
    fn compare_ordering_neg_to_pos() {
        let vals = ["-100", "-1", "-0.01", "0", "0.01", "1", "100"];
        for w in vals.windows(2) {
            let a = p(w[0]);
            let b = p(w[1]);
            assert!(a.cmp_exact(&b) == O::Less, "{} < {}", w[0], w[1]);
            assert!(b.cmp_exact(&a) == O::Greater);
        }
    }

    #[test]
    fn compare_scale_mismatch() {
        // 1.2 vs 1.20 — same value, different scale.
        assert!(p("1.2").cmp_exact(&p("1.20")) == O::Equal);
        // 1.10 > 1.2 (1.10 = 1.1 < 1.2)
        assert!(p("1.10").cmp_exact(&p("1.2")) == O::Less);
        // 0.1 < 0.2
        assert!(p("0.1").cmp_exact(&p("0.2")) == O::Less);
    }

    #[test]
    fn negative_detection() {
        for s in ["-1", "-0.01", "-100", "-9223372036854775808"] {
            assert!(p(s).is_negative(), "{s} is negative");
        }
        for s in ["0", "1", "0.01", "100"] {
            assert!(!p(s).is_negative(), "{s} is not negative");
        }
    }

    // ── addition (the f64-hostile table) ─────────────────────────────────────

    #[test]
    fn add_point_one_plus_point_two_equals_point_three_exact() {
        // The canonical f64 failure: 0.1 + 0.2 != 0.3 in f64. Here it is EXACT.
        let sum = p("0.1").add(&p("0.2"));
        assert_eq!(sum.to_canonical_string(), "0.3");
        assert!(sum.cmp_exact(&p("0.3")) == O::Equal);
    }

    #[test]
    fn add_opposite_signs_cancel() {
        assert!(p("1").add(&p("-1")).is_zero());
        assert_eq!(p("5").add(&p("-2")).to_canonical_string(), "3");
        assert_eq!(p("2").add(&p("-5")).to_canonical_string(), "-3");
    }

    #[test]
    fn add_scale_alignment() {
        assert_eq!(p("1.05").add(&p("0.95")).to_canonical_string(), "2");
        assert_eq!(p("0.99").add(&p("0.01")).to_canonical_string(), "1");
    }

    #[test]
    fn from_i64_roundtrip() {
        assert_eq!(Dec::from_i64(0).to_canonical_string(), "0");
        assert_eq!(Dec::from_i64(42).to_canonical_string(), "42");
        assert_eq!(Dec::from_i64(-42).to_canonical_string(), "-42");
        assert!(Dec::from_i64(-1).is_negative());
        assert!(!Dec::from_i64(0).is_negative());
    }
}
