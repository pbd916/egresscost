//! Exact monetary arithmetic.
//!
//! Every amount is an integer count of nano-USD. No cost path touches a float:
//! a bill is a sum of exact quantities and rendering it should not invent
//! precision or lose it.

use core::fmt;
use core::iter::Sum;
use core::ops::{Add, AddAssign, Sub};

/// Number of bytes clouds charge for as one unit of transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BillingUnit {
    /// 2^30 bytes. AWS and GCP bill network transfer in binary gigabytes.
    Gibibyte,
    /// 10^9 bytes.
    Gigabyte,
}

/// An amount of money, held as an exact integer count of nano-USD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Money(i128);

/// A price expressed per [`BillingUnit`] of transferred data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    nano_usd_per_unit: i128,
    unit: BillingUnit,
}

impl BillingUnit {
    /// Bytes in one billable unit.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Gibibyte => 1 << 30,
            Self::Gigabyte => 1_000_000_000,
        }
    }
}

impl Money {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn from_nano_usd(nano: i128) -> Self {
        Self(nano)
    }

    #[must_use]
    pub const fn from_micro_usd(micro: i128) -> Self {
        Self(micro * 1_000)
    }

    #[must_use]
    pub const fn as_nano_usd(self) -> i128 {
        self.0
    }
}

impl Rate {
    #[must_use]
    pub const fn new(per_unit: Money, unit: BillingUnit) -> Self {
        Self {
            nano_usd_per_unit: per_unit.as_nano_usd(),
            unit,
        }
    }

    /// Cost of transferring `bytes` at this rate.
    ///
    /// Computed from a byte total rather than by summing per-delta costs, so
    /// repeated small transfers cannot accumulate rounding drift.
    #[must_use]
    pub const fn cost_for_bytes(self, bytes: u64) -> Money {
        Money(self.nano_usd_per_unit * bytes as i128 / self.unit.bytes() as i128)
    }
}

impl Add for Money {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl AddAssign for Money {
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}

impl Sub for Money {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}

impl Sum for Money {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, Add::add)
    }
}

impl fmt::Display for Money {
    /// Cent precision for amounts a human reads as money, full precision below
    /// a cent -- an egress rate of a few hundred nano-USD per second is a real
    /// and useful number, and rounding it to `$0.00` would hide it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NANO_PER_CENT: u128 = 10_000_000;
        const NANO_PER_USD: u128 = 1_000_000_000;

        if self.0 < 0 {
            write!(f, "-")?;
        }
        let abs = self.0.unsigned_abs();

        if abs >= NANO_PER_CENT {
            let cents = (abs + NANO_PER_CENT / 2) / NANO_PER_CENT;
            write!(f, "${}.{:02}", cents / 100, cents % 100)
        } else {
            let frac = format!("{:09}", abs % NANO_PER_USD);
            let frac = frac.trim_end_matches('0');
            if frac.is_empty() {
                write!(f, "${}.00", abs / NANO_PER_USD)
            } else {
                write!(f, "${}.{}", abs / NANO_PER_USD, frac)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_gibibyte_at_nine_cents_costs_nine_cents() {
        let rate = Rate::new(Money::from_micro_usd(90_000), BillingUnit::Gibibyte);
        assert_eq!(rate.cost_for_bytes(1 << 30), Money::from_micro_usd(90_000));
    }

    #[test]
    fn half_a_gibibyte_costs_half_the_rate() {
        let rate = Rate::new(Money::from_micro_usd(90_000), BillingUnit::Gibibyte);
        assert_eq!(rate.cost_for_bytes(1 << 29), Money::from_micro_usd(45_000));
    }

    #[test]
    fn gigabyte_unit_uses_ten_to_the_ninth() {
        let rate = Rate::new(Money::from_micro_usd(87_000), BillingUnit::Gigabyte);
        assert_eq!(
            rate.cost_for_bytes(1_000_000_000),
            Money::from_micro_usd(87_000)
        );
    }

    #[test]
    fn zero_bytes_cost_nothing() {
        let rate = Rate::new(Money::from_micro_usd(90_000), BillingUnit::Gibibyte);
        assert_eq!(rate.cost_for_bytes(0), Money::ZERO);
    }

    #[test]
    fn money_adds_and_sums() {
        let a = Money::from_micro_usd(1_500);
        let b = Money::from_micro_usd(2_500);
        assert_eq!(a + b, Money::from_micro_usd(4_000));
        assert_eq!(
            [a, b, Money::ZERO].into_iter().sum::<Money>(),
            Money::from_micro_usd(4_000)
        );
    }

    #[test]
    fn display_renders_cents_for_human_scale_amounts() {
        assert_eq!(Money::from_micro_usd(90_000).to_string(), "$0.09");
        assert_eq!(Money::from_micro_usd(12_345_678).to_string(), "$12.35");
        assert_eq!(Money::ZERO.to_string(), "$0.00");
    }

    #[test]
    fn display_keeps_precision_for_sub_cent_amounts() {
        assert_eq!(Money::from_nano_usd(1_500).to_string(), "$0.0000015");
    }

    #[test]
    fn display_renders_negative_amounts() {
        assert_eq!(Money::from_micro_usd(-90_000).to_string(), "-$0.09");
    }

    proptest::proptest! {
        /// Why cost is computed from a byte total instead of by summing
        /// per-delta costs: each per-delta cost truncates, so summing them
        /// systematically under-reports. The total-based figure never does.
        #[test]
        fn summing_per_chunk_costs_never_exceeds_the_cost_of_the_total(
            chunks in proptest::collection::vec(0u64..10_000_000, 1..64),
            nano_per_unit in 1i128..1_000_000_000,
        ) {
            let rate = Rate::new(Money::from_nano_usd(nano_per_unit), BillingUnit::Gibibyte);
            let total: u64 = chunks.iter().sum();
            let chunked: Money = chunks.iter().map(|&b| rate.cost_for_bytes(b)).sum();
            proptest::prop_assert!(chunked <= rate.cost_for_bytes(total));
        }

        #[test]
        fn cost_never_decreases_as_bytes_increase(a in 0u64..1_000_000_000, extra in 0u64..1_000_000_000) {
            let rate = Rate::new(Money::from_micro_usd(90_000), BillingUnit::Gibibyte);
            proptest::prop_assert!(rate.cost_for_bytes(a) <= rate.cost_for_bytes(a + extra));
        }
    }

    #[test]
    fn a_petabyte_does_not_overflow() {
        let rate = Rate::new(Money::from_micro_usd(90_000), BillingUnit::Gibibyte);
        let cost = rate.cost_for_bytes(1 << 50);
        assert_eq!(cost, Money::from_micro_usd(90_000 * 1024 * 1024));
    }
}
