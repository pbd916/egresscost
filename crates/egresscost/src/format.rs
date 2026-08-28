//! Rendering numbers for people.

/// Formats a byte count with a binary unit.
///
/// Binary units, matching how the providers bill data transfer, so a figure on
/// screen and the rate it was multiplied by use the same idea of a gigabyte.
#[must_use]
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    // Three significant figures: enough to see a change, narrow enough for a
    // column.
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Formats a transfer rate.
#[must_use]
pub fn rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "-".to_owned();
    }
    format!("{}/s", bytes(bytes_per_sec as u64))
}

/// Formats a duration as a capture length.
#[must_use]
pub fn duration(d: std::time::Duration) -> String {
    let total = d.as_secs();
    let (h, m, s) = (total / 3_600, (total % 3_600) / 60, total % 60);
    if h > 0 {
        format!("{h}h{m:02}m{s:02}s")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Formats a per-unit rate, keeping the precision a rate actually has.
///
/// [`Money`](egresscost_pricing::Money)'s own `Display` rounds to cents, which is right for a bill and
/// wrong for a rate: a NAT processing charge of $0.045 per GiB shown as "$0.05"
/// is eleven percent out, in the one view whose whole job is to be exact.
#[must_use]
pub fn usd_rate(amount: egresscost_pricing::Money) -> String {
    const NANO_PER_USD: i128 = 1_000_000_000;
    const MIN_DECIMALS: usize = 2;

    let nano = amount.as_nano_usd();
    let sign = if nano < 0 { "-" } else { "" };
    let abs = nano.unsigned_abs();

    let whole = abs / NANO_PER_USD as u128;
    // Nano-USD has nine decimals; show at most six and drop the rest, which are
    // below any published rate's precision.
    let frac = (abs % NANO_PER_USD as u128) / 1_000;
    let mut digits = format!("{frac:06}");
    while digits.len() > MIN_DECIMALS && digits.ends_with('0') {
        digits.pop();
    }
    format!("{sign}${whole}.{digits}")
}

/// Shortens a string to fit a column, marking that it was cut.
#[must_use]
pub fn truncate(s: &str, width: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= width {
        return s.to_owned();
    }
    if width <= 1 {
        return "…".repeat(width);
    }
    let kept: String = chars[..width - 1].iter().collect();
    format!("{kept}…")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn small_byte_counts_are_exact() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1), "1 B");
        assert_eq!(bytes(1023), "1023 B");
    }

    #[test]
    fn byte_counts_use_binary_units() {
        assert_eq!(bytes(1024), "1.00 KiB");
        assert_eq!(bytes(1024 * 1024), "1.00 MiB");
        assert_eq!(bytes(1024 * 1024 * 1024), "1.00 GiB");
        assert_eq!(bytes(1_536 * 1024 * 1024), "1.50 GiB");
    }

    #[test]
    fn byte_counts_keep_three_significant_figures() {
        assert_eq!(bytes(1024 * 15), "15.0 KiB");
        assert_eq!(bytes(1024 * 500), "500 KiB");
    }

    #[test]
    fn a_very_large_byte_count_does_not_run_out_of_units() {
        // The largest unit must be big enough that a u64 of bytes still reads
        // as a small number, or the column blows out to "16384 PiB".
        assert_eq!(bytes(u64::MAX), "16.0 EiB");
        assert_eq!(bytes(1 << 50), "1.00 PiB");
    }

    #[test]
    fn a_rate_of_zero_reads_as_absent_not_as_zero_bytes() {
        // A dash says "nothing here"; "0 B/s" invites the reader to wonder
        // whether it is a measurement.
        assert_eq!(rate(0.0), "-");
        assert_eq!(rate(-1.0), "-");
        assert_eq!(rate(f64::NAN), "-");
        assert_eq!(rate(f64::INFINITY), "-");
    }

    #[test]
    fn a_rate_is_formatted_per_second() {
        assert_eq!(rate(1024.0), "1.00 KiB/s");
        assert_eq!(rate(1_048_576.0), "1.00 MiB/s");
    }

    #[test]
    fn durations_grow_units_as_needed() {
        assert_eq!(duration(Duration::from_secs(0)), "0s");
        assert_eq!(duration(Duration::from_secs(45)), "45s");
        assert_eq!(duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(duration(Duration::from_secs(3_725)), "1h02m05s");
    }

    #[test]
    fn a_rate_keeps_the_precision_a_rate_has() {
        use egresscost_pricing::Money;
        let usd = |s: &str| Money::from_usd_str(s).unwrap();

        // The case that motivated this: cent rounding turns a real NAT rate
        // into a figure 11% too high.
        assert_eq!(usd_rate(usd("0.045")), "$0.045");
        assert_eq!(usd_rate(usd("0.1093")), "$0.1093");
        assert_eq!(usd_rate(usd("0.09")), "$0.09");
    }

    #[test]
    fn a_rate_always_shows_at_least_cents() {
        use egresscost_pricing::Money;
        assert_eq!(usd_rate(Money::ZERO), "$0.00");
        assert_eq!(usd_rate(Money::from_usd_str("0.1").unwrap()), "$0.10");
        assert_eq!(usd_rate(Money::from_usd_str("2").unwrap()), "$2.00");
    }

    #[test]
    fn a_rate_does_not_show_noise_below_a_millionth_of_a_dollar() {
        use egresscost_pricing::Money;
        // Nano-USD precision is for accumulating totals, not for display.
        assert_eq!(usd_rate(Money::from_nano_usd(1)), "$0.00");
        assert_eq!(usd_rate(Money::from_nano_usd(1_500)), "$0.000001");
    }

    #[test]
    fn a_negative_rate_keeps_its_sign() {
        use egresscost_pricing::Money;
        assert_eq!(usd_rate(Money::from_usd_str("-0.045").unwrap()), "-$0.045");
    }

    #[test]
    fn a_short_string_is_left_alone() {
        assert_eq!(truncate("nginx", 10), "nginx");
        assert_eq!(truncate("nginx", 5), "nginx");
    }

    #[test]
    fn a_long_string_is_cut_and_marked() {
        assert_eq!(truncate("postgres-connection-pooler", 10), "postgres-…");
    }

    #[test]
    fn truncating_counts_characters_not_bytes() {
        // A byte-wise cut would split a multi-byte character and panic.
        assert_eq!(truncate("héllo wörld", 6), "héllo…");
        assert_eq!(truncate("日本語のプロセス名", 4), "日本語…");
    }

    #[test]
    fn truncating_to_nothing_does_not_panic() {
        assert_eq!(truncate("nginx", 0), "");
        assert_eq!(truncate("nginx", 1), "…");
    }
}
