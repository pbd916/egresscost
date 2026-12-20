//! How old the rate table is.
//!
//! Prices move. A figure derived from a two-year-old table should not be
//! presented without comment, so the age is computed here, checked by CI, and
//! shown in the interface.

/// Days between `date` (as `YYYY-MM-DD`) and today, or `None` if the string is
/// not a date. A future date gives a negative age.
#[must_use]
pub fn age_in_days(date: &str) -> Option<i64> {
    let today = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs()
            / 86_400,
    )
    .ok()?;
    Some(today - parse_civil_date(date)?)
}

/// Parses `YYYY-MM-DD` into days since the Unix epoch.
#[must_use]
pub fn parse_civil_date(date: &str) -> Option<i64> {
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some()
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
    {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 31,
    }
}

/// Howard Hinnant's `days_from_civil`, so the one date calculation this tool
/// makes does not need a date crate in the dependency tree.
#[must_use]
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = i64::from((month + 9) % 12);
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_epoch_is_day_zero() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1970, 1, 2), 1);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
    }

    #[test]
    fn a_known_date_matches_its_known_day_number() {
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2026, 8, 27), 20_692);
    }

    #[test]
    fn february_has_an_extra_day_only_in_a_leap_year() {
        assert_eq!(
            days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 28),
            2
        );
        assert_eq!(
            days_from_civil(2023, 3, 1) - days_from_civil(2023, 2, 28),
            1
        );
    }

    #[test]
    fn a_century_that_is_not_a_leap_year_is_handled() {
        // 1900 was not a leap year; 2000 was.
        assert_eq!(
            days_from_civil(1900, 3, 1) - days_from_civil(1900, 2, 28),
            1
        );
        assert_eq!(
            days_from_civil(2000, 3, 1) - days_from_civil(2000, 2, 28),
            2
        );
    }

    #[test]
    fn a_date_in_the_past_has_a_positive_age() {
        assert!(age_in_days("2020-01-01").unwrap() > 2_000);
    }

    #[test]
    fn something_that_is_not_a_date_yields_nothing_rather_than_a_wrong_age() {
        for bad in [
            "",
            "2026",
            "2026-08",
            "2026-13-01",
            "2026-00-01",
            "2026-01-32",
            "2026-01-00",
            "2026-08-27-01",
            "yesterday",
            "2026-1x-01",
            "2026-02-29",
            "2026-02-31",
            "2026-04-31",
        ] {
            assert!(parse_civil_date(bad).is_none(), "{bad:?} should not parse");
            assert!(age_in_days(bad).is_none(), "{bad:?} should not parse");
        }
        assert!(parse_civil_date("2024-02-29").is_some());
    }
}
