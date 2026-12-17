//! UTC times in read-only evidence from external services.

/// Parse a bounded UTC timestamp into Unix seconds. Dropping a fractional
/// second can only make a quota window expire earlier. Review ordering
/// separately requires an exact whole-second timestamp.
pub(crate) fn parse_utc_timestamp(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.len() > 40
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
        || bytes.last() != Some(&b'Z')
    {
        return None;
    }
    let digits = |start: usize, end: usize| -> Option<u32> {
        let slice = bytes.get(start..end)?;
        slice.iter().try_fold(0_u32, |value, byte| {
            byte.is_ascii_digit()
                .then(|| value * 10 + u32::from(byte - b'0'))
        })
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        digits(0, 4),
        digits(5, 7),
        digits(8, 10),
        digits(11, 13),
        digits(14, 16),
        digits(17, 19),
    ) else {
        return None;
    };
    if year == 0 {
        return None;
    }
    let fraction = &bytes[19..bytes.len() - 1];
    let fraction_valid = fraction.is_empty()
        || (fraction.first() == Some(&b'.')
            && fraction.len() > 1
            && fraction[1..].iter().all(u8::is_ascii_digit));
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return None,
    };
    if !fraction_valid
        || !(1..=month_days).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    // Count March-based Gregorian years in 400-year cycles so that leap
    // day is the last day of a year. Offset the epoch to 1970-01-01.
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let adjusted_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let unix_days = era * 146_097 + day_of_era - 719_468;
    Some(unix_days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

#[cfg(test)]
mod tests {
    use super::parse_utc_timestamp;

    #[test]
    fn timestamps_are_checked_before_comparison() {
        for (input, expected) in [
            ("1969-12-31T23:59:59Z", -1),
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T00:00:00.999999Z", 951_782_400),
            ("2024-03-01T00:00:00Z", 1_709_251_200),
        ] {
            assert_eq!(parse_utc_timestamp(input), Some(expected));
        }
        for input in [
            "1900-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-12-17T24:00:00Z",
            "2026-12-17T00:00:00.Z",
            "2026-12-17T00:00:60Z",
            "2026-12-17T00:00:00+01:00",
            "2026-12-17T00:00:00.１２Z",
        ] {
            assert_eq!(parse_utc_timestamp(input), None);
        }
    }
}
