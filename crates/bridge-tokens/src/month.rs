//! Calendar months in UTC, the unit a token key lives for.

use std::fmt;
use std::str::FromStr;

use crate::error::TokenError;

const SECS_PER_DAY: u64 = 24 * 60 * 60;
/// How long after its month ends a token still works.
pub const GRACE_SECS: u64 = 3 * SECS_PER_DAY;

/// A calendar month, written `YYYY-MM`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Month {
    year: u16,
    month: u8,
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil year and month of a day count since 1970-01-01 (`civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month)
}

impl Month {
    /// The month containing `unix_secs`.
    #[must_use]
    pub fn containing(unix_secs: u64) -> Self {
        let days = i64::try_from(unix_secs / SECS_PER_DAY).unwrap_or(0);
        let (year, month) = civil_from_days(days);
        Self {
            year: u16::try_from(year).unwrap_or(0),
            month: u8::try_from(month).unwrap_or(1),
        }
    }

    /// The month after this one.
    #[must_use]
    pub fn next(self) -> Self {
        match self.month {
            12 => Self {
                year: self.year + 1,
                month: 1,
            },
            _ => Self {
                year: self.year,
                month: self.month + 1,
            },
        }
    }

    /// First second of the month.
    #[must_use]
    pub fn starts_at(self) -> u64 {
        let days = days_from_civil(i64::from(self.year), i64::from(self.month));
        u64::try_from(days).unwrap_or(0) * SECS_PER_DAY
    }

    /// First second after the month, when the grace period begins.
    #[must_use]
    pub fn ends_at(self) -> u64 {
        self.next().starts_at()
    }

    /// First second at which a token of this month no longer works.
    #[must_use]
    pub fn valid_until(self) -> u64 {
        self.ends_at() + GRACE_SECS
    }

    /// Whether a token of this month works at `now`: within the month or its grace.
    #[must_use]
    pub fn accepts_tokens_at(self, now: u64) -> bool {
        (self.starts_at()..self.valid_until()).contains(&now)
    }

    /// The `index`th month after this one.
    #[must_use]
    pub fn plus(self, index: u32) -> Self {
        (0..index).fold(self, |month, _| month.next())
    }

    /// Name of the key secret, `ISSUER_KEY_YYYY_MM`.
    #[must_use]
    pub fn secret_name(self) -> String {
        format!("ISSUER_KEY_{:04}_{:02}", self.year, self.month)
    }
}

impl fmt::Display for Month {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}", self.year, self.month)
    }
}

impl FromStr for Month {
    type Err = TokenError;

    fn from_str(text: &str) -> Result<Self, TokenError> {
        let bad = || TokenError::InvalidMonth;
        let (year, month) = text.split_once('-').ok_or_else(bad)?;
        if year.len() != 4 || month.len() != 2 || !text.bytes().all(|b| b == b'-' || b.is_ascii_digit()) {
            return Err(bad());
        }
        let (year, month): (u16, u8) = (year.parse().map_err(|_| bad())?, month.parse().map_err(|_| bad())?);
        if !(1..=12).contains(&month) || year < 1970 {
            return Err(bad());
        }
        Ok(Self { year, month })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEC_16_2026: u64 = 1_797_379_200;

    #[test]
    fn a_timestamp_belongs_to_its_utc_month() {
        assert_eq!(Month::containing(DEC_16_2026).to_string(), "2026-12");
        assert_eq!(Month::containing(0).to_string(), "1970-01");
        assert_eq!(
            Month::containing(Month::containing(DEC_16_2026).ends_at() - 1).to_string(),
            "2026-12"
        );
        assert_eq!(
            Month::containing(Month::containing(DEC_16_2026).ends_at()).to_string(),
            "2027-01"
        );
    }

    #[test]
    fn a_month_starts_and_ends_on_midnight_utc_including_leap_years() {
        let feb_2028: Month = "2028-02".parse().unwrap();
        assert_eq!((feb_2028.ends_at() - feb_2028.starts_at()) / SECS_PER_DAY, 29);
        let feb_2027: Month = "2027-02".parse().unwrap();
        assert_eq!((feb_2027.ends_at() - feb_2027.starts_at()) / SECS_PER_DAY, 28);
        assert_eq!("2026-12".parse::<Month>().unwrap().ends_at() % SECS_PER_DAY, 0);
    }

    #[test]
    fn tokens_work_within_the_month_plus_three_days_of_grace() {
        let month: Month = "2026-12".parse().unwrap();
        assert!(!month.accepts_tokens_at(month.starts_at() - 1));
        assert!(month.accepts_tokens_at(month.starts_at()));
        assert!(month.accepts_tokens_at(month.ends_at() + GRACE_SECS - 1));
        assert!(!month.accepts_tokens_at(month.ends_at() + GRACE_SECS));
    }

    #[test]
    fn only_well_formed_months_parse() {
        for bad in [
            "",
            "2026",
            "2026-1",
            "2026-13",
            "2026-00",
            "26-12",
            "2026/12",
            "2026-12-01",
            "+026-12",
            "1969-12",
        ] {
            assert!(bad.parse::<Month>().is_err(), "{bad}");
        }
        assert_eq!("2026-01".parse::<Month>().unwrap().to_string(), "2026-01");
    }

    #[test]
    fn months_roll_over_the_year_and_name_their_key_secret() {
        let december: Month = "2026-12".parse().unwrap();
        assert_eq!(december.next().to_string(), "2027-01");
        assert_eq!(december.plus(14).to_string(), "2028-02");
        assert_eq!(december.secret_name(), "ISSUER_KEY_2026_12");
    }
}
