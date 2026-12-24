//! Dates in searches, such as `2026-12-24`, `2026-12-24T09:30+11:00`, and `now-7d`.

use chrono::{DateTime, FixedOffset, Months, NaiveDate, NaiveDateTime, TimeDelta, Utc};

/// The first moment that `value` stands for, and the first one after it. A day stands for all of it,
/// so `[2026-12-01 TO 2026-12-24]` ends when the 24th does. Without a time zone, `value` is in UTC.
pub(crate) fn date_span(value: &str, now: DateTime<Utc>) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let value = value.trim();
    match value.get(..3) {
        Some(word) if word.eq_ignore_ascii_case("now") => relative(&value[3..], now),
        _ => absolute(value),
    }
}

#[derive(Clone, Copy)]
enum Unit {
    Fraction,
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Year,
}

impl Unit {
    /// `m` is a minute and `M` is a month.
    fn from_letter(letter: char) -> Option<Self> {
        Some(match letter {
            's' => Self::Second,
            'm' => Self::Minute,
            'h' | 'H' => Self::Hour,
            'd' | 'D' => Self::Day,
            'w' => Self::Week,
            'M' => Self::Month,
            'y' | 'Y' => Self::Year,
            _ => return None,
        })
    }

    fn add(self, to: DateTime<Utc>, count: i64) -> Option<DateTime<Utc>> {
        let months = |per_unit: u32| {
            let months = Months::new(
                u32::try_from(count.unsigned_abs())
                    .ok()?
                    .checked_mul(per_unit)?,
            );
            if count < 0 {
                to.checked_sub_months(months)
            } else {
                to.checked_add_months(months)
            }
        };
        let delta = match self {
            Self::Month => return months(1),
            Self::Year => return months(12),
            Self::Fraction => Some(TimeDelta::microseconds(count)),
            Self::Second => TimeDelta::try_seconds(count),
            Self::Minute => TimeDelta::try_minutes(count),
            Self::Hour => TimeDelta::try_hours(count),
            Self::Day => TimeDelta::try_days(count),
            Self::Week => TimeDelta::try_weeks(count),
        };
        to.checked_add_signed(delta?)
    }

    /// The start of the unit that `moment` is in.
    fn start(self, moment: DateTime<Utc>) -> Option<DateTime<Utc>> {
        use chrono::{Datelike, Timelike};
        let (date, time) = (moment.date_naive(), moment.time());
        let (date, hour, minute, second) = match self {
            Self::Fraction => return Some(moment),
            Self::Second => (date, time.hour(), time.minute(), time.second()),
            Self::Minute => (date, time.hour(), time.minute(), 0),
            Self::Hour => (date, time.hour(), 0, 0),
            Self::Day => (date, 0, 0, 0),
            Self::Week => (
                date.week(chrono::Weekday::Mon).checked_first_day()?,
                0,
                0,
                0,
            ),
            Self::Month => (date.with_day(1)?, 0, 0, 0),
            Self::Year => (date.with_ordinal(1)?, 0, 0, 0),
        };
        Some(date.and_hms_opt(hour, minute, second)?.and_utc())
    }
}

/// What follows `now`: any number of `+1h` or `-7d`, then perhaps `/d` for the whole day.
fn relative(mut rest: &str, now: DateTime<Utc>) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let mut moment = now;
    let mut unit = Unit::Fraction;
    while !rest.is_empty() {
        let (sign, after) = rest.split_at_checked(1)?;
        if sign == "/" {
            let mut letters = after.chars();
            unit = Unit::from_letter(letters.next()?)?;
            if letters.next().is_some() {
                return None;
            }
            break;
        }
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let count: i64 = after[..digits].parse().ok()?;
        let count = match sign {
            "+" => count,
            "-" => -count,
            _ => return None,
        };
        let letter = after[digits..].chars().next()?;
        moment = Unit::from_letter(letter)?.add(moment, count)?;
        rest = &after[digits + letter.len_utf8()..];
    }
    let start = unit.start(moment)?;
    Some((start, unit.add(start, 1)?))
}

/// A date, and perhaps a time, of which any number of parts are left out at the end.
fn absolute(value: &str) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let (date, time) = match value.split_once(['T', 't', ' ']) {
        Some((date, time)) => (date, Some(time)),
        None => (value, None),
    };
    let mut parts = date.split('-');
    let year = number(parts.next()?, 4)?;
    let month = parts.next().map(|p| number(p, 2));
    let day = parts.next().map(|p| number(p, 2));
    if parts.next().is_some() {
        return None;
    }
    let unit = match (month, day) {
        (None, _) => Unit::Year,
        (_, None) => Unit::Month,
        _ => Unit::Day,
    };
    let date = NaiveDate::from_ymd_opt(
        i32::try_from(year).ok()?,
        month.unwrap_or(Some(1))?,
        day.unwrap_or(Some(1))?,
    )?;
    let (start, unit) = match time {
        None => (date.and_hms_opt(0, 0, 0)?.and_utc(), unit),
        Some(time) if matches!(unit, Unit::Day) => time_of_day(date, time)?,
        Some(_) => return None,
    };
    Some((start, unit.add(start, 1)?))
}

fn time_of_day(date: NaiveDate, time: &str) -> Option<(DateTime<Utc>, Unit)> {
    let (time, zone) = match time.find(['Z', 'z', '+', '-']) {
        Some(at) => time.split_at(at),
        None => (time, ""),
    };
    let zone = match zone {
        "" | "Z" | "z" => FixedOffset::east_opt(0)?,
        zone => {
            let digits = zone[1..].replace(':', "");
            let (hours, minutes) = digits.split_at_checked(2)?;
            let minutes = if minutes.is_empty() {
                0
            } else {
                number(minutes, 2)?
            };
            let seconds = i32::try_from(number(hours, 2)? * 3600 + minutes * 60).ok()?;
            FixedOffset::east_opt(if zone.starts_with('-') {
                -seconds
            } else {
                seconds
            })?
        }
    };
    let (time, fraction) = match time.split_once('.') {
        Some((time, fraction)) => (time, Some(fraction)),
        None => (time, None),
    };
    let mut parts = time.split(':');
    let hour = number(parts.next()?, 2)?;
    let minute = parts.next().map(|p| number(p, 2));
    let second = parts.next().map(|p| number(p, 2));
    if parts.next().is_some() || (fraction.is_some() && second.is_none()) {
        return None;
    }
    let mut unit = match (minute, second) {
        (None, _) => Unit::Hour,
        (_, None) => Unit::Minute,
        _ => Unit::Second,
    };
    let mut micros = 0;
    if let Some(fraction) = fraction {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        micros = format!("{fraction:0<6}").get(..6)?.parse().ok()?;
        unit = Unit::Fraction;
    }
    let local: NaiveDateTime = date.and_hms_micro_opt(
        hour,
        minute.unwrap_or(Some(0))?,
        second.unwrap_or(Some(0))?,
        micros,
    )?;
    let start = local.and_local_timezone(zone).single()?.with_timezone(&Utc);
    Some((start, unit))
}

fn number(digits: &str, length: usize) -> Option<u32> {
    let plain = digits.len() == length && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| digits.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(value: &str) -> Option<(String, String)> {
        let now = "2026-12-25T08:30:15.5Z".parse().unwrap();
        let text = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        date_span(value, now).map(|(start, end)| (text(start), text(end)))
    }

    #[test]
    fn a_date_stands_for_all_of_the_time_that_it_leaves_open() {
        for (value, start, end) in [
            ("2026", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            ("2026-12", "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            ("2028-02-29", "2028-02-29T00:00:00Z", "2028-03-01T00:00:00Z"),
            (
                "2026-12-24T09",
                "2026-12-24T09:00:00Z",
                "2026-12-24T10:00:00Z",
            ),
            (
                "2026-12-24 09:30",
                "2026-12-24T09:30:00Z",
                "2026-12-24T09:31:00Z",
            ),
            (
                "2026-12-24T09:30:05Z",
                "2026-12-24T09:30:05Z",
                "2026-12-24T09:30:06Z",
            ),
            (
                "2026-12-24T09:30:05.25Z",
                "2026-12-24T09:30:05.250Z",
                "2026-12-24T09:30:05.250001Z",
            ),
            (
                "2026-12-24T09:30:05.123456789Z",
                "2026-12-24T09:30:05.123456Z",
                "2026-12-24T09:30:05.123457Z",
            ),
            (
                "2026-12-25T08:00+11:00",
                "2026-12-24T21:00:00Z",
                "2026-12-24T21:01:00Z",
            ),
            (
                "2026-12-25T08:00-0330",
                "2026-12-25T11:30:00Z",
                "2026-12-25T11:31:00Z",
            ),
            (
                "now",
                "2026-12-25T08:30:15.500Z",
                "2026-12-25T08:30:15.500001Z",
            ),
            (
                "NOW-7d",
                "2026-12-18T08:30:15.500Z",
                "2026-12-18T08:30:15.500001Z",
            ),
            (
                "now-1M+2h",
                "2026-11-25T10:30:15.500Z",
                "2026-11-25T10:30:15.500001Z",
            ),
            ("now/d", "2026-12-25T00:00:00Z", "2026-12-26T00:00:00Z"),
            ("now-1d/d", "2026-12-24T00:00:00Z", "2026-12-25T00:00:00Z"),
            ("now/w", "2026-12-21T00:00:00Z", "2026-12-28T00:00:00Z"),
            ("now/M", "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"),
            ("now/y", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
        ] {
            let expected = Some((start.to_string(), end.to_string()));
            assert_eq!(span(value), expected, "{value}");
        }
    }

    #[test]
    fn anything_else_is_not_a_date() {
        for value in [
            "",
            "yesterday",
            "26",
            "2026-",
            "2026-1",
            "2026-13",
            "2026-02-30",
            "2026-12-24T",
            "2026-12T09",
            "2026-12-24T25",
            "2026-12-24T09:30.5",
            "2026-12-24T09:30:05.",
            "2026-12-24T09:30+",
            "2026-12-24T09:30+99:99",
            "2026-12-24-01",
            "20261224",
            "٢٠٢٦",
            "now7d",
            "now-",
            "now-7",
            "now-7x",
            "now-7é",
            "now/",
            "now/dd",
            "now-99999999999999999999d",
            "now-999999999999d",
            "now-9999999999M",
            "nowé",
            "日本語",
            "+2026",
            "2026-12-24T09:30:05Zé",
        ] {
            assert_eq!(span(value), None, "{value}");
        }
    }
}
