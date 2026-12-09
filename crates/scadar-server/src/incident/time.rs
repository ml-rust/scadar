//! Window bound parsing: Unix milliseconds or an RFC 3339 timestamp.

use super::error::IncidentError;

const MS_PER_SEC: i64 = 1_000;
const SECS_PER_DAY: i64 = 86_400;

fn bad(input: &str) -> IncidentError {
    IncidentError::BadTime(input.to_owned())
}

fn digits(s: &str, input: &str) -> Result<i64, IncidentError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(input));
    }
    s.parse().map_err(|_| bad(input))
}

/// Days since 1970-01-01 of a proleptic Gregorian civil date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse `YYYY-MM-DDTHH:MM:SS[.fff…](Z|±HH:MM)`; fraction beyond milliseconds is cut.
fn parse_rfc3339(input: &str) -> Result<i64, IncidentError> {
    let (date, rest) = input.split_once(['T', 't']).ok_or_else(|| bad(input))?;
    let mut d = date.split('-');
    let (Some(y), Some(mo), Some(da), None) = (d.next(), d.next(), d.next(), d.next()) else {
        return Err(bad(input));
    };
    let (year, month, day) = (digits(y, input)?, digits(mo, input)?, digits(da, input)?);
    if y.len() != 4 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(bad(input));
    }
    let (clock, offset_secs) = if let Some(c) = rest.strip_suffix(['Z', 'z']) {
        (c, 0)
    } else {
        let at = rest.rfind(['+', '-']).ok_or_else(|| bad(input))?;
        let (c, off) = rest.split_at(at);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let (oh, om) = off
            .get(1..)
            .and_then(|o| o.split_once(':'))
            .ok_or_else(|| bad(input))?;
        let (oh, om) = (digits(oh, input)?, digits(om, input)?);
        if oh > 23 || om > 59 {
            return Err(bad(input));
        }
        (c, sign * (oh * 3_600 + om * 60))
    };
    let (hms, frac) = clock.split_once('.').unwrap_or((clock, ""));
    let mut t = hms.split(':');
    let (Some(h), Some(mi), Some(s), None) = (t.next(), t.next(), t.next(), t.next()) else {
        return Err(bad(input));
    };
    let (hour, min, sec) = (digits(h, input)?, digits(mi, input)?, digits(s, input)?);
    if hour > 23 || min > 59 || sec > 60 {
        return Err(bad(input));
    }
    let ms = if frac.is_empty() {
        0
    } else {
        let head: String = frac.chars().chain("000".chars()).take(3).collect();
        digits(frac, input)?;
        digits(&head, input)?
    };
    let days = days_from_civil(year, month, day);
    let secs = days * SECS_PER_DAY + hour * 3_600 + min * 60 + sec - offset_secs;
    Ok(secs * MS_PER_SEC + ms)
}

/// Parse a window bound: a decimal Unix millisecond count or an RFC 3339 timestamp.
pub fn parse_time_ms(input: &str) -> Result<i64, IncidentError> {
    let trimmed = input.trim();
    if let Ok(ms) = trimmed.parse::<i64>() {
        return Ok(ms);
    }
    parse_rfc3339(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_millis_and_rfc3339() -> Result<(), IncidentError> {
        assert_eq!(parse_time_ms("1700000000000")?, 1_700_000_000_000);
        assert_eq!(parse_time_ms("1970-01-01T00:00:00Z")?, 0);
        assert_eq!(parse_time_ms("2023-11-14T22:13:20Z")?, 1_700_000_000_000);
        assert_eq!(parse_time_ms("2023-11-14T22:13:20.5Z")?, 1_700_000_000_500);
        assert_eq!(
            parse_time_ms("2023-11-15T00:13:20+02:00")?,
            1_700_000_000_000
        );
        assert!(parse_time_ms("yesterday").is_err());
        assert!(parse_time_ms("2023-13-01T00:00:00Z").is_err());
        Ok(())
    }
}
