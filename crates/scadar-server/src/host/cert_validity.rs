//! End of validity of an X.509 certificate, read with a minimal DER walk.
//!
//! Only the path `Certificate -> tbsCertificate -> validity -> notAfter` is followed; the
//! certificate is not verified. rustls checks signatures and dates during the handshake.

use time::{Date, Month, PrimitiveDateTime, Time};

/// DER tag of a SEQUENCE.
const SEQUENCE: u8 = 0x30;
/// DER tag of the explicit `[0]` version field.
const VERSION: u8 = 0xa0;
/// DER tag of an INTEGER.
const INTEGER: u8 = 0x02;
/// DER tag of a UTCTime.
const UTC_TIME: u8 = 0x17;
/// DER tag of a GeneralizedTime.
const GENERALIZED_TIME: u8 = 0x18;
/// Most length bytes accepted in a long-form DER length.
const MAX_LEN_BYTES: usize = 4;

/// One DER element: tag, content, and the bytes after it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > MAX_LEN_BYTES {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(n)?;
        let len = bytes.iter().try_fold(0_usize, |acc, b| {
            acc.checked_mul(256)?.checked_add(usize::from(*b))
        })?;
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// Content of the element at the start of `input` when it carries `tag`, and the rest.
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, content, rest) = element(input)?;
    (found == tag).then_some((content, rest))
}

/// Decimal value of ASCII digits.
fn digits(raw: &[u8]) -> Option<u32> {
    raw.iter().try_fold(0_u32, |acc, b| {
        b.is_ascii_digit()
            .then(|| acc.checked_mul(10)?.checked_add(u32::from(b - b'0')))
            .flatten()
    })
}

/// Unix milliseconds of a `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime`
/// (`YYYYMMDDHHMMSSZ`) value.
fn time_ms(tag: u8, raw: &[u8]) -> Option<i64> {
    let (year, rest) = match tag {
        UTC_TIME => {
            let (yy, rest) = raw.split_at_checked(2)?;
            let yy = digits(yy)?;
            // RFC 5280: 50..=99 are 19xx, 00..=49 are 20xx.
            (if yy >= 50 { 1_900 + yy } else { 2_000 + yy }, rest)
        }
        GENERALIZED_TIME => {
            let (yyyy, rest) = raw.split_at_checked(4)?;
            (digits(yyyy)?, rest)
        }
        _ => return None,
    };
    let (body, zone) = rest.split_at_checked(10)?;
    if zone != b"Z" {
        return None;
    }
    let field = |at: usize| digits(body.get(at..at.checked_add(2)?)?);
    let month = Month::try_from(u8::try_from(field(0)?).ok()?).ok()?;
    let to_u8 = |v: u32| u8::try_from(v).ok();
    let date =
        Date::from_calendar_date(i32::try_from(year).ok()?, month, to_u8(field(2)?)?).ok()?;
    let clock = Time::from_hms(to_u8(field(4)?)?, to_u8(field(6)?)?, to_u8(field(8)?)?).ok()?;
    PrimitiveDateTime::new(date, clock)
        .assume_utc()
        .unix_timestamp()
        .checked_mul(1_000)
}

/// `notAfter` of a DER certificate in Unix milliseconds; `None` when the structure is not
/// an X.509 certificate this walk understands.
pub(super) fn not_after_ms(der: &[u8]) -> Option<i64> {
    let (cert, _) = expect(der, SEQUENCE)?;
    let (tbs, _) = expect(cert, SEQUENCE)?;
    let rest = match expect(tbs, VERSION) {
        Some((_, rest)) => rest,
        None => tbs,
    };
    let (_serial, rest) = expect(rest, INTEGER)?;
    let (_signature, rest) = expect(rest, SEQUENCE)?;
    let (_issuer, rest) = expect(rest, SEQUENCE)?;
    let (validity, _) = expect(rest, SEQUENCE)?;
    let (_, _not_before, rest) = element(validity)?;
    let (tag, not_after, _) = element(rest)?;
    time_ms(tag, not_after)
}
