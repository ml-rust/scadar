//! TOTP against the RFC 4226 and RFC 6238 test vectors, base32 against RFC 4648, and
//! enrolment output.

use std::fs;

use super::support::{TempDir, TestResult};
use crate::host::totp::{
    TotpSecretError, base32_decode, base32_encode, decode_secret, hotp, hotp_value, matching_step,
    step_at,
};
use crate::host::totp_enrol::{totp_enrolment, write_totp_secret};

/// The RFC 4226 and RFC 6238 SHA-1 secret.
const RFC_KEY: &[u8] = b"12345678901234567890";

#[test]
fn hotp_matches_rfc_4226_vectors() -> TestResult {
    let expected = [
        755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489,
    ];
    for (counter, code) in (0_u64..).zip(expected) {
        assert_eq!(hotp(RFC_KEY, counter), Some(code), "counter {counter}");
    }
    Ok(())
}

#[test]
fn totp_matches_rfc_6238_sha1_vectors() -> TestResult {
    for (seconds, code) in [
        (59_i64, 94_287_082_u32),
        (1_111_111_109, 7_081_804),
        (1_111_111_111, 14_050_471),
        (1_234_567_890, 89_005_924),
        (2_000_000_000, 69_279_037),
        (20_000_000_000, 65_353_130),
    ] {
        let step = step_at(seconds * 1_000).ok_or("negative time")?;
        let value = hotp_value(RFC_KEY, step).ok_or("truncation failed")?;
        assert_eq!(value % 100_000_000, code, "T={seconds}");
    }
    Ok(())
}

#[test]
fn codes_match_one_step_either_side_only() -> TestResult {
    let now = 1_111_111_111_000_i64;
    let step = step_at(now).ok_or("negative time")?;
    for offset in [-1_i64, 0, 1] {
        let at = u64::try_from(i64::try_from(step)? + offset)?;
        let code = format!("{:06}", hotp(RFC_KEY, at).ok_or("no code")?);
        assert_eq!(
            matching_step(RFC_KEY, &code, now),
            Some(at),
            "offset {offset}"
        );
    }
    for far in [step - 2, step + 2] {
        let code = format!("{:06}", hotp(RFC_KEY, far).ok_or("no code")?);
        assert_eq!(matching_step(RFC_KEY, &code, now), None);
    }
    let code = format!("{:06}", hotp(RFC_KEY, step).ok_or("no code")?);
    let short = code.get(..5).ok_or("short code")?;
    for malformed in [short, "12345a", " 123456", "1234567", ""] {
        assert_eq!(
            matching_step(RFC_KEY, malformed, now),
            None,
            "{malformed:?}"
        );
    }
    assert_eq!(matching_step(RFC_KEY, &code, -1), None);
    Ok(())
}

#[test]
fn base32_follows_rfc_4648() -> TestResult {
    for (plain, text) in [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32_encode(plain.as_bytes()).as_str(), text);
        assert_eq!(base32_decode(text)?.as_slice(), plain.as_bytes());
    }
    assert_eq!(base32_decode("mzxw 6ytb-oi======")?.as_slice(), b"foobar");
    assert_eq!(
        base32_decode("MZ1W"),
        Err(TotpSecretError::NotBase32 { position: 2 })
    );
    assert_eq!(
        decode_secret("MZXW6YTBOI"),
        Err(TotpSecretError::TooShort { bytes: 6 })
    );
    let rfc = base32_encode(RFC_KEY);
    assert_eq!(rfc.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(decode_secret(&rfc)?.as_slice(), RFC_KEY);
    Ok(())
}

#[test]
fn enrolment_prints_a_parsable_otpauth_uri_and_writes_once() -> TestResult {
    let enrolment = totp_enrolment("alice", "node a")?;
    assert_eq!(enrolment.secret.len(), 32);
    assert_eq!(decode_secret(&enrolment.secret)?.len(), 20);
    let uri = enrolment.uri.as_str();
    let rest = uri.strip_prefix("otpauth://totp/").ok_or("not otpauth")?;
    let (label, query) = rest.split_once('?').ok_or("no query")?;
    assert_eq!(label, "scadar:alice%40node%20a");
    let params: Vec<(&str, &str)> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    assert!(params.contains(&("secret", enrolment.secret.as_str())));
    for pair in [
        ("issuer", "scadar"),
        ("algorithm", "SHA1"),
        ("digits", "6"),
        ("period", "30"),
    ] {
        assert!(params.contains(&pair), "{pair:?} missing from {uri}");
    }
    assert_eq!(format!("{enrolment:?}"), "TotpEnrolment { .. }");

    let dir = TempDir::new("totp-enrol")?;
    let out = dir.0.join("alice.totp");
    write_totp_secret(&out, &enrolment)?;
    assert_eq!(
        fs::read_to_string(&out)?,
        format!("{}\n", enrolment.secret.as_str())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out)?.permissions().mode() & 0o777, 0o600);
    }
    let other = totp_enrolment("alice", "node a")?;
    assert!(write_totp_secret(&out, &other).is_err());
    assert_eq!(
        fs::read_to_string(&out)?,
        format!("{}\n", enrolment.secret.as_str())
    );
    Ok(())
}
