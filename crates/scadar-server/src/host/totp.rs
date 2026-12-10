//! Time-based one-time passwords (RFC 6238 over RFC 4226 HOTP) with HMAC-SHA1, 30 s steps,
//! and 6 digits, the authenticator-app default; and the RFC 4648 base32 text of the secret.

use std::hint::black_box;

use sha1::{Digest, Sha1};
use thiserror::Error;
use zeroize::Zeroizing;

/// Length of one TOTP time step in milliseconds.
pub(super) const STEP_MS: i64 = 30_000;
/// Digits in a code.
pub(super) const DIGITS: usize = 6;
/// Modulus giving [`DIGITS`] decimal digits.
const MODULUS: u32 = 1_000_000;
/// Shortest accepted secret, 128 bits (RFC 4226 R6).
pub(super) const MIN_SECRET_BYTES: usize = 16;
/// Length of a generated secret, the recommended 160 bits.
pub(super) const NEW_SECRET_BYTES: usize = 20;
/// SHA-1 input block length.
const BLOCK_LEN: usize = 64;
/// RFC 4648 base32 alphabet.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Why a TOTP secret was refused; never carries secret material.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TotpSecretError {
    /// A character outside the base32 alphabet.
    #[error("not base32: unexpected character at position {position}")]
    NotBase32 {
        /// Zero-based character position.
        position: usize,
    },
    /// Fewer than 16 bytes (128 bits) after decoding.
    #[error("secret is {bytes} bytes; at least {MIN_SECRET_BYTES} are needed")]
    TooShort {
        /// Decoded length.
        bytes: usize,
    },
}

/// RFC 2104 HMAC-SHA1 of `message` under `key`.
pub(super) fn hmac_sha1(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 20]> {
    let mut block = Zeroizing::new([0_u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let digest: Zeroizing<[u8; 20]> = Zeroizing::new(Sha1::digest(key).into());
        for (slot, byte) in block.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
    } else {
        for (slot, byte) in block.iter_mut().zip(key) {
            *slot = *byte;
        }
    }
    let mut inner = Sha1::new();
    let mut outer = Sha1::new();
    let mut pad = Zeroizing::new([0_u8; BLOCK_LEN]);
    for (p, k) in pad.iter_mut().zip(block.iter()) {
        *p = k ^ 0x36;
    }
    inner.update(pad.as_slice());
    for (p, k) in pad.iter_mut().zip(block.iter()) {
        *p = k ^ 0x5c;
    }
    outer.update(pad.as_slice());
    inner.update(message);
    let inner_digest: Zeroizing<[u8; 20]> = Zeroizing::new(inner.finalize().into());
    outer.update(inner_digest.as_slice());
    Zeroizing::new(outer.finalize().into())
}

/// RFC 4226 dynamic truncation of the HMAC-SHA1 of `counter`: a 31-bit value whose low
/// decimal digits are the code.
pub(super) fn hotp_value(key: &[u8], counter: u64) -> Option<u32> {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let offset = usize::from(mac.last()? & 0x0f);
    let word: [u8; 4] = mac.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(word) & 0x7fff_ffff)
}

/// Six-digit HOTP code for `counter`.
pub(super) fn hotp(key: &[u8], counter: u64) -> Option<u32> {
    hotp_value(key, counter).map(|v| v % MODULUS)
}

/// TOTP time step holding `now_ms`; `None` before the Unix epoch.
pub(super) fn step_at(now_ms: i64) -> Option<u64> {
    u64::try_from(now_ms.div_euclid(STEP_MS)).ok()
}

/// Parse a submitted code of exactly [`DIGITS`] ASCII digits.
fn parse_code(code: &str) -> Option<u32> {
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

/// The latest step within one step of `now_ms` whose code equals `code`; `None` when no
/// step matches or `code` is not six digits.
///
/// All three steps are computed and compared without an early exit, so the timing does
/// not reveal which step matched.
pub(super) fn matching_step(key: &[u8], code: &str, now_ms: i64) -> Option<u64> {
    let submitted = parse_code(code)?;
    let now = step_at(now_ms)?;
    let mut found = None;
    for step in [now.checked_sub(1), Some(now), now.checked_add(1)]
        .into_iter()
        .flatten()
    {
        let expected = hotp(key, step)?;
        if black_box(expected ^ submitted) == 0 {
            found = Some(step);
        }
    }
    found
}

/// RFC 4648 base32 of `bytes`, upper case, without padding.
pub(super) fn base32_encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(8) / 5 + 1));
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            push_symbol(&mut out, buffer >> bits);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        push_symbol(&mut out, buffer << (5 - bits));
    }
    out
}

fn push_symbol(out: &mut String, index: u32) {
    let symbol = usize::try_from(index & 0x1f)
        .ok()
        .and_then(|i| ALPHABET.get(i));
    if let Some(symbol) = symbol {
        out.push(char::from(*symbol));
    }
}

/// Decode RFC 4648 base32: case-insensitive, spaces and hyphens ignored, `=` padding
/// optional; trailing bits short of a byte are dropped.
pub(super) fn base32_decode(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpSecretError> {
    let body = text.trim_end_matches('=');
    let mut out = Zeroizing::new(Vec::with_capacity(body.len().saturating_mul(5) / 8));
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for (position, c) in body.chars().enumerate() {
        if c == ' ' || c == '-' {
            continue;
        }
        let upper = u8::try_from(c.to_ascii_uppercase()).ok();
        let value = upper
            .and_then(|u| ALPHABET.iter().position(|a| *a == u))
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(TotpSecretError::NotBase32 { position })?;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.extend(u8::try_from((buffer >> bits) & 0xff).ok());
        }
        buffer &= (1 << bits) - 1;
    }
    Ok(out)
}

/// Decode a configured base32 secret and require at least [`MIN_SECRET_BYTES`].
pub(super) fn decode_secret(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpSecretError> {
    let key = base32_decode(text)?;
    if key.len() < MIN_SECRET_BYTES {
        return Err(TotpSecretError::TooShort { bytes: key.len() });
    }
    Ok(key)
}
