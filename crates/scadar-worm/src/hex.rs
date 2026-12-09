use crate::error::{WormError, WormResult};

/// Encode a byte slice into lowercase hexadecimal without external dependencies.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(hex_digit(b >> 4));
        out.push(hex_digit(b & 0x0f));
    }
    out
}

/// Decode strict lowercase hexadecimal into exactly `expected_bytes` bytes.
///
/// Rejects uppercase digits, odd lengths, non-hex characters, and any length other than
/// `2 * expected_bytes`, so every byte string has exactly one accepted encoding.
pub fn decode_hex(hex: &str, expected_bytes: usize) -> WormResult<Vec<u8>> {
    let malformed = || WormError::MalformedHex {
        expected_bytes,
        input_len: hex.len(),
    };
    if hex.len() != expected_bytes.checked_mul(2).ok_or_else(malformed)? {
        return Err(malformed());
    }
    let mut out = Vec::with_capacity(expected_bytes);
    for &[hi, lo] in hex.as_bytes().as_chunks::<2>().0 {
        let hi = nibble(hi).ok_or_else(malformed)?;
        let lo = nibble(lo).ok_or_else(malformed)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode a strict lowercase 64-character hex string into a 32-byte array.
pub(crate) fn decode_hex32(hex: &str) -> WormResult<[u8; 32]> {
    decode_hex(hex, 32)?
        .try_into()
        .map_err(|_| WormError::MalformedHex {
            expected_bytes: 32,
            input_len: hex.len(),
        })
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0'.saturating_add(n)),
        _ => char::from(b'a'.saturating_add(n.saturating_sub(10))),
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_strictness() -> WormResult<()> {
        let bytes = [0x00, 0x7f, 0xab, 0xff];
        let hex = encode_hex(&bytes);
        assert_eq!(hex, "007fabff");
        assert_eq!(decode_hex(&hex, 4)?, bytes.to_vec());
        assert!(matches!(
            decode_hex("007FABFF", 4),
            Err(WormError::MalformedHex { .. })
        ));
        assert!(matches!(
            decode_hex("007fab", 4),
            Err(WormError::MalformedHex { .. })
        ));
        assert!(matches!(
            decode_hex("007fabzz", 4),
            Err(WormError::MalformedHex { .. })
        ));
        Ok(())
    }
}
