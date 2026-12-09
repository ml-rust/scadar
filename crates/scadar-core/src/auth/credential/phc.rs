use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use super::hmac::derive_pbkdf2_zeroizing;
use super::policy::{KdfParams, hash_error};
use crate::auth::config::{MAX_PASSWORD_SALT_BYTES, MIN_PASSWORD_SALT_BYTES};
use crate::error::{CoreError, CoreResult};

/// Derived digest length in bytes for every supported KDF.
pub(super) const DIGEST_LEN: usize = 32;

const MAX_PHC_LEN: usize = 256;
const MAX_DECIMAL_DIGITS: usize = 10;
const ARGON2_VERSION_FIELD: &str = "v=19";
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Decoded PHC string fields.
pub(super) struct ParsedPhc {
    /// KDF algorithm and costs.
    pub(super) params: KdfParams,
    /// Raw salt bytes, wiped on drop.
    pub(super) salt: Zeroizing<Vec<u8>>,
    /// Raw 32-byte digest, wiped on drop.
    pub(super) digest: Zeroizing<[u8; DIGEST_LEN]>,
}

/// Derive a 32-byte digest of `secret` under `params` after enforcing the stored-hash caps.
pub(super) fn derive(
    params: KdfParams,
    secret: &[u8],
    salt: &[u8],
) -> CoreResult<Zeroizing<[u8; DIGEST_LEN]>> {
    params.check_caps()?;
    match params {
        KdfParams::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => {
            let argon_params =
                Params::new(m_cost_kib, t_cost, p_cost, Some(DIGEST_LEN)).map_err(argon_error)?;
            let context = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
            let mut out = Zeroizing::new([0_u8; DIGEST_LEN]);
            context
                .hash_password_into(secret, salt, out.as_mut_slice())
                .map_err(argon_error)?;
            Ok(out)
        }
        KdfParams::Pbkdf2Sha256 { iterations } => derive_pbkdf2_zeroizing(secret, salt, iterations),
    }
}

/// Encode `params`, `salt`, and `digest` as a PHC string.
pub(super) fn encode(params: KdfParams, salt: &[u8], digest: &[u8; DIGEST_LEN]) -> String {
    let salt_b64 = b64_encode(salt);
    let digest_b64 = b64_encode(digest);
    match params {
        KdfParams::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => format!(
            "$argon2id${ARGON2_VERSION_FIELD}$m={m_cost_kib},t={t_cost},p={p_cost}${salt_b64}${digest_b64}"
        ),
        KdfParams::Pbkdf2Sha256 { iterations } => {
            format!("$pbkdf2-sha256$i={iterations}${salt_b64}${digest_b64}")
        }
    }
}

/// Return the PHC header (algorithm, version, and costs) without salt or digest.
pub(super) fn header(params: KdfParams) -> String {
    match params {
        KdfParams::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => format!("$argon2id${ARGON2_VERSION_FIELD}$m={m_cost_kib},t={t_cost},p={p_cost}"),
        KdfParams::Pbkdf2Sha256 { iterations } => format!("$pbkdf2-sha256$i={iterations}"),
    }
}

/// Strictly parse a canonical PHC string, rejecting out-of-cap costs before any hashing.
pub(super) fn parse(phc: &str) -> CoreResult<ParsedPhc> {
    if phc.len() > MAX_PHC_LEN {
        return Err(phc_error("string too long"));
    }
    let mut fields = phc.split('$');
    if fields.next() != Some("") {
        return Err(phc_error("missing leading '$'"));
    }
    let params = match next_field(&mut fields, "algorithm")? {
        "argon2id" => {
            if next_field(&mut fields, "version")? != ARGON2_VERSION_FIELD {
                return Err(phc_error("unsupported argon2 version"));
            }
            parse_argon2_params(next_field(&mut fields, "params")?)?
        }
        "pbkdf2-sha256" => KdfParams::Pbkdf2Sha256 {
            iterations: parse_key_value(Some(next_field(&mut fields, "params")?), "i")?,
        },
        _ => return Err(phc_error("unsupported algorithm")),
    };
    let salt = Zeroizing::new(b64_decode(next_field(&mut fields, "salt")?)?);
    let digest_bytes = Zeroizing::new(b64_decode(next_field(&mut fields, "hash")?)?);
    if fields.next().is_some() {
        return Err(phc_error("trailing fields"));
    }
    if !(MIN_PASSWORD_SALT_BYTES..=MAX_PASSWORD_SALT_BYTES).contains(&salt.len()) {
        return Err(phc_error("salt length out of range"));
    }
    let digest = <[u8; DIGEST_LEN]>::try_from(digest_bytes.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| phc_error("hash length is not 32 bytes"))?;
    params.check_caps()?;
    Ok(ParsedPhc {
        params,
        salt,
        digest,
    })
}

fn next_field<'a>(fields: &mut std::str::Split<'a, char>, name: &str) -> CoreResult<&'a str> {
    fields
        .next()
        .filter(|field| !field.is_empty())
        .ok_or_else(|| phc_error(&format!("missing {name}")))
}

fn parse_argon2_params(field: &str) -> CoreResult<KdfParams> {
    let mut pairs = field.split(',');
    let m_cost_kib = parse_key_value(pairs.next(), "m")?;
    let t_cost = parse_key_value(pairs.next(), "t")?;
    let p_cost = parse_key_value(pairs.next(), "p")?;
    if pairs.next().is_some() {
        return Err(phc_error("unexpected argon2 parameter"));
    }
    Ok(KdfParams::Argon2id {
        m_cost_kib,
        t_cost,
        p_cost,
    })
}

fn parse_key_value(pair: Option<&str>, key: &str) -> CoreResult<u32> {
    let value = pair
        .and_then(|pair| pair.strip_prefix(key))
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or_else(|| phc_error(&format!("missing parameter '{key}'")))?;
    let canonical = !value.is_empty()
        && value.len() <= MAX_DECIMAL_DIGITS
        && value.bytes().all(|b| b.is_ascii_digit())
        && !(value.len() > 1 && value.starts_with('0'));
    if !canonical {
        return Err(phc_error(&format!("non-canonical parameter '{key}'")));
    }
    value
        .parse::<u32>()
        .map_err(|_| phc_error(&format!("parameter '{key}' out of range")))
}

/// Encode bytes with the unpadded standard Base64 alphabet used by PHC strings.
pub(super) fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = u32::from_be_bytes([0, b0, b1, b2]);
        let chars = chunk.len().saturating_add(1);
        for shift in [18_u32, 12, 6, 0].iter().take(chars) {
            let index = (n >> shift) & 0x3f;
            if let Some(&c) = B64_ALPHABET.get(index as usize) {
                out.push(char::from(c));
            }
        }
    }
    out
}

/// Decode unpadded standard Base64, rejecting non-canonical trailing bits.
pub(super) fn b64_decode(text: &str) -> CoreResult<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(phc_error("invalid base64 length"));
    }
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(3) / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0_u32;
        for &c in chunk {
            n = (n << 6) | sextet_value(c)?;
        }
        match chunk.len() {
            4 => {
                let [_, a, b, c] = n.to_be_bytes();
                out.extend_from_slice(&[a, b, c]);
            }
            3 => {
                if n & 0x3 != 0 {
                    return Err(phc_error("non-canonical base64"));
                }
                let [_, _, a, b] = (n >> 2).to_be_bytes();
                out.extend_from_slice(&[a, b]);
            }
            2 => {
                if n & 0xf != 0 {
                    return Err(phc_error("non-canonical base64"));
                }
                let [_, _, _, a] = (n >> 4).to_be_bytes();
                out.push(a);
            }
            _ => return Err(phc_error("invalid base64 length")),
        }
    }
    Ok(out)
}

fn sextet_value(c: u8) -> CoreResult<u32> {
    let value = match c {
        b'A'..=b'Z' => c.saturating_sub(b'A'),
        b'a'..=b'z' => c.saturating_sub(b'a').saturating_add(26),
        b'0'..=b'9' => c.saturating_sub(b'0').saturating_add(52),
        b'+' => 62,
        b'/' => 63,
        _ => return Err(phc_error("invalid base64 character")),
    };
    Ok(u32::from(value))
}

fn phc_error(detail: &str) -> CoreError {
    hash_error(format!("malformed PHC string: {detail}"))
}

fn argon_error(err: argon2::Error) -> CoreError {
    hash_error(format!("argon2: {err}"))
}
