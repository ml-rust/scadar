//! JOSE pieces of an ID token: the provider's JSON Web Key Set and compact JWS signature
//! checks, RS256 and ES256 only, verified with *ring*.

use ring::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::Deserialize;

use super::error::OidcError;
use crate::http::decode_url;

/// Most keys kept from one key set.
const MAX_KEYS: usize = 32;
/// Longest accepted ID token.
pub(crate) const MAX_TOKEN_LEN: usize = 16 * 1_024;

/// Signature algorithm of an ID token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    /// RSASSA-PKCS1-v1_5 with SHA-256, keys of 2048 to 8192 bits.
    Rs256,
    /// ECDSA on P-256 with SHA-256, fixed-width `r || s`.
    Es256,
}

impl Alg {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Self::Rs256),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }
}

/// Public key material of one JWK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyMaterial {
    /// RSA modulus and exponent, big-endian.
    Rsa {
        /// Modulus.
        n: Vec<u8>,
        /// Public exponent.
        e: Vec<u8>,
    },
    /// Uncompressed P-256 point `04 || x || y`.
    P256(Vec<u8>),
}

/// One usable signing key of the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Jwk {
    /// Key id, if the set names one.
    pub(crate) kid: Option<String>,
    /// Public key.
    pub(crate) key: KeyMaterial,
}

#[derive(Deserialize)]
struct RawJwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<RawJwk>,
}

fn material(raw: &RawJwk) -> Option<KeyMaterial> {
    if raw.usage.as_deref().is_some_and(|u| u != "sig") {
        return None;
    }
    match (raw.kty.as_str(), raw.alg.as_deref()) {
        ("RSA", None | Some("RS256")) => Some(KeyMaterial::Rsa {
            n: decode_url(raw.n.as_deref()?)?,
            e: decode_url(raw.e.as_deref()?)?,
        }),
        ("EC", None | Some("ES256")) if raw.crv.as_deref() == Some("P-256") => {
            let x = decode_url(raw.x.as_deref()?)?;
            let y = decode_url(raw.y.as_deref()?)?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Some(KeyMaterial::P256(point))
        }
        _ => None,
    }
}

/// Usable signing keys of a JWKS document; keys of other types or uses are skipped.
pub(crate) fn parse_jwks(body: &[u8]) -> Result<Vec<Jwk>, OidcError> {
    let raw: RawJwks = serde_json::from_slice(body).map_err(|_| OidcError::Malformed("key set"))?;
    Ok(raw
        .keys
        .iter()
        .filter_map(|k| {
            material(k).map(|key| Jwk {
                kid: k.kid.clone(),
                key,
            })
        })
        .take(MAX_KEYS)
        .collect())
}

impl Jwk {
    /// True when this key can check `alg`.
    pub(crate) const fn fits(&self, alg: Alg) -> bool {
        matches!(
            (&self.key, alg),
            (KeyMaterial::Rsa { .. }, Alg::Rs256) | (KeyMaterial::P256(_), Alg::Es256)
        )
    }

    /// True when `signature` over `message` verifies under this key with `alg`.
    pub(crate) fn verify(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
        match (&self.key, alg) {
            (KeyMaterial::Rsa { n, e }, Alg::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok(),
            (KeyMaterial::P256(point), Alg::Es256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, signature)
                    .is_ok()
            }
            _ => false,
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// A compact JWS split and decoded, its signature not yet checked.
#[derive(Debug, Clone)]
pub(crate) struct Jws {
    /// Signature algorithm from the protected header.
    pub(crate) alg: Alg,
    /// Key id from the protected header.
    pub(crate) kid: Option<String>,
    /// `header.payload` as signed.
    pub(crate) signing_input: Vec<u8>,
    /// Signature bytes.
    pub(crate) signature: Vec<u8>,
    /// Decoded claims object.
    pub(crate) claims: serde_json::Map<String, serde_json::Value>,
}

/// Split and decode a compact JWS. Refuses `alg` other than RS256 or ES256 (so `none`
/// and HMAC never pass), a `crit` header, and tokens over 16 KiB.
pub(crate) fn parse_jws(token: &str) -> Result<Jws, OidcError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(OidcError::Token("too long"));
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::Token("not a compact JWS"));
    };
    let header: Header = decode_url(h)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(OidcError::Token("bad header"))?;
    if header.crit.is_some() {
        return Err(OidcError::Token("critical header extension"));
    }
    let alg = Alg::parse(&header.alg).ok_or(OidcError::Token("algorithm not accepted"))?;
    let claims = decode_url(p)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(OidcError::Token("bad payload"))?;
    let signature = decode_url(s).ok_or(OidcError::Token("bad signature encoding"))?;
    Ok(Jws {
        alg,
        kid: header.kid,
        signing_input: format!("{h}.{p}").into_bytes(),
        signature,
        claims,
    })
}
