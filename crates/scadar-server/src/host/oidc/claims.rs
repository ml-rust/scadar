//! ID token claim checks (OpenID Connect Core 3.1.3.7) and the group-to-role policy.

use std::collections::BTreeMap;

use scadar_core::Role;
use serde_json::{Map, Value};

use super::error::OidcError;
use crate::config::{MfaClaim, role_rank};

/// Allowed clock difference with the provider, in seconds.
pub(crate) const CLOCK_SKEW_S: i64 = 60;
/// Longest accepted username in bytes.
const MAX_USERNAME_LEN: usize = 64;

/// What the token must say for this sign-in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expect<'a> {
    /// Configured issuer, compared exactly.
    pub(crate) issuer: &'a str,
    /// Client id that must be an audience.
    pub(crate) client_id: &'a str,
    /// Nonce sent with the authorization request.
    pub(crate) nonce: &'a str,
    /// Current time, Unix seconds.
    pub(crate) now_s: i64,
}

/// Which claims name the user and their groups, and how groups become roles.
#[derive(Debug, Clone)]
pub(crate) struct RolePolicy {
    /// Claim holding the username.
    pub(crate) username_claim: String,
    /// Claim holding the groups.
    pub(crate) groups_claim: String,
    /// Group to role.
    pub(crate) role_map: BTreeMap<String, Role>,
    /// Claim proving a second factor, if the provider is trusted to check one.
    pub(crate) mfa_claim: Option<MfaClaim>,
    /// Roles that need a second factor (`security.mfa_required_roles`).
    pub(crate) mfa_roles: Vec<Role>,
}

/// Unicode format characters (general category Cf): invisible marks such as zero-width
/// spaces, bidirectional overrides, and the byte order mark that would let two usernames
/// look alike.
const FORMAT_CHARS: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{06DD}', '\u{06DD}'),
    ('\u{070F}', '\u{070F}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08E2}', '\u{08E2}'),
    ('\u{180E}', '\u{180E}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{202A}', '\u{202E}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0001}', '\u{E0001}'),
    ('\u{E0020}', '\u{E007F}'),
];

/// True for a Unicode format character (general category Cf).
fn is_format(c: char) -> bool {
    FORMAT_CHARS.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
}

fn int(claims: &Map<String, Value>, name: &str) -> Option<i64> {
    claims.get(name).and_then(Value::as_i64)
}

/// Strings of a claim that is a string or a list of strings.
fn strings<'a>(claims: &'a Map<String, Value>, name: &str) -> Vec<&'a str> {
    match claims.get(name) {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Check `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, and `nonce`, allowing
/// [`CLOCK_SKEW_S`] of clock difference.
pub(crate) fn check_claims(
    claims: &Map<String, Value>,
    expect: &Expect<'_>,
) -> Result<(), OidcError> {
    if claims.get("iss").and_then(Value::as_str) != Some(expect.issuer) {
        return Err(OidcError::Claim("iss"));
    }
    let audiences = strings(claims, "aud");
    if !audiences.contains(&expect.client_id) {
        return Err(OidcError::Claim("aud"));
    }
    match claims.get("azp") {
        Some(azp) if azp.as_str() != Some(expect.client_id) => {
            return Err(OidcError::Claim("azp"));
        }
        None if audiences.len() > 1 => return Err(OidcError::Claim("azp")),
        _ => {}
    }
    let exp = int(claims, "exp").ok_or(OidcError::Claim("exp"))?;
    if expect.now_s >= exp.saturating_add(CLOCK_SKEW_S) {
        return Err(OidcError::Claim("exp"));
    }
    let iat = int(claims, "iat").ok_or(OidcError::Claim("iat"))?;
    if iat > expect.now_s.saturating_add(CLOCK_SKEW_S) {
        return Err(OidcError::Claim("iat"));
    }
    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf.as_i64().ok_or(OidcError::Claim("nbf"))?;
        if nbf > expect.now_s.saturating_add(CLOCK_SKEW_S) {
            return Err(OidcError::Claim("nbf"));
        }
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(expect.nonce) {
        return Err(OidcError::Claim("nonce"));
    }
    Ok(())
}

impl RolePolicy {
    /// Username from the username claim: 1 to 64 bytes without control or format
    /// characters and without leading or trailing whitespace.
    pub(crate) fn username(&self, claims: &Map<String, Value>) -> Result<String, OidcError> {
        claims
            .get(&self.username_claim)
            .and_then(Value::as_str)
            .filter(|u| {
                !u.is_empty()
                    && u.trim() == *u
                    && u.len() <= MAX_USERNAME_LEN
                    && !u.chars().any(|c| c.is_control() || is_format(c))
            })
            .map(str::to_owned)
            .ok_or(OidcError::Claim("username"))
    }

    /// The most privileged role mapped from the user's groups, once the second-factor
    /// policy for that role is met.
    pub(crate) fn role(&self, claims: &Map<String, Value>) -> Result<Role, OidcError> {
        let role = strings(claims, &self.groups_claim)
            .into_iter()
            .filter_map(|g| self.role_map.get(g).copied())
            .max_by_key(|r| role_rank(*r))
            .ok_or(OidcError::NoRole)?;
        if self.mfa_roles.contains(&role) {
            let proven = self.mfa_claim.as_ref().is_some_and(|m| {
                strings(claims, &m.claim)
                    .iter()
                    .any(|v| m.values.iter().any(|want| want == v))
            });
            if !proven {
                return Err(OidcError::MfaRequired(role.as_str()));
            }
        }
        Ok(role)
    }
}
