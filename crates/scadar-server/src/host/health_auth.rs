//! Health of the sign-in front ends.

use serde::Serialize;

/// Reachability of a directory sign-in back end: the OpenID Connect provider
/// (`auth.oidc`) or the LDAP directory (`auth.ldap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcHealth {
    /// Not contacted yet.
    Unknown,
    /// The last contact succeeded.
    Ok,
    /// The last contact failed; local accounts still sign in, each use raising a
    /// security event.
    Unreachable,
}

impl OidcHealth {
    pub(super) const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Unknown),
            2 => Some(Self::Ok),
            3 => Some(Self::Unreachable),
            _ => None,
        }
    }

    pub(super) const fn as_u8(self) -> u8 {
        match self {
            Self::Unknown => 1,
            Self::Ok => 2,
            Self::Unreachable => 3,
        }
    }
}

/// Reachability of the LDAP directory (`auth.ldap`); the same states as [`OidcHealth`].
pub type LdapHealth = OidcHealth;

/// Sign-in front ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthHealth {
    /// Directory sign-in provider; `None` when `auth.oidc` is not set.
    pub oidc: Option<OidcHealth>,
    /// LDAP directory; `None` when `auth.ldap` is not set.
    pub ldap: Option<LdapHealth>,
}
