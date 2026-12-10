//! Username prefixes reserved for directory sign-in actors.

/// Prefix of OpenID Connect sign-in actors (`oidc:<username>`); reserved, so no local
/// account can pass for a directory user in the audit trail.
pub const DIRECTORY_USER_PREFIX: &str = "oidc:";

/// Prefix of LDAP / Active Directory sign-in actors (`ldap:<username>`); reserved too.
pub const LDAP_USER_PREFIX: &str = "ldap:";

/// Username prefixes reserved for directory sign-in.
pub const RESERVED_USER_PREFIXES: [&str; 2] = [DIRECTORY_USER_PREFIX, LDAP_USER_PREFIX];

/// True when `username` starts with a prefix of [`RESERVED_USER_PREFIXES`].
#[must_use]
pub fn is_reserved_username(username: &str) -> bool {
    RESERVED_USER_PREFIXES
        .iter()
        .any(|p| username.starts_with(p))
}
