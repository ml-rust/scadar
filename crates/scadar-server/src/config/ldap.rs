//! `auth.ldap`: password sign-in against an LDAP directory or Active Directory, and its
//! validation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use scadar_core::{LDAP_USER_PREFIX, Role};
use scadar_drivers::spec::SecretSource;
use serde::Deserialize;

use super::ldap_filter::check_filter;
use super::model::ServerConfig;
use super::validate::Issues;

/// Placeholder of the escaped username in `user_filter`.
pub const LDAP_USERNAME_PLACEHOLDER: &str = "{username}";
/// Why `auth.ldap` is refused without `http.tls`.
pub(crate) const LDAP_NEEDS_TLS: &str =
    "needs http.tls: the sign-in request carries the directory password";
/// Shortest accepted `timeout_ms`.
const MIN_TIMEOUT_MS: u64 = 100;
/// Longest accepted `timeout_ms`.
const MAX_TIMEOUT_MS: u64 = 60_000;

/// Password sign-in against an LDAP directory (Active Directory, OpenLDAP, ...): a service
/// account finds the user, the user's own bind checks the password, and the user's groups
/// decide the role.
///
/// Local accounts keep working beside it and are always tried first. Needs `http.tls`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapConfig {
    /// `ldaps://host[:636]`, or `ldap://host[:389]` with `starttls: true`; plain
    /// unencrypted LDAP is refused.
    pub url: String,
    /// Upgrade an `ldap://` connection with StartTLS before any bind; default false.
    #[serde(default)]
    pub starttls: bool,
    /// PEM CA certificates trusted for the directory instead of the operating system's
    /// store; relative paths resolve against the config file's directory.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// DN of the service account that searches for users.
    pub bind_dn: String,
    /// Password of the service account, as `env:VAR` or `file:PATH`.
    pub bind_password: SecretSource,
    /// Search base of users, such as `OU=Staff,DC=corp,DC=example`.
    pub user_base: String,
    /// Filter finding one user; `{username}` is replaced by the escaped login name.
    /// Default `(&(objectClass=user)(sAMAccountName={username}))` for Active Directory;
    /// OpenLDAP usually needs `(uid={username})`.
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    /// User attribute holding the canonical login name, read from the matched entry and
    /// used as actor `ldap:<value>` whatever name was typed; default `sAMAccountName`
    /// for Active Directory, OpenLDAP usually needs `uid`. Exactly one printable ASCII
    /// value without spaces is required.
    #[serde(default = "default_username_attribute")]
    pub username_attribute: String,
    /// User attribute listing group DNs; default `memberOf`.
    #[serde(default = "default_group_attribute")]
    pub group_attribute: String,
    /// How `role_map` keys name groups; default [`GroupMatch::Dn`].
    #[serde(default)]
    pub group_match: GroupMatch,
    /// Group DN (or group CN with `group_match: cn`) to role; the most privileged mapped
    /// role wins. A user in no mapped group is refused.
    pub role_map: BTreeMap<String, Role>,
    /// Limit of one sign-in exchange with the directory in milliseconds; default 5000.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_user_filter() -> String {
    "(&(objectClass=user)(sAMAccountName={username}))".to_owned()
}

/// How `auth.ldap.role_map` keys name a user's groups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupMatch {
    /// A key is a full group DN, compared ignoring ASCII case and spaces around commas.
    #[default]
    Dn,
    /// A key is a full group DN or the value of its leading `CN`. Anyone allowed to create
    /// a group anywhere in the directory can then claim a mapped role by its name.
    Cn,
}

fn default_username_attribute() -> String {
    "sAMAccountName".to_owned()
}

fn default_group_attribute() -> String {
    "memberOf".to_owned()
}

const fn default_timeout_ms() -> u64 {
    5_000
}

/// Scheme, host, and port of an `ldaps://` or `ldap://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LdapUrl {
    /// True for `ldaps://`: TLS from the first byte.
    pub(crate) ldaps: bool,
    /// Host name or address, without brackets.
    pub(crate) host: String,
    /// TCP port.
    pub(crate) port: u16,
}

impl LdapUrl {
    /// Parse `url`: `ldaps://` or `ldap://`, a host, an optional port, and at most a `/`.
    ///
    /// # Errors
    ///
    /// A reason naming the malformed part.
    pub(crate) fn parse(url: &str) -> Result<Self, String> {
        let (ldaps, rest) = if let Some(rest) = url.strip_prefix("ldaps://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("ldap://") {
            (false, rest)
        } else {
            return Err("must start with ldaps:// or ldap://".to_owned());
        };
        let (host, port) = host_port(rest, if ldaps { 636 } else { 389 })?;
        Ok(Self { ldaps, host, port })
    }

    /// `host:port`, bracketing an IPv6 address, for resolution.
    pub(crate) fn authority(&self) -> String {
        authority(&self.host, self.port)
    }
}

/// `host:port`, bracketing an IPv6 address, for resolution.
pub(super) fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Host and port of `rest`, the part of a URL after `scheme://`: a host or bracketed IPv6
/// address, an optional port (else `default_port`), and at most a trailing `/`.
///
/// # Errors
///
/// A reason naming the malformed part.
pub(super) fn host_port(rest: &str, default_port: u16) -> Result<(String, u16), String> {
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ']) {
        return Err("must be scheme://host[:port] without a path or credentials".to_owned());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| "unclosed [ in host".to_owned())?;
        (host, tail.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("host must not be empty".to_owned());
    }
    let port = match port {
        Some(text) => text
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| "port must be 1..=65535".to_owned())?,
        None => default_port,
    };
    Ok((host.to_owned(), port))
}

fn is_attribute(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b';')
}

/// Check `auth.ldap` when present, and `auth.users` names of directory users.
pub(super) fn validate_ldap(cfg: &ServerConfig, out: &mut Issues) {
    let directory_users = cfg
        .auth
        .users
        .keys()
        .filter_map(|u| u.strip_prefix(LDAP_USER_PREFIX));
    let Some(ldap) = &cfg.auth.ldap else {
        if directory_users.count() > 0 {
            out.add(
                "auth.users",
                format!("'{LDAP_USER_PREFIX}' entries need auth.ldap"),
            );
        }
        return;
    };
    for name in directory_users {
        let canonical = name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase());
        if name.is_empty() || !canonical {
            out.add(
                "auth.users",
                format!("'{LDAP_USER_PREFIX}{name}': the directory username must be non-empty, lowercase, printable ASCII without spaces"),
            );
        }
    }
    let p = "auth.ldap";
    if cfg.http.tls.is_none() {
        out.add(p, LDAP_NEEDS_TLS);
    }
    match LdapUrl::parse(&ldap.url) {
        Ok(url) if url.ldaps && ldap.starttls => out.add(
            format!("{p}.starttls"),
            "only with ldap://; ldaps:// is TLS already",
        ),
        Ok(url) if !url.ldaps && !ldap.starttls => out.add(
            format!("{p}.url"),
            "plain ldap:// is unencrypted: use ldaps:// or set starttls: true",
        ),
        Ok(_) => {}
        Err(e) => out.add(format!("{p}.url"), e),
    }
    if let Some(ca) = &ldap.ca {
        out.blank_path(&format!("{p}.ca"), ca);
    }
    out.blank(&format!("{p}.bind_dn"), &ldap.bind_dn);
    out.blank(&format!("{p}.user_base"), &ldap.user_base);
    if !ldap.user_filter.contains(LDAP_USERNAME_PLACEHOLDER) {
        out.add(
            format!("{p}.user_filter"),
            format!("must hold {LDAP_USERNAME_PLACEHOLDER}"),
        );
    } else if let Err(e) = check_filter(&ldap.user_filter) {
        out.add(format!("{p}.user_filter"), e);
    }
    if !is_attribute(&ldap.username_attribute) {
        out.add(
            format!("{p}.username_attribute"),
            "must be an attribute name such as sAMAccountName or uid",
        );
    }
    if !is_attribute(&ldap.group_attribute) {
        out.add(
            format!("{p}.group_attribute"),
            "must be an attribute name such as memberOf",
        );
    }
    if ldap.role_map.is_empty() {
        out.add(format!("{p}.role_map"), "must map at least one group");
    }
    if ldap.role_map.keys().any(|g| g.trim().is_empty()) {
        out.add(format!("{p}.role_map"), "a group name must not be empty");
    }
    if ldap.group_match == GroupMatch::Dn && ldap.role_map.keys().any(|g| !g.contains('=')) {
        out.add(
            format!("{p}.role_map"),
            "keys must be full group DNs with group_match: dn; set group_match: cn to map names",
        );
    }
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ldap.timeout_ms) {
        out.add(
            format!("{p}.timeout_ms"),
            format!("must be within {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}"),
        );
    }
}
