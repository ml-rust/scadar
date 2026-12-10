//! LDAP password sign-in: service bind, a search for exactly one user entry with the login
//! name escaped into the filter, the canonical name read from that entry, the user's own
//! bind with the password, and groups to role. Tracks the directory's reachability for
//! health and the local-login fallback.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use scadar_core::{LDAP_USER_PREFIX, Role, is_reserved_username};
use zeroize::Zeroizing;

use super::client::{Directory, Session};
use super::error::{INVALID_CREDENTIALS, LdapError};
use super::groups::map_role;
use super::proto::Attribute;
use crate::config::{GroupMatch, LdapConfig, LdapUrl, user_filter};
use crate::host::build::resolve;
use crate::host::error::HostError;
use crate::host::health::HealthState;
use crate::host::health_auth::LdapHealth;
use crate::host::tls_files::load_certs;

/// Longest accepted login name in bytes.
const MAX_USERNAME: usize = 256;
/// Result code `success`.
const SUCCESS: u32 = 0;

/// A user the directory vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// `ldap:<canonical name>`, ASCII lowercase, from the entry's username attribute.
    pub(crate) actor: String,
    /// Mapped role.
    pub(crate) role: Role,
}

/// `ldap:<username>` for a typed login name, ASCII lowercase so case variants share one
/// lockout key; `None` for an empty, over-long, reserved, padded, or control-character
/// name. It keys the lockout before the directory is contacted, never the session.
pub(crate) fn directory_actor(username: &str) -> Option<String> {
    let ok = !username.is_empty()
        && username.len() <= MAX_USERNAME
        && username.trim() == username
        && !username.chars().any(char::is_control)
        && !is_reserved_username(username);
    ok.then(|| format!("{LDAP_USER_PREFIX}{}", username.to_ascii_lowercase()))
}

/// `ldap:<value>` of the single value of `attribute` in `attributes`, ASCII lowercase.
///
/// # Errors
///
/// [`LdapError::CanonicalName`] unless there is exactly one value, printable ASCII without
/// spaces, at most 256 bytes, and not itself a reserved `ldap:` or `oidc:` name.
pub(crate) fn canonical_actor(
    attributes: &[Attribute],
    attribute: &str,
) -> Result<String, LdapError> {
    let mut values = attributes
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .flat_map(|(_, values)| values);
    let value = match (values.next(), values.next()) {
        (Some(value), None) => value,
        (None, _) => return Err(LdapError::CanonicalName("no value")),
        (Some(_), Some(_)) => return Err(LdapError::CanonicalName("more than one value")),
    };
    let text = std::str::from_utf8(value)
        .ok()
        .filter(|t| !t.is_empty() && t.len() <= MAX_USERNAME)
        .filter(|t| t.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(LdapError::CanonicalName(
            "value is not printable ASCII without spaces",
        ))?;
    if is_reserved_username(text) {
        return Err(LdapError::CanonicalName("value has a reserved prefix"));
    }
    Ok(format!("{LDAP_USER_PREFIX}{}", text.to_ascii_lowercase()))
}

fn setup(reason: impl ToString) -> HostError {
    HostError::Ldap {
        reason: reason.to_string(),
    }
}

/// Configured LDAP sign-in.
pub(crate) struct LdapService {
    directory: Directory,
    url: String,
    bind_dn: String,
    bind_password: Zeroizing<String>,
    user_base: String,
    user_filter: String,
    username_attribute: String,
    group_attribute: String,
    group_match: GroupMatch,
    role_map: BTreeMap<String, Role>,
    health: Arc<HealthState>,
}

impl std::fmt::Debug for LdapService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapService")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl LdapService {
    /// Service for `cfg`: resolves the service password and loads the trusted CA. Nothing
    /// is contacted yet.
    ///
    /// # Errors
    ///
    /// [`HostError::Ldap`] when the URL is plain LDAP, or the password or CA cannot be read.
    pub(crate) fn build(
        cfg: &LdapConfig,
        base_dir: Option<&Path>,
        health: Arc<HealthState>,
    ) -> Result<Self, HostError> {
        let url = LdapUrl::parse(&cfg.url).map_err(|e| setup(format!("url: {e}")))?;
        if url.ldaps == cfg.starttls {
            return Err(setup(
                "use ldaps://, or ldap:// with starttls: true; plain LDAP is refused",
            ));
        }
        let bind_password = cfg
            .bind_password
            .resolve()
            .map_err(|e| setup(format!("bind_password: {e}")))?;
        let ca = cfg
            .ca
            .as_ref()
            .map(|p| load_certs(&resolve(base_dir, p)))
            .transpose()
            .map_err(|e| setup(format!("ca: {e}")))?;
        let timeout = Duration::from_millis(cfg.timeout_ms);
        let directory = Directory::new(url, cfg.starttls, ca, timeout).map_err(setup)?;
        health
            .ldap
            .store(LdapHealth::Unknown.as_u8(), Ordering::Release);
        Ok(Self {
            directory,
            url: cfg.url.clone(),
            bind_dn: cfg.bind_dn.clone(),
            bind_password,
            user_base: cfg.user_base.clone(),
            user_filter: cfg.user_filter.clone(),
            username_attribute: cfg.username_attribute.clone(),
            group_attribute: cfg.group_attribute.clone(),
            group_match: cfg.group_match,
            role_map: cfg.role_map.clone(),
            health,
        })
    }

    /// Configured directory URL, named as issuer in audit records.
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// True when the directory is not known to be usable: the last contact failed, or no
    /// probe has completed yet.
    pub(crate) fn is_down(&self) -> bool {
        self.health.ldap.load(Ordering::Acquire) != LdapHealth::Ok.as_u8()
    }

    /// Record the directory's state from `result`: up after a service bind, down on a
    /// directory fault, unchanged otherwise.
    fn track<T>(&self, result: Result<T, LdapError>, up: bool) -> Result<T, LdapError> {
        let state = match &result {
            Ok(_) if up => Some(LdapHealth::Ok),
            Err(e) if e.is_directory_fault() => Some(LdapHealth::Unreachable),
            _ => None,
        };
        if let Some(state) = state {
            self.health.ldap.store(state.as_u8(), Ordering::Release);
        }
        result
    }

    /// Connect and bind as the service account.
    fn service_session(&self) -> Result<Session, LdapError> {
        let mut session = self.directory.connect()?;
        match session.bind(&self.bind_dn, self.bind_password.as_bytes()) {
            Ok(SUCCESS) => Ok(session),
            Ok(code) => Err(LdapError::ServiceBind(code)),
            Err(LdapError::EmptyPassword) => Err(LdapError::ServiceBind(INVALID_CREDENTIALS)),
            Err(e) => Err(e),
        }
    }

    /// Bind as the service account once and record whether the directory answered.
    pub(crate) fn probe(&self) {
        if let Ok(session) = self.track(self.service_session(), true) {
            session.unbind();
        }
    }

    /// Check `password` for the login name `username` against the directory. `admit` is
    /// given the canonical actor of the matched entry before the user's bind, and may
    /// refuse it, such as for a lockout.
    ///
    /// # Errors
    ///
    /// [`LdapError::Username`] or [`LdapError::EmptyPassword`] before any contact; a
    /// directory fault; [`LdapError::NoUser`] or [`LdapError::Ambiguous`] unless exactly
    /// one entry matched; [`LdapError::CanonicalName`] for a missing or unusable username
    /// attribute; the error of `admit`; [`LdapError::WrongPassword`] or
    /// [`LdapError::UserBind`] when the user's bind fails; [`LdapError::NoRole`] for a
    /// user in no mapped group.
    pub(crate) fn authenticate(
        &self,
        username: &str,
        password: &str,
        admit: impl FnOnce(&str) -> Result<(), LdapError>,
    ) -> Result<Identity, LdapError> {
        directory_actor(username).ok_or(LdapError::Username)?;
        if password.is_empty() {
            return Err(LdapError::EmptyPassword);
        }
        let filter = user_filter(&self.user_filter, username).map_err(LdapError::Filter)?;
        let mut session = self.track(self.service_session(), true)?;
        let wanted = [
            self.group_attribute.as_str(),
            self.username_attribute.as_str(),
        ];
        let found = self.track(session.search(&self.user_base, &filter, &wanted), false)?;
        let (dn, attributes) = match (found.count, found.entries.into_iter().next()) {
            (1, Some(entry)) => entry,
            (0, _) => return Err(LdapError::NoUser),
            _ => return Err(LdapError::Ambiguous),
        };
        if dn.is_empty() {
            return Err(LdapError::Protocol("entry without a DN".to_owned()));
        }
        let actor = canonical_actor(&attributes, &self.username_attribute)?;
        admit(&actor)?;
        let code = self.track(session.bind(&dn, password.as_bytes()), false)?;
        session.unbind();
        match code {
            SUCCESS => {}
            INVALID_CREDENTIALS => return Err(LdapError::WrongPassword),
            other => return Err(LdapError::UserBind(other)),
        }
        let groups: Vec<Vec<u8>> = attributes
            .into_iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(&self.group_attribute))
            .flat_map(|(_, values)| values)
            .collect();
        let role = map_role(&groups, &self.role_map, self.group_match).ok_or(LdapError::NoRole)?;
        Ok(Identity { actor, role })
    }
}
