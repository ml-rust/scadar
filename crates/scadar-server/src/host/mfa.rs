//! Second-factor policy of web logins: which accounts need a TOTP code, their decoded
//! secrets, and the replay cache refusing a code step already used.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use scadar_core::{CredentialStore, LDAP_USER_PREFIX, Role, SecondFactor, UserRecord};
use zeroize::Zeroizing;

use super::error::HostError;
use super::totp::{decode_secret, matching_step};
use super::users::{load_store, store_path};
use crate::config::{LoadedConfig, ServerConfig};

/// Enabled accounts of `store` whose role is in `security.mfa_required_roles` but that
/// have no `auth.users.<name>.totp`, in username order.
pub(super) fn unenrolled(cfg: &ServerConfig, store: &CredentialStore) -> Vec<String> {
    store
        .users()
        .values()
        .filter(|u| u.enabled && cfg.security.mfa_required_roles.contains(&u.role))
        .filter(|u| {
            cfg.auth
                .users
                .get(&u.username)
                .is_none_or(|spec| spec.totp.is_none())
        })
        .map(|u| u.username.clone())
        .collect()
}

/// `auth.users` names that are absent from `store` or disabled, in name order. Directory
/// users (`ldap:<name>`) live in the directory, not the store, and are skipped.
fn unknown_accounts(cfg: &ServerConfig, store: &CredentialStore) -> Vec<String> {
    cfg.auth
        .users
        .keys()
        .filter(|name| !name.starts_with(LDAP_USER_PREFIX))
        .filter(|name| store.users().get(*name).is_none_or(|u| !u.enabled))
        .cloned()
        .collect()
}

/// Refuse a configuration whose `auth.users` entries name no enabled account.
fn refuse_unknown(cfg: &ServerConfig, store: &CredentialStore) -> Result<(), HostError> {
    let users = unknown_accounts(cfg, store);
    if users.is_empty() {
        Ok(())
    } else {
        Err(HostError::MfaUnknownUser {
            users: users.join(", "),
        })
    }
}

/// Resolve and decode the TOTP secret of every `auth.users` entry.
fn load_secrets(cfg: &ServerConfig) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, HostError> {
    let mut secrets = BTreeMap::new();
    for (user, spec) in &cfg.auth.users {
        let Some(source) = &spec.totp else { continue };
        let reason = |e: &dyn std::fmt::Display| HostError::TotpSecret {
            user: user.clone(),
            reason: e.to_string(),
        };
        let text = source.resolve().map_err(|e| reason(&e))?;
        secrets.insert(user.clone(), decode_secret(&text).map_err(|e| reason(&e))?);
    }
    Ok(secrets)
}

fn refuse_unenrolled(users: Vec<String>) -> Result<(), HostError> {
    if users.is_empty() {
        Ok(())
    } else {
        Err(HostError::MfaNotEnrolled {
            users: users.join(", "),
        })
    }
}

/// Check that every account needing a second factor has a TOTP secret configured.
///
/// Reads the user store named by `auth.store_path`, resolved against `base_dir` when
/// relative; a missing store has no accounts. Every configured secret is resolved and
/// decoded as the host does, and only the failure reason is reported, never the secret.
/// Returns the number of accounts that need a code.
///
/// # Errors
///
/// [`HostError::MfaUnknownUser`] naming `auth.users` entries without an enabled account;
/// [`HostError::MfaNotEnrolled`] naming every unenrolled account;
/// [`HostError::TotpSecret`] for a secret that cannot be read or decoded;
/// [`HostError::UserStore`] or [`HostError::UserStoreInsecure`] when the store cannot be
/// read.
pub fn check_mfa_enrolment(
    loaded: &LoadedConfig,
    base_dir: Option<&Path>,
) -> Result<usize, HostError> {
    let cfg = &loaded.config;
    let store = load_store(&store_path(loaded, base_dir), cfg.auth.config)?;
    refuse_unknown(cfg, &store)?;
    refuse_unenrolled(unenrolled(cfg, &store))?;
    load_secrets(cfg)?;
    Ok(store
        .users()
        .values()
        .filter(|u| u.enabled && needs_code(cfg, u))
        .count())
}

fn needs_code(cfg: &ServerConfig, user: &UserRecord) -> bool {
    cfg.security.mfa_required_roles.contains(&user.role)
        || cfg
            .auth
            .users
            .get(&user.username)
            .is_some_and(|spec| spec.totp.is_some())
}

/// Second-factor policy shared by every login front end.
pub(super) struct MfaGate {
    required: Vec<Role>,
    /// Decoded TOTP secrets by username.
    secrets: BTreeMap<String, Zeroizing<Vec<u8>>>,
    /// Latest accepted step per username; holds at most one entry per secret.
    used: Mutex<BTreeMap<String, u64>>,
}

impl MfaGate {
    /// Policy of `cfg` over `store`: refuses an unenrolled account and reads and decodes
    /// every configured secret.
    pub(super) fn build(cfg: &ServerConfig, store: &CredentialStore) -> Result<Self, HostError> {
        refuse_unknown(cfg, store)?;
        refuse_unenrolled(unenrolled(cfg, store))?;
        Ok(Self {
            required: cfg.security.mfa_required_roles.clone(),
            secrets: load_secrets(cfg)?,
            used: Mutex::new(BTreeMap::new()),
        })
    }

    /// Policy requiring a code of every account of `required`, with no secrets; tests only.
    #[cfg(all(test, feature = "opcua"))]
    pub(super) fn for_roles(required: Vec<Role>) -> Self {
        Self {
            required,
            secrets: BTreeMap::new(),
            used: Mutex::new(BTreeMap::new()),
        }
    }

    /// Check `code` for `user` at `now_ms`.
    ///
    /// An account needs a code when its role is listed or it has a secret. A code is
    /// accepted for the current step or one step either side, and only for a step later
    /// than the last one accepted for that account, so a code cannot be replayed.
    pub(super) fn check(&self, user: &UserRecord, code: Option<&str>, now_ms: i64) -> SecondFactor {
        self.check_named(&user.username, user.role, code, now_ms)
    }

    /// True when `role` needs a second factor.
    pub(super) fn requires(&self, role: Role) -> bool {
        self.required.contains(&role)
    }

    /// True when `username` has a TOTP secret configured.
    pub(super) fn has_secret(&self, username: &str) -> bool {
        self.secrets.contains_key(username)
    }

    /// [`Self::check`] for the account `username` holding `role`, which may be a directory
    /// user (`ldap:<name>`) with no store record.
    pub(super) fn check_named(
        &self,
        username: &str,
        role: Role,
        code: Option<&str>,
        now_ms: i64,
    ) -> SecondFactor {
        let secret = self.secrets.get(username);
        if secret.is_none() && !self.required.contains(&role) {
            return SecondFactor::NotRequired;
        }
        let Some(code) = code else {
            return SecondFactor::Missing;
        };
        // A listed role without a secret cannot pass; build refuses that configuration.
        let Some(step) = secret.and_then(|key| matching_step(key, code, now_ms)) else {
            return SecondFactor::Rejected;
        };
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        if used.get(username).is_some_and(|last| *last >= step) {
            return SecondFactor::Rejected;
        }
        used.insert(username.to_owned(), step);
        SecondFactor::Passed
    }
}
