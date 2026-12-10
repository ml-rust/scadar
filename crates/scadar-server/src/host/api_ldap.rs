//! LDAP password sign-in of [`HostApi`]: a login name that is not a local account is
//! checked against the directory, throttled locally per directory user, with the same
//! second-factor rules and audit events as local logins.

use std::sync::Arc;

use scadar_core::{AuthSession, SecondFactor};

use super::api::HostApi;
use super::bridge::send_within;
use super::ldap::{LdapError, LdapService, directory_actor};
use super::user_book::DirectoryFactor;
use crate::engine::EngineInput;
use crate::http::{ApiError, SessionToken};

/// Actor of security events about a login name that is not a valid directory name.
const ANONYMOUS_ACTOR: &str = "ldap";

impl HostApi {
    /// The configured directory when `user` should sign in through it: `auth.ldap` is set
    /// and `user` is not a local account. Local accounts always sign in locally.
    pub(super) fn directory_for(&self, user: &str) -> Option<Arc<LdapService>> {
        self.ldap
            .as_ref()
            .filter(|_| !self.users.is_local(user))
            .map(Arc::clone)
    }

    /// Sign `user` in against `ldap`. Refusals answer like a wrong local password and raise
    /// a rate-limited security event naming the failed check; an unreachable directory
    /// answers [`ApiError::Unavailable`].
    ///
    /// The lockout is kept per typed name and per canonical actor. The typed name is
    /// charged before the directory is contacted and the canonical actor before the user's
    /// bind, each refused while locked out; a charge is released when the attempt turns
    /// out not to be a guess at the credentials, confirmed when it is one, so the lockout
    /// runs from the directory's answer however slow, and cleared on success.
    pub(super) fn login_directory(
        &self,
        ldap: &LdapService,
        user: &str,
        password: &str,
        code: Option<&str>,
        peer: &str,
    ) -> Result<SessionToken, ApiError> {
        let now = self.now();
        let Some(typed) = directory_actor(user) else {
            let reason = format!("ldap: {}", LdapError::Username);
            self.record_auth_failure(ANONYMOUS_ACTOR, peer, Some(&reason));
            return Err(ApiError::Unauthorized);
        };
        let refuse = |actor: &str, reason: &str| {
            self.record_auth_failure(actor, peer, Some(&format!("ldap: {reason}")));
            ApiError::Unauthorized
        };
        if self.users.directory_reserve(&typed, now).is_err() {
            return Err(refuse(&typed, &LdapError::Locked.to_string()));
        }
        // The canonical actor once found, and whether its charge was taken.
        let mut found = None;
        let mut canonical = None;
        let result = ldap.authenticate(user, password, |actor| {
            found = Some(actor.to_owned());
            if actor != typed {
                self.users
                    .directory_reserve(actor, now)
                    .map_err(|_| LdapError::Locked)?;
                canonical = Some(actor.to_owned());
            }
            Ok(())
        });
        let keys = [Some(typed.as_str()), canonical.as_deref()];
        let release = || {
            for key in keys.into_iter().flatten() {
                self.users.directory_release(key);
            }
        };
        let confirm = || {
            let at = self.now();
            for key in keys.into_iter().flatten() {
                self.users.directory_confirm(key, at);
            }
        };
        let identity = match result {
            Ok(identity) => identity,
            Err(e) => {
                if e.counts_toward_lockout() {
                    confirm();
                } else {
                    release();
                }
                let error = refuse(found.as_deref().unwrap_or(&typed), &e.to_string());
                return Err(if e.is_directory_fault() {
                    ApiError::Unavailable("directory unreachable".to_owned())
                } else {
                    error
                });
            }
        };
        let actor = identity.actor.as_str();
        match self.users.directory_factor(actor, identity.role, code, now) {
            DirectoryFactor::NotEnrolled => {
                release();
                return Err(refuse(
                    actor,
                    &format!(
                        "role {} needs a second factor and {actor} has no TOTP secret",
                        identity.role.as_str(),
                    ),
                ));
            }
            DirectoryFactor::Checked(SecondFactor::Missing) => {
                // A prompt, not a failure: audited, but never counted toward lockout.
                release();
                let _ = refuse(actor, "one-time code required");
                return Err(ApiError::MfaRequired);
            }
            // Both charges stand: a wrong code is a guess.
            DirectoryFactor::Checked(SecondFactor::Rejected) => {
                confirm();
                return Err(refuse(actor, "one-time code rejected"));
            }
            DirectoryFactor::Checked(SecondFactor::NotRequired | SecondFactor::Passed) => {}
        }
        for key in keys.into_iter().flatten() {
            self.users.directory_passed(key);
        }
        let session =
            AuthSession::external(actor, identity.role, now, self.users.idle_timeout_ms())
                .map_err(|_| ApiError::Unauthorized)?;
        // No session without its audit record.
        send_within(
            &self.auth,
            EngineInput::DirectoryLogin {
                actor: identity.actor.clone(),
                issuer: ldap.url().to_owned(),
            },
            self.reply_wait,
        )?;
        self.sessions.open(session, now)
    }

    /// After a local login succeeded: when the LDAP directory is configured but not known
    /// to be usable, seal and forward a fallback event before the session opens.
    pub(super) fn note_ldap_fallback(&self, user: &str, peer: &str) -> Result<(), ApiError> {
        let Some(ldap) = self.ldap.as_ref().filter(|l| l.is_down()) else {
            return Ok(());
        };
        send_within(
            &self.auth,
            EngineInput::LoginFallback {
                actor: user.to_owned(),
                peer: Some(peer.to_owned()),
                issuer: ldap.url().to_owned(),
            },
            self.reply_wait,
        )
    }
}
