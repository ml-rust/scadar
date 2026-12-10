//! OPC UA session logins against the scadar user store, audited like web API logins.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

use async_trait::async_trait;
use opcua::crypto::SecurityPolicy;
use opcua::server::ServerEndpoint;
use opcua::server::address_space::AccessLevel;
use opcua::server::authenticator::{
    AuthManager, Password, UserToken, user_pass_security_policy_id,
};
use opcua::types::{Error, NodeId, StatusCode, UAString, UserTokenPolicy, UserTokenType};
use scadar_core::{CoreError, Permission};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use super::super::bridge::send_within;
use super::super::user_book::UserBook;
use crate::engine::EngineInput;
use scadar_drivers::Clock;

/// Peer recorded in audit records of OPC UA logins; the library does not expose the
/// client address to the authenticator.
const PEER: &str = "opcua";

/// Password hashes allowed to run at once.
pub(super) const HASH_PERMITS: usize = 4;

/// Longest wait for a hashing permit before a login is refused.
pub(super) const HASH_WAIT: Duration = Duration::from_secs(2);

/// Login checks shared with the blocking pool.
pub(super) struct Gate {
    /// Shared user store.
    pub(super) users: Arc<UserBook>,
    /// Login audit inputs for the engine.
    pub(super) auth: SyncSender<EngineInput>,
    /// Time source for lockout and backoff.
    pub(super) clock: Arc<dyn Clock>,
    /// Longest wait for room in the login audit queue.
    pub(super) wait: Duration,
    /// Count of audit inputs dropped on a full queue, shared with the web API.
    pub(super) auth_dropped: Arc<AtomicU64>,
    /// Bounds concurrent password hashing.
    pub(super) hashing: Arc<Semaphore>,
    /// Longest wait for a hashing permit.
    pub(super) hash_wait: Duration,
}

impl Gate {
    /// Queue a failed login's audit input without waiting; a full queue drops and counts
    /// it, as the engine already sees the flood that filled it.
    fn refuse(&self, actor: &str, reason: Option<&str>) {
        let failure = EngineInput::AuthFailure {
            actor: actor.to_owned(),
            peer: Some(PEER.to_owned()),
            reason: reason.map(str::to_owned),
        };
        if let Err(TrySendError::Full(_)) = self.auth.try_send(failure) {
            self.auth_dropped.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Check `user` and `password`; a success is admitted only once its audit input is
    /// queued.
    ///
    /// OPC UA has no field for a one-time code, so an account needing a second factor is
    /// refused even with the right password, and the refusal is a security event.
    pub(super) fn login(&self, user: &str, password: &str) -> Result<(), Error> {
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let denied = || Error::new(StatusCode::BadUserAccessDenied, "login refused");
        let outcome = self
            .users
            .authenticate(user, password, None, now)
            .map_err(|e| {
                let reason = matches!(e, CoreError::SecondFactorRequired)
                    .then_some("account needs a second factor, which OPC UA cannot carry");
                self.refuse(user, reason);
                denied()
            })?;
        if !outcome
            .session
            .effective_role()
            .has_permission(Permission::ViewTelemetry)
        {
            self.refuse(user, None);
            return Err(denied());
        }
        let success = EngineInput::AuthSuccess {
            actor: user.to_owned(),
        };
        send_within(&self.auth, success, self.wait).map_err(|_| {
            Error::new(
                StatusCode::BadResourceUnavailable,
                "login audit unavailable",
            )
        })
    }
}

/// [`AuthManager`] admitting user store accounts with the view permission, and anonymous
/// sessions only when allowed. Every node is read-only for every user.
pub(super) struct ScadarAuth {
    /// Login checks.
    pub(super) gate: Arc<Gate>,
    /// Admit sessions without credentials.
    pub(super) allow_anonymous: bool,
}

#[async_trait]
impl AuthManager for ScadarAuth {
    async fn authenticate_anonymous_token(&self, _endpoint: &ServerEndpoint) -> Result<(), Error> {
        if self.allow_anonymous {
            Ok(())
        } else {
            self.gate.refuse("anonymous", None);
            Err(Error::new(
                StatusCode::BadIdentityTokenRejected,
                "anonymous sessions are refused",
            ))
        }
    }

    async fn authenticate_username_identity_token(
        &self,
        _endpoint: &ServerEndpoint,
        username: &str,
        password: &Password,
    ) -> Result<UserToken, Error> {
        let gate = Arc::clone(&self.gate);
        let permit =
            match tokio::time::timeout(gate.hash_wait, Arc::clone(&gate.hashing).acquire_owned())
                .await
            {
                Ok(Ok(permit)) => permit,
                _ => {
                    gate.refuse(username, None);
                    return Err(Error::new(
                        StatusCode::BadResourceUnavailable,
                        "too many concurrent logins",
                    ));
                }
            };
        let user = username.to_owned();
        let secret = Zeroizing::new(password.get().to_owned());
        // The password hash is slow by design; keep it off the protocol thread.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            gate.login(&user, &secret)
        })
        .await
        .map_err(|_| Error::new(StatusCode::BadInternalError, "login task failed"))??;
        Ok(UserToken(username.to_owned()))
    }

    fn effective_user_access_level(
        &self,
        _token: &UserToken,
        user_access_level: AccessLevel,
        _node_id: &NodeId,
    ) -> AccessLevel {
        user_access_level & (AccessLevel::CURRENT_READ | AccessLevel::HISTORY_READ)
    }

    fn user_token_policies(&self, endpoint: &ServerEndpoint) -> Vec<UserTokenPolicy> {
        let mut policies = Vec::with_capacity(2);
        if self.allow_anonymous {
            policies.push(UserTokenPolicy::anonymous());
        }
        // On an unsecured channel the password is still encrypted with the server key.
        let uri = if endpoint.security_policy() == SecurityPolicy::None {
            UAString::from(SecurityPolicy::Basic256Sha256.to_uri())
        } else {
            UAString::null()
        };
        policies.push(UserTokenPolicy {
            policy_id: user_pass_security_policy_id(endpoint),
            token_type: UserTokenType::UserName,
            issued_token_type: UAString::null(),
            issuer_endpoint_url: UAString::null(),
            security_policy_uri: uri,
        });
        policies
    }
}
