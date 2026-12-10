//! Directory sign-in of [`HostApi`]: the provider redirect, the callback that opens a
//! session, and the security event of a local login while the provider is down.

use scadar_core::AuthSession;

use super::api::HostApi;
use super::bridge::send_within;
use super::oidc::{OidcError, Refusal};
use crate::engine::EngineInput;
use crate::http::{ApiError, OidcCallback, OidcRedirect, SessionToken};

/// Longest accepted authorization code in bytes.
const MAX_CODE_LEN: usize = 4_096;
/// Longest accepted `state` in bytes.
const MAX_STATE_LEN: usize = 128;

fn refused(error: OidcError) -> Refusal {
    Refusal {
        actor: "oidc".to_owned(),
        error,
    }
}

/// `code` and `state` of a well-formed callback whose state matches this browser's cookie.
fn checked<'a>(cb: &OidcCallback<'a>) -> Result<(&'a str, &'a str), Refusal> {
    if cb.error.is_some() {
        return Err(refused(OidcError::Denied));
    }
    let state = cb
        .state
        .filter(|s| !s.is_empty() && s.len() <= MAX_STATE_LEN)
        .ok_or_else(|| refused(OidcError::State))?;
    if cb.browser_state != Some(state) {
        return Err(refused(OidcError::State));
    }
    let code = cb
        .code
        .filter(|c| !c.is_empty() && c.len() <= MAX_CODE_LEN)
        .ok_or_else(|| refused(OidcError::Denied))?;
    Ok((code, state))
}

impl HostApi {
    /// Authorization redirect of a new directory sign-in from `peer`. A peer past its
    /// share of sign-ins in progress gets [`ApiError::TooManyRequests`] and raises a
    /// rate-limited security event.
    pub(super) fn begin_directory(&self, peer: &str) -> Result<OidcRedirect, ApiError> {
        let oidc = self.oidc.as_ref().ok_or(ApiError::NotFound)?;
        let redirect = oidc.begin(peer, self.now()).map_err(|e| match e {
            OidcError::Busy => {
                let reason = format!("oidc: {e}");
                self.record_auth_failure("oidc", peer, Some(&reason));
                ApiError::TooManyRequests
            }
            other => ApiError::Unavailable(other.to_string()),
        })?;
        Ok(OidcRedirect {
            location: redirect.location,
            state: redirect.state,
        })
    }

    /// Verify the callback, seal the login record, and open a session with the mapped
    /// role. A refusal raises a rate-limited security event naming the failed check.
    pub(super) fn finish_directory(
        &self,
        cb: &OidcCallback<'_>,
        peer: &str,
    ) -> Result<SessionToken, ApiError> {
        let oidc = self.oidc.as_ref().ok_or(ApiError::NotFound)?;
        let now = self.now();
        let identity = match checked(cb).and_then(|(code, state)| oidc.finish(code, state, now)) {
            Ok(identity) => identity,
            Err(refusal) => {
                let reason = format!("oidc: {}", refusal.error);
                self.record_auth_failure(&refusal.actor, peer, Some(&reason));
                return Err(ApiError::Unauthorized);
            }
        };
        let session = AuthSession::external(
            &identity.actor,
            identity.role,
            now,
            self.users.idle_timeout_ms(),
        )
        .map_err(|_| ApiError::Unauthorized)?;
        // No session without its audit record.
        send_within(
            &self.auth,
            EngineInput::DirectoryLogin {
                actor: identity.actor,
                issuer: oidc.issuer().to_owned(),
            },
            self.reply_wait,
        )?;
        self.sessions.open(session, now)
    }

    /// After a local login succeeded: when directory sign-in is configured but its
    /// provider is not known to be usable (unreachable, misconfigured, or not yet probed),
    /// seal and forward a fallback event before the session opens.
    pub(super) fn note_fallback(&self, user: &str, peer: &str) -> Result<(), ApiError> {
        let Some(oidc) = self.oidc.as_ref().filter(|o| o.is_down()) else {
            return Ok(());
        };
        send_within(
            &self.auth,
            EngineInput::LoginFallback {
                actor: user.to_owned(),
                peer: Some(peer.to_owned()),
                issuer: oidc.issuer().to_owned(),
            },
            self.reply_wait,
        )
    }
}
