//! Why a directory sign-in step failed. Messages name the failed check only: never a
//! token, code, secret, or provider response body.

use thiserror::Error;

/// Failure of one OpenID Connect step.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum OidcError {
    /// The provider could not be reached: resolution, connect, TLS, timeout, or framing.
    #[error("identity provider unreachable: {0}")]
    Unreachable(String),
    /// The provider answered with an unexpected HTTP status.
    #[error("identity provider answered status {0}")]
    Status(u16),
    /// A provider document was not the expected JSON.
    #[error("identity provider sent malformed {0}")]
    Malformed(&'static str),
    /// The discovery document is unusable: wrong issuer, non-https endpoint, no S256.
    #[error("discovery document: {0}")]
    Discovery(&'static str),
    /// The ID token is not a well-formed JWS of an accepted algorithm.
    #[error("id token: {0}")]
    Token(&'static str),
    /// No provider key with the token's key id and algorithm.
    #[error("id token signed with an unknown key")]
    UnknownKey,
    /// The ID token signature does not verify.
    #[error("id token signature invalid")]
    Signature,
    /// An ID token claim check failed.
    #[error("id token claim: {0}")]
    Claim(&'static str),
    /// The user is in no group of `role_map`.
    #[error("no mapped group")]
    NoRole,
    /// The mapped role needs a second factor the token does not prove.
    #[error("role {0} needs a second factor the identity provider did not prove")]
    MfaRequired(&'static str),
    /// Unknown, expired, replayed, or browser-mismatched `state`.
    #[error("sign-in state unknown, expired, replayed, or not this browser's")]
    State,
    /// The provider redirected back with an error instead of a code.
    #[error("identity provider returned an error")]
    Denied,
    /// Too many sign-ins in progress from one peer address.
    #[error("too many sign-ins in progress from this address")]
    Busy,
    /// No random source.
    #[error("random source: {0}")]
    Random(String),
}

impl OidcError {
    /// True when a token-endpoint failure means the provider is down rather than the
    /// sign-in bad: no answer, or a server error. A `4xx` there refuses this code only.
    pub(crate) const fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable(_) | Self::Status(500..=599))
    }

    /// True when a discovery, key set, or probe fetch failure means the provider is unusable
    /// for every sign-in: no answer, any non-`200` status, a malformed document, or an
    /// unusable discovery document (issuer mismatch, non-https endpoint, no S256). Health
    /// then reports `unreachable` and local logins raise the fallback event.
    pub(crate) const fn is_provider_fault(&self) -> bool {
        matches!(
            self,
            Self::Unreachable(_) | Self::Status(_) | Self::Malformed(_) | Self::Discovery(_)
        )
    }
}
