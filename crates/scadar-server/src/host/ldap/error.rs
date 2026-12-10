//! Why an LDAP sign-in step failed. Messages name the failed check and the LDAP result
//! code only: never a password, a filter value, or the directory's diagnostic text.

use thiserror::Error;

use super::ber::BerError;

/// LDAP result code `invalidCredentials`.
pub(crate) const INVALID_CREDENTIALS: u32 = 49;

/// Failure of one LDAP sign-in step.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum LdapError {
    /// The directory could not be reached: resolution, connect, TLS, or timeout.
    #[error("directory unreachable: {0}")]
    Unreachable(String),
    /// The directory sent bytes that are not a well-formed LDAP message.
    #[error("directory sent a malformed message: {0}")]
    Protocol(String),
    /// The directory announced it is closing the connection.
    #[error("directory closed the connection")]
    Disconnected,
    /// StartTLS was refused.
    #[error("directory refused StartTLS: result {0}")]
    StartTls(u32),
    /// The service account could not bind.
    #[error("service account bind refused: result {0}")]
    ServiceBind(u32),
    /// The user search failed, or answered with a referral, which is not followed.
    #[error("user search failed: result {0}")]
    Search(u32),
    /// The configured filter cannot be built.
    #[error("user filter: {0}")]
    Filter(String),
    /// The login name is empty, too long, or holds control characters.
    #[error("username refused")]
    Username,
    /// An empty password, refused before any bind: it would be an unauthenticated bind.
    #[error("empty password")]
    EmptyPassword,
    /// No entry matched the user filter.
    #[error("no directory entry matched")]
    NoUser,
    /// More than one entry matched the user filter.
    #[error("more than one directory entry matched")]
    Ambiguous,
    /// The matched entry's username attribute is missing, repeated, or not usable as a
    /// canonical name.
    #[error("username attribute: {0}")]
    CanonicalName(&'static str),
    /// The canonical account is locked out on this node.
    #[error("account locked")]
    Locked,
    /// The user's own bind was refused for a wrong password.
    #[error("directory refused the password")]
    WrongPassword,
    /// The user's own bind was refused for another reason, such as a disabled account.
    #[error("user bind refused: result {0}")]
    UserBind(u32),
    /// The user is in no group of `role_map`.
    #[error("no mapped group")]
    NoRole,
}

impl From<BerError> for LdapError {
    fn from(e: BerError) -> Self {
        Self::Protocol(e.to_string())
    }
}

impl LdapError {
    /// True when the directory is unusable for every sign-in: no answer, a broken exchange,
    /// a refused StartTLS or service bind, or a failed search. Health then reports
    /// `unreachable` and local logins raise the fallback event.
    pub(crate) const fn is_directory_fault(&self) -> bool {
        matches!(
            self,
            Self::Unreachable(_)
                | Self::Protocol(_)
                | Self::Disconnected
                | Self::StartTls(_)
                | Self::ServiceBind(_)
                | Self::Search(_)
                | Self::Filter(_)
        )
    }

    /// True when the failure is a guess at the user's credentials and counts toward the
    /// user's lockout: an unknown user, an ambiguous match, or a refused user bind.
    pub(crate) const fn counts_toward_lockout(&self) -> bool {
        matches!(
            self,
            Self::NoUser | Self::Ambiguous | Self::WrongPassword | Self::UserBind(_)
        )
    }
}
