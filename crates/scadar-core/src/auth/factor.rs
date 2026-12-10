//! Second authentication factor checked after the password, before a login succeeds.

/// Verdict of a second-factor check run by
/// [`CredentialStore::authenticate_with_factor`](super::CredentialStore::authenticate_with_factor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactor {
    /// The account needs no second factor; the password alone logs in.
    NotRequired,
    /// The second factor was presented and is valid.
    Passed,
    /// The account needs a second factor and none was presented.
    ///
    /// The login fails with [`CoreError::SecondFactorRequired`](crate::CoreError::SecondFactorRequired)
    /// and counts neither as a failure nor as a success.
    Missing,
    /// The second factor presented is wrong, reused, or malformed.
    ///
    /// The login fails with [`CoreError::SecondFactorRejected`](crate::CoreError::SecondFactorRejected)
    /// and counts toward remote lockout exactly like a wrong password.
    Rejected,
}
