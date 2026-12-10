use super::common::test_auth_config;
use crate::auth::{CredentialStore, LoginChannel, Role, SecondFactor};
use crate::error::{CoreError, CoreResult};

const SALT: &[u8] = b"0123456789abcdef";

fn store() -> CoreResult<CredentialStore> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user("eng", Role::Engineer, "eng-pass-1", SALT)?;
    Ok(store)
}

/// Error of a remote login of `eng`; `None` when it succeeded.
fn login(
    store: &mut CredentialStore,
    password: &str,
    f: SecondFactor,
    t: i64,
) -> Option<CoreError> {
    store
        .authenticate_with_factor("eng", password, LoginChannel::Remote, t, |_| f)
        .err()
}

#[test]
fn missing_factor_neither_counts_nor_resets() -> CoreResult<()> {
    let mut store = store()?;
    let err = login(&mut store, "wrong", SecondFactor::NotRequired, 1_000);
    assert!(matches!(err, Some(CoreError::InvalidCredentials)));
    let err = login(&mut store, "eng-pass-1", SecondFactor::Missing, 1_100);
    assert!(matches!(err, Some(CoreError::SecondFactorRequired)));
    let user = store.user("eng").ok_or(CoreError::InvalidCredentials)?;
    assert_eq!(user.consecutive_remote_failures, 1);
    Ok(())
}

#[test]
fn rejected_factor_counts_toward_lockout() -> CoreResult<()> {
    let mut store = store()?;
    for t in [1_000, 1_100, 1_200, 1_300] {
        let err = login(&mut store, "eng-pass-1", SecondFactor::Rejected, t);
        assert!(matches!(err, Some(CoreError::SecondFactorRejected)));
    }
    let user = store.user("eng").ok_or(CoreError::InvalidCredentials)?;
    assert_eq!(user.consecutive_remote_failures, 4);
    assert_eq!(user.remote_locked_until_ms, Some(3_300));
    let err = login(&mut store, "eng-pass-1", SecondFactor::Passed, 1_400);
    assert!(matches!(err, Some(CoreError::RemoteAccountLocked { .. })));
    Ok(())
}

#[test]
fn passed_factor_logs_in_and_resets_failures() -> CoreResult<()> {
    let mut store = store()?;
    let err = login(&mut store, "eng-pass-1", SecondFactor::Rejected, 1_000);
    assert!(matches!(err, Some(CoreError::SecondFactorRejected)));
    let outcome = store.authenticate_with_factor(
        "eng",
        "eng-pass-1",
        LoginChannel::Remote,
        1_100,
        |user| {
            assert_eq!(user.role, Role::Engineer);
            SecondFactor::Passed
        },
    )?;
    assert_eq!(outcome.session.username(), "eng");
    let user = store.user("eng").ok_or(CoreError::InvalidCredentials)?;
    assert_eq!(user.consecutive_remote_failures, 0);
    Ok(())
}

#[test]
fn factor_is_not_consulted_for_a_wrong_password() -> CoreResult<()> {
    let mut store = store()?;
    let mut called = false;
    let result =
        store.authenticate_with_factor("eng", "wrong", LoginChannel::Remote, 1_000, |_| {
            called = true;
            SecondFactor::Passed
        });
    assert!(matches!(result, Err(CoreError::InvalidCredentials)));
    assert!(!called);
    Ok(())
}
