use super::common::test_auth_config;
use crate::auth::{DirectoryThrottle, is_reserved_username};
use crate::error::CoreError;

#[test]
fn directory_failures_lock_out_after_the_grace_attempts() {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(8);
    for _ in 0..config.remote_grace_attempts {
        throttle.note_failure("ldap:alice", &config, 1_000);
        assert!(throttle.check("ldap:alice", 1_000).is_ok());
    }
    throttle.note_failure("ldap:alice", &config, 1_000);
    assert!(matches!(
        throttle.check("ldap:alice", 1_001),
        Err(CoreError::RemoteAccountLocked { .. })
    ));
    assert!(throttle.check("ldap:bob", 1_001).is_ok());
    let after = 1_000_i64.saturating_add(config.remote_base_backoff_ms);
    assert!(throttle.check("ldap:alice", after).is_ok());
    throttle.note_success("ldap:alice");
    assert!(throttle.is_empty());
}

#[test]
fn a_full_table_evicts_an_unlocked_user_before_a_locked_one() {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(2);
    for _ in 0..=config.remote_grace_attempts {
        throttle.note_failure("ldap:locked", &config, 10);
    }
    throttle.note_failure("ldap:once", &config, 20);
    throttle.note_failure("ldap:new", &config, 30);
    assert_eq!(throttle.len(), 2);
    assert!(throttle.check("ldap:locked", 31).is_err());
}

#[test]
fn both_directory_prefixes_are_reserved() {
    assert!(is_reserved_username("oidc:alice"));
    assert!(is_reserved_username("ldap:alice"));
    assert!(!is_reserved_username("alice"));
}

#[test]
fn a_full_table_evicts_the_fewest_failures_then_the_oldest() {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(3);
    throttle.note_failure("ldap:close", &config, 10);
    throttle.note_failure("ldap:close", &config, 11);
    throttle.note_failure("ldap:old", &config, 20);
    throttle.note_failure("ldap:young", &config, 30);
    throttle.note_failure("ldap:new", &config, 40);
    assert_eq!(throttle.len(), 3);
    // Oldest of the single failures went; two failures outrank age.
    assert_eq!(throttle.failures("ldap:old"), 0);
    assert_eq!(throttle.failures("ldap:close"), 2);
    assert_eq!(throttle.failures("ldap:young"), 1);
    assert_eq!(throttle.failures("ldap:new"), 1);
}

#[test]
fn a_locked_user_is_evicted_only_when_all_are_locked() {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(2);
    for _ in 0..=config.remote_grace_attempts {
        throttle.note_failure("ldap:early", &config, 10);
    }
    for _ in 0..=config.remote_grace_attempts.saturating_add(3) {
        throttle.note_failure("ldap:long", &config, 20);
    }
    throttle.note_failure("ldap:new", &config, 21);
    assert_eq!(throttle.len(), 2);
    assert_eq!(
        throttle.failures("ldap:early"),
        0,
        "shortest lockout evicted"
    );
    assert!(throttle.check("ldap:long", 21).is_err());
}

#[test]
fn reservations_charge_before_contact_and_release_undoes_them() -> Result<(), CoreError> {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(8);
    let mut admitted = 0_u32;
    for _ in 0..10 {
        if throttle.reserve("ldap:alice", &config, 1_000).is_ok() {
            admitted = admitted.saturating_add(1);
        }
    }
    assert_eq!(admitted, config.remote_grace_attempts.saturating_add(1));
    // The attempt that started the lockout was not a guess: lifted again.
    throttle.release("ldap:alice", &config);
    throttle.reserve("ldap:alice", &config, 1_000)?;
    for _ in 0..admitted {
        throttle.release("ldap:alice", &config);
    }
    assert!(throttle.is_empty());
    throttle.reserve("ldap:bob", &config, 1_000)?;
    throttle.note_success("ldap:bob");
    throttle.release("ldap:bob", &config);
    assert!(throttle.is_empty());
    Ok(())
}

#[test]
fn a_confirmed_failure_restarts_the_lockout_from_the_confirmation() {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(8);
    for _ in 0..config.remote_grace_attempts {
        assert!(throttle.reserve("ldap:alice", &config, 0).is_ok());
        throttle.confirm("ldap:alice", &config, 0);
    }
    // The failure that starts the backoff is reserved at 0 but known only at 5_000.
    assert!(throttle.reserve("ldap:alice", &config, 0).is_ok());
    throttle.confirm("ldap:alice", &config, 5_000);
    let until = 5_000_i64.saturating_add(config.remote_base_backoff_ms);
    assert!(matches!(
        throttle.check("ldap:alice", 5_001),
        Err(CoreError::RemoteAccountLocked { locked_until_ms, .. }) if locked_until_ms == until
    ));
    assert!(throttle.reserve("ldap:alice", &config, 5_001).is_err());
    assert_eq!(
        throttle.failures("ldap:alice"),
        config.remote_grace_attempts.saturating_add(1)
    );
    // A late confirmation never shortens a lockout already set.
    throttle.confirm("ldap:alice", &config, 1_000);
    assert!(
        throttle
            .check("ldap:alice", until.saturating_sub(1))
            .is_err()
    );
    assert!(throttle.check("ldap:alice", until).is_ok());
}

#[test]
fn confirming_within_the_grace_attempts_or_an_untracked_user_locks_nothing() {
    let config = test_auth_config();
    let mut throttle = DirectoryThrottle::new(8);
    throttle.confirm("ldap:ghost", &config, 1_000);
    assert!(throttle.is_empty());
    assert!(throttle.reserve("ldap:bob", &config, 0).is_ok());
    throttle.confirm("ldap:bob", &config, 1_000);
    assert!(throttle.check("ldap:bob", 1_001).is_ok());
}
