use super::common::test_auth_config;
use crate::auth::{AuthConfig, BreakGlassRequest, CredentialStore, LoginChannel, Role};
use crate::error::{CoreError, CoreResult};

#[test]
fn config_and_store_validation_reject_weak_or_empty_inputs() -> CoreResult<()> {
    assert!(matches!(
        CredentialStore::new(AuthConfig {
            pbkdf2_iterations: 999,
            ..AuthConfig::default()
        }),
        Err(CoreError::InvalidAuthConfig { .. })
    ));
    assert!(matches!(
        CredentialStore::new(AuthConfig {
            idle_timeout_ms: 0,
            ..AuthConfig::default()
        }),
        Err(CoreError::InvalidAuthConfig { .. })
    ));
    assert!(matches!(
        CredentialStore::new(AuthConfig {
            break_glass_ttl_ms: -1,
            ..AuthConfig::default()
        }),
        Err(CoreError::InvalidAuthConfig { .. })
    ));
    assert!(matches!(
        CredentialStore::new(AuthConfig {
            remote_base_backoff_ms: 5_000,
            remote_max_backoff_ms: 4_000,
            ..AuthConfig::default()
        }),
        Err(CoreError::InvalidAuthConfig { .. })
    ));

    let mut store = CredentialStore::new(test_auth_config())?;
    assert!(matches!(
        store.upsert_user("op.amina", Role::Operator, "strong-pass", b"short-salt"),
        Err(CoreError::InvalidPasswordSalt {
            min_len: 16,
            found_len: 10,
        })
    ));
    assert!(matches!(
        store.upsert_user("   ", Role::Operator, "strong-pass", b"0123456789abcdef"),
        Err(CoreError::EmptyField { field: "username" })
    ));
    assert!(matches!(
        store.upsert_user(
            "oidc:alice",
            Role::Operator,
            "strong-pass",
            b"0123456789abcdef"
        ),
        Err(CoreError::ReservedUsername { .. })
    ));
    assert!(matches!(
        store.upsert_user("op.amina", Role::Operator, "", b"0123456789abcdef"),
        Err(CoreError::EmptyField { field: "password" })
    ));

    store.upsert_user(
        "op.amina",
        Role::Operator,
        "correct-horse-battery",
        b"salt-op-amina-001",
    )?;

    // Unknown user fails with InvalidCredentials after dummy hashing.
    assert!(matches!(
        store.authenticate("ghost.user", "anything", LoginChannel::Remote, 1_000),
        Err(CoreError::InvalidCredentials)
    ));

    // Disabled user cannot log in on any channel.
    store.set_user_enabled("op.amina", false)?;
    assert!(matches!(
        store.authenticate(
            "op.amina",
            "correct-horse-battery",
            LoginChannel::LocalConsole,
            2_000
        ),
        Err(CoreError::InvalidCredentials)
    ));

    store.set_user_enabled("op.amina", true)?;
    let session = store.authenticate(
        "op.amina",
        "correct-horse-battery",
        LoginChannel::LocalConsole,
        3_000,
    )?;
    assert_eq!(session.effective_role(), Role::Operator);
    Ok(())
}

#[test]
fn remote_backoff_lockout_and_local_console_resilience() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user(
        "op.amina",
        Role::Operator,
        "plant-secret-42",
        b"salt-op-amina-002",
    )?;

    // 3 grace attempts fail with InvalidCredentials without locking out.
    for t in [1_000_i64, 2_000, 3_000] {
        let err = store.authenticate("op.amina", "wrong", LoginChannel::Remote, t);
        assert!(matches!(err, Err(CoreError::InvalidCredentials)));
        assert_eq!(
            store
                .user("op.amina")
                .and_then(|u| u.remote_locked_until_ms),
            None
        );
    }

    // 4th remote failure triggers initial 2_000 ms backoff until 6_000 ms.
    assert!(matches!(
        store.authenticate("op.amina", "wrong", LoginChannel::Remote, 4_000),
        Err(CoreError::InvalidCredentials)
    ));
    let locked = store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 4_500);
    let Err(CoreError::RemoteAccountLocked {
        locked_until_ms,
        retry_after_ms,
        ..
    }) = locked
    else {
        return Err(CoreError::InvalidCredentials);
    };
    assert_eq!(locked_until_ms, 6_000);
    assert_eq!(retry_after_ms, 1_500);

    // LocalConsole MUST succeed even while Remote is locked out.
    let local = store.authenticate(
        "op.amina",
        "plant-secret-42",
        LoginChannel::LocalConsole,
        5_000,
    )?;
    assert_eq!(local.channel(), LoginChannel::LocalConsole);
    assert_eq!(local.effective_role(), Role::Operator);

    // Failed LocalConsole attempt also never adds remote backoff.
    assert!(matches!(
        store.authenticate("op.amina", "wrong", LoginChannel::LocalConsole, 5_100),
        Err(CoreError::InvalidCredentials)
    ));

    // Once 6_000 ms arrives, a 5th remote failure doubles backoff to 4_000 ms (until 10_000).
    assert!(matches!(
        store.authenticate("op.amina", "wrong", LoginChannel::Remote, 6_000),
        Err(CoreError::InvalidCredentials)
    ));
    let locked_2 = store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 7_000);
    assert!(matches!(
        locked_2,
        Err(CoreError::RemoteAccountLocked {
            locked_until_ms: 10_000,
            retry_after_ms: 3_000,
            ..
        })
    ));

    // Monotonic clock regression is rejected.
    assert!(matches!(
        store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 6_999),
        Err(CoreError::NonMonotonicTimestamp {
            previous_ms: 7_000,
            found_ms: 6_999,
        })
    ));

    // After 10_000 ms, valid Remote login succeeds and resets failure counter.
    let remote = store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 10_000)?;
    assert_eq!(remote.channel(), LoginChannel::Remote);
    assert_eq!(
        store
            .user("op.amina")
            .map(|u| u.consecutive_remote_failures),
        Some(0)
    );
    assert_eq!(
        store
            .user("op.amina")
            .and_then(|u| u.remote_locked_until_ms),
        None
    );
    Ok(())
}

#[test]
fn credential_store_and_break_glass_canonical_json_are_deterministic() -> CoreResult<()> {
    let mut store_a = CredentialStore::new(test_auth_config())?;
    store_a.upsert_user("op.zara", Role::Operator, "pw-z", b"salt-z-0000000001")?;
    store_a.upsert_user("op.amina", Role::Admin, "pw-a", b"salt-a-0000000001")?;
    store_a.register_break_glass_token("bg-2", Role::Operator, "sec-2", b"salt-bg-00000002")?;
    store_a.register_break_glass_token("bg-1", Role::Engineer, "sec-1", b"salt-bg-00000001")?;

    let mut store_b = CredentialStore::new(test_auth_config())?;
    store_b.upsert_user("op.amina", Role::Admin, "pw-a", b"salt-a-0000000001")?;
    store_b.upsert_user("op.zara", Role::Operator, "pw-z", b"salt-z-0000000001")?;
    store_b.register_break_glass_token("bg-1", Role::Engineer, "sec-1", b"salt-bg-00000001")?;
    store_b.register_break_glass_token("bg-2", Role::Operator, "sec-2", b"salt-bg-00000002")?;

    let json_a =
        serde_json::to_string(&store_a).map_err(|e| CoreError::Serialization(e.to_string()))?;
    let json_b =
        serde_json::to_string(&store_b).map_err(|e| CoreError::Serialization(e.to_string()))?;
    assert_eq!(json_a, json_b);

    let bg_a = store_a.activate_break_glass(BreakGlassRequest {
        token_id: "bg-1",
        token_secret: "sec-1",
        actor: "eng.tariq",
        reason: "PLC flash recovery",
        hostname: "edge-01",
        app_name: "scadar",
        now_ms: 42_000,
    })?;
    let bg_b = store_b.activate_break_glass(BreakGlassRequest {
        token_id: "bg-1",
        token_secret: "sec-1",
        actor: "eng.tariq",
        reason: "PLC flash recovery",
        hostname: "edge-01",
        app_name: "scadar",
        now_ms: 42_000,
    })?;
    assert_eq!(
        bg_a.audit_payload.to_canonical_json()?,
        bg_b.audit_payload.to_canonical_json()?
    );
    Ok(())
}

#[test]
fn locked_remote_attempt_spends_decoy_work_and_keeps_lockout() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user(
        "op.amina",
        Role::Operator,
        "plant-secret-42",
        b"salt-op-amina-002",
    )?;
    for t in [1_000_i64, 2_000, 3_000, 4_000] {
        assert!(matches!(
            store.authenticate("op.amina", "wrong", LoginChannel::Remote, t),
            Err(CoreError::InvalidCredentials)
        ));
    }
    // Wrong passwords against a known account verify its own credential, not the decoy.
    assert!(!store.dummy.is_primed());

    // Locked: both the right and a wrong password are refused after the same decoy work.
    for (password, t) in [("plant-secret-42", 4_500_i64), ("wrong", 4_600)] {
        assert!(matches!(
            store.authenticate("op.amina", password, LoginChannel::Remote, t),
            Err(CoreError::RemoteAccountLocked {
                locked_until_ms: 6_000,
                ..
            })
        ));
    }
    assert!(store.dummy.is_primed());
    // A locked attempt neither extends nor clears the lockout.
    assert_eq!(
        store
            .user("op.amina")
            .and_then(|u| u.remote_locked_until_ms),
        Some(6_000)
    );
    assert_eq!(
        store
            .user("op.amina")
            .map(|u| u.consecutive_remote_failures),
        Some(4)
    );
    Ok(())
}
