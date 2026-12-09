use super::common::{legacy_record, test_auth_config};
use crate::auth::{
    AuthConfig, BreakGlassRequest, CredentialRecord, CredentialStore, LoginChannel,
    PasswordHasherPolicy, Role,
};
use crate::error::{CoreError, CoreResult};

/// `CredentialStore` JSON captured from the pre-PHC format (PBKDF2, 1_000 iterations).
const OLD_FORMAT_STORE_JSON: &str = r#"{"config":{"pbkdf2_iterations":1000,"idle_timeout_ms":900000,"break_glass_ttl_ms":1800000,"remote_grace_attempts":3,"remote_base_backoff_ms":2000,"remote_max_backoff_ms":300000},"users":{"op.amina":{"username":"op.amina","role":"operator","salt":[115,97,108,116,45,111,112,45,97,109,105,110,97,45,48,48,49],"password_hash":[120,239,168,136,217,160,69,60,187,43,70,27,191,99,106,197,240,25,30,177,204,250,41,68,249,179,194,2,136,67,228,217],"iterations":1000,"enabled":true,"consecutive_remote_failures":0,"remote_locked_until_ms":null,"last_attempt_ms":null}},"break_glass_tokens":{"bg-envelope-01":{"token_id":"bg-envelope-01","granted_role":"operator","salt":[98,103,45,115,97,108,116,45,48,48,48,48,48,48,48,48,49],"secret_hash":[71,104,200,32,149,44,69,193,117,185,213,170,42,76,87,185,199,213,133,25,10,227,203,58,48,77,71,73,119,55,69,182],"iterations":1000,"enabled":true}},"active_break_glass_expires_at_ms":null,"last_break_glass_ms":null}"#;

fn parse_store(json: &str) -> CoreResult<CredentialStore> {
    serde_json::from_str(json).map_err(|e| CoreError::Serialization(e.to_string()))
}

fn bg_request<'a>(token_id: &'a str, secret: &'a str, now_ms: i64) -> BreakGlassRequest<'a> {
    BreakGlassRequest {
        token_id,
        token_secret: secret,
        actor: "op.tariq",
        reason: "PLC cabinet outage",
        hostname: "edge-01",
        app_name: "scadar",
        now_ms,
    }
}

#[test]
fn old_format_store_loads_and_rehashes_to_argon2id_default() -> CoreResult<()> {
    let mut store = parse_store(OLD_FORMAT_STORE_JSON)?;
    assert_eq!(
        store.config().hasher,
        PasswordHasherPolicy::argon2id_default()
    );
    let legacy = store
        .user("op.amina")
        .map(|u| u.credential.clone())
        .ok_or(CoreError::InvalidCredentials)?;
    assert!(legacy.is_legacy());
    assert!(matches!(
        store
            .break_glass_token("bg-envelope-01")
            .map(|t| &t.credential),
        Some(CredentialRecord::Legacy {
            iterations: 1_000,
            ..
        })
    ));

    let first = store.authenticate_with_outcome(
        "op.amina",
        "legacy-pass-2024",
        LoginChannel::LocalConsole,
        1_000,
    )?;
    assert!(first.rehashed);
    let upgraded = store
        .user("op.amina")
        .map(|u| u.credential.clone())
        .ok_or(CoreError::InvalidCredentials)?;
    let CredentialRecord::Phc(phc) = &upgraded else {
        return Err(CoreError::InvalidCredentials);
    };
    assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    let verified = upgraded.verify(b"legacy-pass-2024", &store.config().hasher)?;
    assert!(verified.matched && !verified.needs_rehash);

    let second = store.authenticate_with_outcome(
        "op.amina",
        "legacy-pass-2024",
        LoginChannel::LocalConsole,
        2_000,
    )?;
    assert!(!second.rehashed);

    // Re-serialized store round-trips with the PHC credential.
    let json =
        serde_json::to_string(&store).map_err(|e| CoreError::Serialization(e.to_string()))?;
    assert!(json.contains("\"credential\":\"$argon2id$"));
    assert_eq!(parse_store(&json)?, store);
    Ok(())
}

#[test]
fn legacy_login_rewrites_to_phc_and_second_login_needs_no_rehash() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user(
        "op.amina",
        Role::Operator,
        "placeholder",
        b"salt-op-amina-001",
    )?;
    let legacy = legacy_record("legacy-pass", b"salt-op-amina-001")?;
    let policy = store.config().hasher;
    let outcome = legacy.verify(b"legacy-pass", &policy)?;
    assert!(outcome.matched && outcome.needs_rehash);
    let miss = legacy.verify(b"wrong", &policy)?;
    assert!(!miss.matched && !miss.needs_rehash);
    if let Some(user) = store.users.get_mut("op.amina") {
        user.credential = legacy;
    }

    assert!(matches!(
        store.authenticate_with_outcome("op.amina", "wrong", LoginChannel::Remote, 500),
        Err(CoreError::InvalidCredentials)
    ));
    assert!(
        store
            .user("op.amina")
            .is_some_and(|u| u.credential.is_legacy())
    );

    let first =
        store.authenticate_with_outcome("op.amina", "legacy-pass", LoginChannel::Remote, 1_000)?;
    assert!(first.rehashed);
    let credential = store
        .user("op.amina")
        .map(|u| u.credential.clone())
        .ok_or(CoreError::InvalidCredentials)?;
    assert!(matches!(&credential, CredentialRecord::Phc(s) if s.starts_with("$argon2id$")));
    assert_eq!(credential.salt()?.as_slice(), b"salt-op-amina-001");
    assert!(!credential.verify(b"legacy-pass", &policy)?.needs_rehash);

    let second =
        store.authenticate_with_outcome("op.amina", "legacy-pass", LoginChannel::Remote, 2_000)?;
    assert!(!second.rehashed);
    Ok(())
}

#[test]
fn oversized_legacy_salt_rehashes_with_derived_salt() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user("op.long", Role::Viewer, "placeholder", b"salt-op-long-0001")?;
    let long_salt = [7_u8; 64];
    if let Some(user) = store.users.get_mut("op.long") {
        user.credential = legacy_record("long-pass", &long_salt)?;
    }
    let outcome =
        store.authenticate_with_outcome("op.long", "long-pass", LoginChannel::LocalConsole, 1)?;
    assert!(outcome.rehashed);
    let salt = store
        .user("op.long")
        .map(|u| u.credential.salt())
        .ok_or(CoreError::InvalidCredentials)??;
    assert_eq!(salt.len(), 16);
    assert_ne!(salt.as_slice(), long_salt.get(..16).unwrap_or_default());
    Ok(())
}

#[test]
fn below_policy_and_other_algorithm_rehash_only_on_match() -> CoreResult<()> {
    let weak = PasswordHasherPolicy::insecure_argon2id_for_tests(8, 1, 1);
    let strong = PasswordHasherPolicy::insecure_argon2id_for_tests(16, 2, 1);
    let pbkdf2 = PasswordHasherPolicy::insecure_pbkdf2_for_tests(1_000);
    let record = weak.hash(b"secret", b"0123456789abcdef")?;

    let same = record.verify(b"secret", &weak)?;
    assert!(same.matched && !same.needs_rehash);
    let below = record.verify(b"secret", &strong)?;
    assert!(below.matched && below.needs_rehash);
    let other = record.verify(b"secret", &pbkdf2)?;
    assert!(other.matched && other.needs_rehash);
    let miss = record.verify(b"wrong", &strong)?;
    assert!(!miss.matched && !miss.needs_rehash);
    let miss_other = record.verify(b"wrong", &pbkdf2)?;
    assert!(!miss_other.matched && !miss_other.needs_rehash);

    let mut store = CredentialStore::new(AuthConfig {
        hasher: strong,
        ..AuthConfig::default()
    })?;
    store.upsert_user(
        "op.amina",
        Role::Operator,
        "placeholder",
        b"0123456789abcdef",
    )?;
    if let Some(user) = store.users.get_mut("op.amina") {
        user.credential = record;
    }
    let outcome =
        store.authenticate_with_outcome("op.amina", "secret", LoginChannel::LocalConsole, 1)?;
    assert!(outcome.rehashed);
    assert!(matches!(
        store.user("op.amina").map(|u| &u.credential),
        Some(CredentialRecord::Phc(s)) if s.starts_with("$argon2id$v=19$m=16,t=2,p=1$")
    ));
    Ok(())
}

#[test]
fn rehash_user_verifies_and_applies_new_salt() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user("op.amina", Role::Operator, "pw-amina", b"salt-op-amina-001")?;
    assert!(matches!(
        store.rehash_user("op.amina", "wrong", b"salt-op-amina-002"),
        Err(CoreError::InvalidCredentials)
    ));
    assert!(matches!(
        store.rehash_user("ghost", "pw", b"salt-op-amina-002"),
        Err(CoreError::InvalidCredentials)
    ));
    assert!(matches!(
        store.rehash_user("op.amina", "pw-amina", b"short"),
        Err(CoreError::InvalidPasswordSalt { .. })
    ));
    store.rehash_user("op.amina", "pw-amina", b"salt-op-amina-002")?;
    let salt = store
        .user("op.amina")
        .map(|u| u.credential.salt())
        .ok_or(CoreError::InvalidCredentials)??;
    assert_eq!(salt.as_slice(), b"salt-op-amina-002");
    store.authenticate("op.amina", "pw-amina", LoginChannel::LocalConsole, 1)?;
    Ok(())
}

#[test]
fn break_glass_legacy_token_rehashes_on_activation() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.register_break_glass_token(
        "bg-1",
        Role::Operator,
        "placeholder",
        b"bg-salt-000000001",
    )?;
    if let Some(token) = store.break_glass_tokens.get_mut("bg-1") {
        token.credential = legacy_record("bg-secret", b"bg-salt-000000001")?;
    }

    assert!(matches!(
        store.activate_break_glass(bg_request("bg-1", "wrong", 1_000)),
        Err(CoreError::UnknownBreakGlassToken)
    ));
    assert!(
        store
            .break_glass_token("bg-1")
            .is_some_and(|t| t.credential.is_legacy())
    );

    store.activate_break_glass(bg_request("bg-1", "bg-secret", 2_000))?;
    assert!(matches!(
        store.break_glass_token("bg-1").map(|t| &t.credential),
        Some(CredentialRecord::Phc(s)) if s.starts_with("$argon2id$")
    ));
    store.clear_active_break_glass();
    store.activate_break_glass(bg_request("bg-1", "bg-secret", 3_000))?;
    Ok(())
}

#[test]
fn store_rejects_records_without_any_credential() {
    let json = r#"{"username":"op.x","role":"viewer","enabled":true,"consecutive_remote_failures":0,"remote_locked_until_ms":null,"last_attempt_ms":null}"#;
    assert!(serde_json::from_str::<crate::auth::UserRecord>(json).is_err());
}
