use scadar_core::Role;

use super::tests::{BASE, TestResult, has, issues_for};
use super::*;

#[test]
fn engineers_and_admins_need_a_second_factor_by_default() -> TestResult {
    let cfg = parse(BASE)?;
    assert_eq!(
        cfg.security.mfa_required_roles,
        [Role::Engineer, Role::Admin]
    );
    assert!(cfg.auth.users.is_empty());
    let partial = parse(&format!("{BASE}security: {{ certs: [] }}\n"))?;
    assert_eq!(
        partial.security.mfa_required_roles,
        DEFAULT_MFA_REQUIRED_ROLES
    );
    Ok(())
}

#[test]
fn roles_and_per_user_totp_sources_parse() -> TestResult {
    let yaml = BASE.replace(
        "auth: { store_path: users }",
        "auth:\n  store_path: users\n  users:\n    alice: { totp: 'env:ALICE_TOTP' }\n    bob: { totp: 'file:/etc/scadar/bob.totp' }\n    carol: {}\nsecurity: { mfa_required_roles: [operator, engineer, admin] }",
    );
    assert!(issues_for(&yaml)?.is_empty(), "{:?}", issues_for(&yaml)?);
    let cfg = parse(&yaml)?;
    assert_eq!(
        cfg.security.mfa_required_roles,
        [Role::Operator, Role::Engineer, Role::Admin]
    );
    let alice = cfg.auth.users.get("alice").and_then(|u| u.totp.clone());
    assert_eq!(alice, Some(SecretSource::Env("ALICE_TOTP".to_owned())));
    assert_eq!(
        cfg.auth.users.get("carol").map(|u| u.totp.is_none()),
        Some(true)
    );

    let none = BASE.replace(
        "auth: { store_path: users }",
        "auth: { store_path: users }\nsecurity: { mfa_required_roles: [] }",
    );
    assert!(parse(&none)?.security.mfa_required_roles.is_empty());
    Ok(())
}

#[test]
fn bad_totp_entries_are_refused() -> TestResult {
    let literal = BASE.replace(
        "auth: { store_path: users }",
        "auth: { store_path: users, users: { alice: { totp: JBSWY3DPEHPK3PXP } } }",
    );
    assert!(parse(&literal).is_err(), "a literal secret was accepted");
    let unknown = BASE.replace(
        "auth: { store_path: users }",
        "auth: { store_path: users, users: { alice: { code: x } } }",
    );
    assert!(parse(&unknown).is_err());
    let empty = BASE.replace(
        "auth: { store_path: users }",
        "auth: { store_path: users, users: { '': {} } }",
    );
    assert!(has(&issues_for(&empty)?, "auth.users"));
    Ok(())
}
