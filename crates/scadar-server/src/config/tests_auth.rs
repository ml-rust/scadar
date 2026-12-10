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
    let reserved = BASE.replace(
        "auth: { store_path: users }",
        "auth: { store_path: users, users: { 'oidc:alice': {} } }",
    );
    assert!(has(&issues_for(&reserved)?, "auth.users"));
    Ok(())
}

const OIDC: &str = "
  oidc:
    issuer: https://idp.example/realms/plant
    client_id: scadar
    client_secret: 'env:OIDC_SECRET'
    redirect_url: https://scada.example/auth/oidc/callback
    role_map: { plant-operators: operator, plant-admins: admin }
    require_mfa_claim: {}
";

fn with_oidc(tls: bool, block: &str) -> String {
    let http = if tls {
        "http: { bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250, tls: { cert: c.pem, key: c.key } }"
    } else {
        "http: { bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250 }"
    };
    BASE.replace(
        "http: { bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250 }",
        http,
    )
    .replace(
        "auth: { store_path: users }",
        &format!("auth:\n  store_path: users{block}"),
    )
}

#[test]
fn oidc_parses_with_defaults_and_needs_https() -> TestResult {
    let yaml = with_oidc(true, OIDC);
    assert!(issues_for(&yaml)?.is_empty(), "{:?}", issues_for(&yaml)?);
    let oidc = parse(&yaml)?.auth.oidc.ok_or("no oidc")?;
    assert_eq!(oidc.scopes, ["openid", "profile", "email", "groups"]);
    assert_eq!(oidc.groups_claim, "groups");
    assert_eq!(oidc.username_claim, "preferred_username");
    let mfa = oidc.require_mfa_claim.ok_or("no mfa claim")?;
    assert_eq!((mfa.claim.as_str(), mfa.values.len()), ("amr", 2));
    assert_eq!(oidc.role_map.get("plant-admins"), Some(&Role::Admin));
    assert!(has(&issues_for(&with_oidc(false, OIDC))?, "auth.oidc"));
    Ok(())
}

#[test]
fn bad_oidc_settings_are_refused() -> TestResult {
    let cases = [
        (
            "https://idp.example/realms/plant",
            "http://idp.example",
            "auth.oidc.issuer",
        ),
        (
            "example/auth/oidc/callback",
            "example/callback",
            "auth.oidc.redirect_url",
        ),
        ("client_id: scadar", "client_id: ''", "auth.oidc.client_id"),
        (
            "{ plant-operators: operator, plant-admins: admin }",
            "{}",
            "auth.oidc.role_map",
        ),
        (
            "require_mfa_claim: {}",
            "require_mfa_claim: { values: [] }",
            "auth.oidc.require_mfa_claim.values",
        ),
        (
            "require_mfa_claim: {}",
            "scopes: [profile]",
            "auth.oidc.scopes",
        ),
    ];
    for (from, to, path) in cases {
        let yaml = with_oidc(true, &OIDC.replace(from, to));
        assert!(
            has(&issues_for(&yaml)?, path),
            "{path}: {:?}",
            issues_for(&yaml)?
        );
    }
    let role = with_oidc(true, &OIDC.replace("admin }", "root }"));
    assert!(parse(&role).is_err(), "an unknown role was accepted");
    Ok(())
}
