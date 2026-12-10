use scadar_core::Role;

use super::tests::{BASE, TestResult, has, issues_for};
use super::*;

const LDAP: &str = "
  ldap:
    url: ldaps://dc1.corp.example
    bind_dn: 'CN=svc-scadar,OU=Service,DC=corp,DC=example'
    bind_password: 'env:LDAP_BIND'
    user_base: 'OU=Staff,DC=corp,DC=example'
    role_map: { 'CN=Plant-Operators, OU=Groups, DC=corp, DC=example': operator, 'CN=Plant-Admins,OU=Groups,DC=corp,DC=example': admin }
";

/// Plain-HTTP config with `block` under `auth` after `users`.
fn with_ldap_cleartext(block: &str, users: &str) -> String {
    BASE.replace(
        "auth: { store_path: users }",
        &format!("auth:\n  store_path: users{users}{block}"),
    )
}

/// HTTPS config with `block` under `auth` after `users`.
fn with_ldap(block: &str, users: &str) -> String {
    with_ldap_cleartext(block, users).replace(
        "tick_ms: 250 }",
        "tick_ms: 250, tls: { cert: c.pem, key: c.key } }",
    )
}

#[test]
fn ldap_needs_http_tls() -> TestResult {
    let yaml = with_ldap_cleartext(LDAP, "");
    assert!(
        has(&issues_for(&yaml)?, "auth.ldap"),
        "{:?}",
        issues_for(&yaml)?
    );
    Ok(())
}

#[test]
fn ldap_parses_with_active_directory_defaults() -> TestResult {
    let yaml = with_ldap(LDAP, "");
    assert!(issues_for(&yaml)?.is_empty(), "{:?}", issues_for(&yaml)?);
    let ldap = parse(&yaml)?.auth.ldap.ok_or("no ldap")?;
    assert_eq!(
        ldap.user_filter,
        "(&(objectClass=user)(sAMAccountName={username}))"
    );
    assert_eq!(ldap.group_attribute, "memberOf");
    assert_eq!(ldap.username_attribute, "sAMAccountName");
    assert_eq!(ldap.group_match, GroupMatch::Dn);
    assert_eq!(ldap.timeout_ms, 5_000);
    assert!(!ldap.starttls);
    assert_eq!(
        ldap.role_map
            .get("CN=Plant-Operators, OU=Groups, DC=corp, DC=example"),
        Some(&Role::Operator)
    );
    let url = LdapUrl::parse(&ldap.url)?;
    assert_eq!((url.ldaps, url.port), (true, 636));
    let starttls = with_ldap(
        &LDAP.replace(
            "ldaps://dc1.corp.example",
            "ldap://dc1.corp.example\n    starttls: true",
        ),
        "",
    );
    assert!(
        issues_for(&starttls)?.is_empty(),
        "{:?}",
        issues_for(&starttls)?
    );
    let openldap = with_ldap(
        &format!("{LDAP}    user_filter: '(uid={{username}})'\n"),
        "",
    );
    assert!(
        issues_for(&openldap)?.is_empty(),
        "{:?}",
        issues_for(&openldap)?
    );
    Ok(())
}

#[test]
fn bad_ldap_settings_are_refused() -> TestResult {
    let cases = [
        (
            "ldaps://dc1.corp.example",
            "ldap://dc1.corp.example",
            "auth.ldap.url",
        ),
        (
            "ldaps://dc1.corp.example",
            "ldaps://dc1.corp.example\n    starttls: true",
            "auth.ldap.starttls",
        ),
        (
            "ldaps://dc1.corp.example",
            "https://dc1.corp.example",
            "auth.ldap.url",
        ),
        (
            "ldaps://dc1.corp.example",
            "ldaps://dc1.corp.example:0",
            "auth.ldap.url",
        ),
        (
            "    bind_dn: 'CN=svc-scadar,OU=Service,DC=corp,DC=example'",
            "    bind_dn: ''",
            "auth.ldap.bind_dn",
        ),
        (
            "    user_base: 'OU=Staff,DC=corp,DC=example'",
            "    user_base: ' '",
            "auth.ldap.user_base",
        ),
        (
            "    user_base:",
            "    user_filter: '(uid=alice)'\n    user_base:",
            "auth.ldap.user_filter",
        ),
        (
            "    user_base:",
            "    user_filter: '(uid={username}*)'\n    user_base:",
            "auth.ldap.user_filter",
        ),
        (
            "    user_base:",
            "    group_attribute: 'member of'\n    user_base:",
            "auth.ldap.group_attribute",
        ),
        (
            "    user_base:",
            "    timeout_ms: 10\n    user_base:",
            "auth.ldap.timeout_ms",
        ),
        (
            "    user_base:",
            "    username_attribute: 'user name'\n    user_base:",
            "auth.ldap.username_attribute",
        ),
        (
            "role_map: { 'CN=Plant-Operators, OU=Groups, DC=corp, DC=example': operator",
            "role_map: { Plant-Operators: operator",
            "auth.ldap.role_map",
        ),
        (
            "role_map: { 'CN=Plant-Operators, OU=Groups, DC=corp, DC=example': operator, 'CN=Plant-Admins,OU=Groups,DC=corp,DC=example': admin }",
            "role_map: {}",
            "auth.ldap.role_map",
        ),
    ];
    for (from, to, path) in cases {
        let yaml = with_ldap(&LDAP.replace(from, to), "");
        assert!(
            has(&issues_for(&yaml)?, path),
            "{path}: {:?}",
            issues_for(&yaml)?
        );
    }
    Ok(())
}

#[test]
fn directory_user_entries_need_ldap_and_lowercase_names() -> TestResult {
    let users = "\n  users: { 'ldap:alice': { totp: 'env:ALICE_TOTP' } }";
    assert!(issues_for(&with_ldap(LDAP, users))?.is_empty());
    assert!(has(&issues_for(&with_ldap("", users))?, "auth.users"));
    for bad in ["ldap:Alice", "ldap:jos\u{e9}", "ldap:a smith"] {
        let users = format!("\n  users: {{ '{bad}': {{}} }}");
        assert!(
            has(&issues_for(&with_ldap(LDAP, &users))?, "auth.users"),
            "{bad}"
        );
    }
    let oidc = "\n  users: { 'oidc:alice': {} }";
    assert!(has(&issues_for(&with_ldap(LDAP, oidc))?, "auth.users"));
    Ok(())
}

#[test]
fn cn_group_matching_accepts_bare_group_names() -> TestResult {
    let cn = LDAP.replace(
        "'CN=Plant-Operators, OU=Groups, DC=corp, DC=example': operator",
        "Plant-Operators: operator",
    );
    let yaml = with_ldap(&format!("{cn}    group_match: cn\n"), "");
    assert!(issues_for(&yaml)?.is_empty(), "{:?}", issues_for(&yaml)?);
    let ldap = parse(&yaml)?.auth.ldap.ok_or("no ldap")?;
    assert_eq!(ldap.group_match, GroupMatch::Cn);
    let bad = with_ldap(&format!("{LDAP}    group_match: name\n"), "");
    assert!(parse(&bad).is_err());
    Ok(())
}
