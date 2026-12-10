//! LDAP password sign-in against the in-process directory: the role from groups, every
//! refusal, StartTLS, the second-factor rule, and the
//! fallback event while the directory is down.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;

use scadar_core::Role;

use rustls::pki_types::CertificateDer;

use super::api::eventually;
use super::ldap_server::{FakeLdap, FakeUser, Mode, SERVICE_DN, SERVICE_PASSWORD};
use super::oidc::chain_payloads;
use super::oidc_client::{Reply, https};
use super::oidc_idp::localhost_cert;
use super::support::{TempDir, TestResult, loaded, options};
use crate::config::{
    GroupMatch, HttpTlsFiles, LdapConfig, LoadedConfig, SecretSource, UserAuthSpec,
};
use crate::host::health::HealthState;
use crate::host::ldap::{LdapError, LdapService};
use crate::host::totp::{decode_secret, hotp, step_at};
use crate::host::totp_enrol::{totp_enrolment, write_totp_secret};
use crate::host::{Host, LdapHealth, add_user};
use scadar_drivers::{Clock, SystemClock};

pub(super) const ALICE_PASS: &str = "alice-pass-1";
pub(super) const ENGINEERS: &str = "cn=plant-engineers,ou=groups,dc=plant,dc=example";

pub(super) fn user(uid: &str, groups: &[&str]) -> FakeUser {
    FakeUser {
        uid: uid.to_owned(),
        mail: vec![format!("{uid}@plant.example")],
        dn: format!("uid={uid},ou=staff,dc=plant,dc=example"),
        password: format!("{uid}-pass-1"),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
    }
}

/// Directory with alice (operators and engineers), bob (no mapped group), and eve
/// (engineers only).
pub(super) fn directory(dir: &TempDir, mode: Mode) -> Result<FakeLdap, Box<dyn Error>> {
    let fake = FakeLdap::start(&dir.0, mode)?;
    fake.script().users = vec![
        user(
            "alice",
            &[
                "CN=Plant-Operators,OU=Groups,DC=plant,DC=example",
                ENGINEERS,
            ],
        ),
        user("bob", &["cn=visitors,ou=groups,dc=plant,dc=example"]),
        user("eve", &[ENGINEERS]),
    ];
    Ok(fake)
}

/// `auth.ldap` for `url`, with the service password in a file.
pub(super) fn ldap_config(
    dir: &TempDir,
    url: &str,
    ca: PathBuf,
) -> Result<LdapConfig, Box<dyn Error>> {
    let secret = dir.0.join("ldap.secret");
    std::fs::write(&secret, SERVICE_PASSWORD)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(LdapConfig {
        url: url.to_owned(),
        starttls: url.starts_with("ldap://"),
        ca: Some(ca),
        bind_dn: SERVICE_DN.to_owned(),
        bind_password: SecretSource::File(secret),
        user_base: "ou=staff,dc=plant,dc=example".to_owned(),
        user_filter: "(&(objectClass=person)(uid={username}))".to_owned(),
        username_attribute: "uid".to_owned(),
        group_attribute: "memberOf".to_owned(),
        group_match: GroupMatch::Dn,
        role_map: BTreeMap::from([
            (
                "cn=plant-operators, ou=groups, dc=plant, dc=example".to_owned(),
                Role::Operator,
            ),
            (ENGINEERS.to_owned(), Role::Engineer),
        ]),
        timeout_ms: 10_000,
    })
}

pub(super) fn service(dir: &TempDir, fake: &FakeLdap) -> Result<LdapService, Box<dyn Error>> {
    let cfg = ldap_config(dir, &fake.url, fake.ca.clone())?;
    Ok(LdapService::build(
        &cfg,
        None,
        Arc::new(HealthState::default()),
    )?)
}

/// Address and certificate of a node's HTTPS front end.
pub(super) struct Web {
    /// Bound address.
    pub(super) addr: SocketAddr,
    /// Certificate to trust.
    pub(super) der: CertificateDer<'static>,
}

/// HTTPS host with `ldap` and a local operator `op`, after `tweak`.
pub(super) fn node(
    dir: &TempDir,
    ldap: LdapConfig,
    tweak: impl FnOnce(&mut LoadedConfig),
) -> Result<(Host, Web), Box<dyn Error>> {
    let (cert, key, der) = localhost_cert(&dir.0, "web")?;
    let mut loaded = loaded(dir, 1_000)?;
    loaded.config.http.tls = Some(HttpTlsFiles { cert, key });
    add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    loaded.config.auth.ldap = Some(ldap);
    loaded.config.security.aggregator.max_per_window = 1_000;
    tweak(&mut loaded);
    let mut opts = options(dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::build(loaded, opts)?;
    let addr = host.http_addr().ok_or("http not served")?;
    Ok((host, Web { addr, der }))
}

/// `POST /api/login` with `body`.
pub(super) fn post_login(web: &Web, body: &serde_json::Value) -> Result<Reply, Box<dyn Error>> {
    let body = body.to_string();
    https(web.addr, &web.der, "POST", "/api/login", &[], Some(&body))
}

/// `POST /api/login` with `user` and `password`.
pub(super) fn login(web: &Web, user: &str, password: &str) -> Result<Reply, Box<dyn Error>> {
    post_login(
        web,
        &serde_json::json!({ "user": user, "password": password }),
    )
}

/// Session token of a successful login reply.
pub(super) fn token_of(reply: &Reply) -> Result<String, Box<dyn Error>> {
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    Ok(json
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token in login reply")?
        .to_owned())
}

pub(super) fn session_role(web: &Web, token: &str) -> Result<String, Box<dyn Error>> {
    let auth = format!("Bearer {token}");
    let reply = https(
        web.addr,
        &web.der,
        "GET",
        "/api/session",
        &[("Authorization", &auth)],
        None,
    )?;
    assert_eq!(reply.status, 200, "{}", reply.body);
    Ok(reply.body)
}

fn sign_in_maps_the_highest_role(mode: Mode, name: &str) -> TestResult {
    let dir = TempDir::new(name)?;
    let fake = directory(&dir, mode)?;
    let (host, web) = node(&dir, ldap_config(&dir, &fake.url, fake.ca.clone())?, |_| {})?;
    eventually("directory reachable", || {
        Ok((host.health().auth.ldap == Some(LdapHealth::Ok)).then_some(()))
    })?;
    let reply = login(&web, "Alice", ALICE_PASS)?;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let body = session_role(&web, &token_of(&reply)?)?;
    assert!(
        body.contains("ldap:alice") && body.contains("engineer"),
        "{body}"
    );
    assert_eq!(login(&web, "op", "op-pass-1")?.status, 200);
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let payloads = chain_payloads(&dir)?;
    let success = payloads
        .iter()
        .find(|p| p.contains("authentication succeeded for ldap:alice"))
        .ok_or("no directory login record")?;
    assert!(
        success.contains(&fake.url) && success.contains("ldap"),
        "{success}"
    );
    assert!(!payloads.iter().any(|p| p.contains(ALICE_PASS)));
    assert!(!payloads.iter().any(|p| p.contains("fallback")));
    Ok(())
}

#[test]
fn ldaps_sign_in_opens_a_session_with_the_highest_mapped_role() -> TestResult {
    sign_in_maps_the_highest_role(Mode::Ldaps, "ldap-flow")
}

#[test]
fn starttls_sign_in_opens_a_session() -> TestResult {
    sign_in_maps_the_highest_role(Mode::StartTls, "ldap-starttls")
}

#[test]
fn start_refuses_ldap_without_https() -> TestResult {
    let dir = TempDir::new("ldap-no-tls")?;
    let mut loaded = loaded(&dir, 1_000)?;
    let (ca, _, _) = localhost_cert(&dir.0, "ldap")?;
    loaded.config.auth.ldap = Some(ldap_config(&dir, "ldaps://localhost:1", ca)?);
    let mut opts = options(&dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    let err = Host::build(loaded, opts)
        .err()
        .ok_or("started without https")?;
    assert!(err.to_string().contains("http.tls"), "{err}");
    Ok(())
}

#[test]
fn a_filter_injection_is_escaped_into_a_literal_value_and_refused() -> TestResult {
    let dir = TempDir::new("ldap-inject")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let ldap = service(&dir, &fake)?;
    let refused = ldap.authenticate("*)(uid=*", "anything", |_| Ok(()));
    assert_eq!(refused, Err(LdapError::NoUser));
    let script = fake.script();
    assert!(script.user_binds.is_empty());
    assert!(
        script
            .assertions
            .contains(&("uid".to_owned(), b"*)(uid=*".to_vec())),
        "{:?}",
        script.assertions
    );
    Ok(())
}

#[test]
fn refusals_before_and_after_the_search() -> TestResult {
    let dir = TempDir::new("ldap-refusals")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let ldap = service(&dir, &fake)?;
    assert_eq!(
        ldap.authenticate("alice", "", |_| Ok(())),
        Err(LdapError::EmptyPassword)
    );
    assert_eq!(
        fake.script().service_binds,
        0,
        "empty password contacted the directory"
    );
    assert_eq!(
        ldap.authenticate("bob", "bob-pass-1", |_| Ok(())),
        Err(LdapError::NoRole)
    );
    assert_eq!(
        ldap.authenticate("nobody", "x", |_| Ok(())),
        Err(LdapError::NoUser)
    );
    fake.script().duplicate = true;
    let user_binds = fake.script().user_binds.len();
    assert_eq!(
        ldap.authenticate("alice", ALICE_PASS, |_| Ok(())),
        Err(LdapError::Ambiguous)
    );
    assert_eq!(fake.script().user_binds.len(), user_binds);
    fake.script().duplicate = false;
    let alice = ldap.authenticate("alice", ALICE_PASS, |_| Ok(()))?;
    assert_eq!(
        (alice.actor.as_str(), alice.role),
        ("ldap:alice", Role::Engineer)
    );
    assert!(!ldap.is_down());
    Ok(())
}

#[test]
fn a_wrong_ca_marks_the_directory_unreachable() -> TestResult {
    let dir = TempDir::new("ldap-wrong-ca")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let (other_ca, _, _) = localhost_cert(&dir.0, "other")?;
    let cfg = ldap_config(&dir, &fake.url, other_ca)?;
    let ldap = LdapService::build(&cfg, None, Arc::new(HealthState::default()))?;
    let err = ldap
        .authenticate("alice", ALICE_PASS, |_| Ok(()))
        .err()
        .ok_or("signed in")?;
    assert!(err.is_directory_fault(), "{err}");
    assert!(ldap.is_down());
    Ok(())
}

fn current_code(key: &[u8]) -> Result<String, Box<dyn Error>> {
    let now = i64::try_from(SystemClock.now_ms())?;
    let step = step_at(now).ok_or("clock before 1970")?;
    Ok(format!("{:06}", hotp(key, step).ok_or("no code")?))
}

#[test]
fn mfa_roles_need_a_totp_secret_of_the_directory_user() -> TestResult {
    let dir = TempDir::new("ldap-mfa")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let enrolment = totp_enrolment("ldap:eve", "node-a")?;
    let secret = dir.0.join("eve.totp");
    write_totp_secret(&secret, &enrolment)?;
    let key = decode_secret(&enrolment.secret)?.to_vec();
    let (host, web) = node(&dir, ldap_config(&dir, &fake.url, fake.ca.clone())?, |l| {
        l.config.security.mfa_required_roles = vec![Role::Engineer];
        l.config.auth.users.insert(
            "ldap:eve".to_owned(),
            UserAuthSpec {
                totp: Some(SecretSource::File(secret)),
            },
        );
    })?;
    assert_eq!(login(&web, "alice", ALICE_PASS)?.status, 401);
    let prompt = login(&web, "eve", "eve-pass-1")?;
    assert_eq!(prompt.status, 401);
    assert!(prompt.body.contains("mfa_required"), "{}", prompt.body);
    let body =
        serde_json::json!({"user": "eve", "password": "eve-pass-1", "code": current_code(&key)?});
    let reply = post_login(&web, &body)?;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    assert!(chain_payloads(&dir)?.iter().any(|p| {
        p.contains("role engineer needs a second factor and ldap:alice has no TOTP secret")
    }));
    Ok(())
}

#[test]
fn local_login_works_while_the_directory_is_down_and_raises_a_fallback_event() -> TestResult {
    let dir = TempDir::new("ldap-down")?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let (ca, _, _) = localhost_cert(&dir.0, "ldap")?;
    let url = format!("ldaps://localhost:{port}");
    let (host, web) = node(&dir, ldap_config(&dir, &url, ca)?, |_| {})?;
    eventually("directory unreachable", || {
        Ok((host.health().auth.ldap == Some(LdapHealth::Unreachable)).then_some(()))
    })?;
    for _ in 0..2 {
        let reply = login(&web, "op", "op-pass-1")?;
        assert_eq!(reply.status, 200, "{}", reply.body);
    }
    assert_eq!(login(&web, "alice", ALICE_PASS)?.status, 503);
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let fallbacks: Vec<String> = chain_payloads(&dir)?
        .into_iter()
        .filter(|p| p.contains("local sign-in fallback used by op"))
        .collect();
    assert_eq!(fallbacks.len(), 2);
    assert!(fallbacks.iter().all(|p| p.contains(&url)));
    Ok(())
}
