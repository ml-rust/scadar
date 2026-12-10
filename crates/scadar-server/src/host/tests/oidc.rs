//! Directory sign-in on a real HTTPS host against the in-process provider: the full
//! flow, every refusal with its security event, MFA claims, and the per-address limit.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::SocketAddr;

use rustls::pki_types::CertificateDer;
use scadar_core::Role;
use serde_json::{Value, json};

use super::api::eventually;
use super::oidc_client::{Reply, https, query, query_param};
use super::oidc_idp::{CLIENT_SECRET, FakeIdp, Grant, Signer, localhost_cert};
use super::support::{TempDir, TestResult, loaded, options, stored_chain};
use crate::config::{HttpTlsFiles, LoadedConfig, MfaClaim, OidcConfig, SecretSource};
use crate::host::{Host, OidcHealth};
use scadar_drivers::{Clock, SystemClock};

const KID: &str = "k1";

/// Running HTTPS node.
pub(super) struct Node {
    pub(super) host: Host,
    pub(super) addr: SocketAddr,
    pub(super) der: CertificateDer<'static>,
}

/// Write the client secret file and return the `auth.oidc` block for `issuer`.
pub(super) fn oidc_config(
    dir: &TempDir,
    issuer: &str,
    ca: std::path::PathBuf,
) -> Result<OidcConfig, Box<dyn Error>> {
    let secret = dir.0.join("oidc.secret");
    std::fs::write(&secret, CLIENT_SECRET)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(OidcConfig {
        issuer: issuer.to_owned(),
        client_id: "scadar".to_owned(),
        client_secret: SecretSource::File(secret),
        redirect_url: "https://scada.example/auth/oidc/callback".to_owned(),
        scopes: vec!["openid".to_owned(), "groups".to_owned()],
        groups_claim: "groups".to_owned(),
        role_map: BTreeMap::from([
            ("plant-viewers".to_owned(), Role::Viewer),
            ("plant-auditors".to_owned(), Role::Auditor),
            ("plant-engineers".to_owned(), Role::Engineer),
        ]),
        username_claim: "preferred_username".to_owned(),
        ca: Some(ca),
        require_mfa_claim: None,
    })
}

/// HTTPS host with `oidc`, after `tweak`.
pub(super) fn node(
    dir: &TempDir,
    oidc: OidcConfig,
    tweak: impl FnOnce(&mut LoadedConfig),
) -> Result<Node, Box<dyn Error>> {
    let (cert, key, der) = localhost_cert(&dir.0, "web")?;
    let mut loaded = loaded(dir, 1_000)?;
    loaded.config.http.tls = Some(HttpTlsFiles { cert, key });
    loaded.config.auth.oidc = Some(oidc);
    // Every refusal must reach the chain, not be folded into a summary.
    loaded.config.security.aggregator.max_per_window = 1_000;
    tweak(&mut loaded);
    let mut opts = options(dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::build(loaded, opts)?;
    let addr = host.http_addr().ok_or("http not served")?;
    Ok(Node { host, addr, der })
}

fn now_s() -> Result<i64, Box<dyn Error>> {
    Ok(i64::try_from(SystemClock.now_ms())? / 1_000)
}

/// A sign-in started at the node: its state cookie, nonce, and PKCE challenge.
struct Started {
    state: String,
    nonce: String,
    challenge: String,
}

fn begin(node: &Node, idp: &FakeIdp) -> Result<Started, Box<dyn Error>> {
    let reply = https(node.addr, &node.der, "GET", "/auth/oidc/login", &[], None)?;
    assert_eq!(reply.status, 302, "{}", reply.head);
    let location = reply.header("Location").ok_or("no location")?;
    assert!(
        location.starts_with(&format!("{}/authorize?", idp.issuer)),
        "{location}"
    );
    assert_eq!(
        query_param(&location, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert_eq!(
        query_param(&location, "client_id").as_deref(),
        Some("scadar")
    );
    let state = query_param(&location, "state").ok_or("no state")?;
    assert_eq!(
        reply.cookie("scadar_oidc_state").as_deref(),
        Some(state.as_str())
    );
    Ok(Started {
        nonce: query_param(&location, "nonce").ok_or("no nonce")?,
        challenge: query_param(&location, "code_challenge").ok_or("no challenge")?,
        state,
    })
}

fn claims(idp: &FakeIdp, nonce: &str, groups: &[&str]) -> Result<Value, Box<dyn Error>> {
    let now = now_s()?;
    Ok(
        json!({"iss": idp.issuer, "aud": "scadar", "sub": "u-1", "preferred_username": "alice",
              "groups": groups, "iat": now, "exp": now + 300, "nonce": nonce}),
    )
}

/// Hand `id_token` out for `code` and call the node back with `state` and `cookie`.
fn callback(
    node: &Node,
    idp: &FakeIdp,
    s: &Started,
    code: &str,
    id_token: String,
    cookie: &str,
) -> Result<Reply, Box<dyn Error>> {
    idp.script().grants.insert(
        code.to_owned(),
        Grant {
            challenge: s.challenge.clone(),
            id_token,
        },
    );
    let target = format!(
        "/auth/oidc/callback?{}",
        query(&[("code", code), ("state", &s.state)])
    );
    let cookie = format!("scadar_oidc_state={cookie}");
    https(
        node.addr,
        &node.der,
        "GET",
        &target,
        &[("Cookie", &cookie)],
        None,
    )
}

fn set(claims: &mut Value, key: &str, value: Value) {
    if let Some(map) = claims.as_object_mut() {
        map.insert(key.to_owned(), value);
    }
}

pub(super) fn chain_payloads(dir: &TempDir) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(stored_chain(&dir.db())?
        .into_iter()
        .map(|r| r.payload)
        .collect())
}

#[test]
fn directory_sign_in_opens_a_session_with_the_highest_mapped_role() -> TestResult {
    let dir = TempDir::new("oidc-flow")?;
    let idp = FakeIdp::start(&dir.0)?;
    let rsa = Signer::rs256()?;
    idp.script().keys.push(rsa.jwk(KID));
    let node = node(
        &dir,
        oidc_config(&dir, &idp.issuer, idp.ca.clone())?,
        |_| {},
    )?;
    eventually("provider reachable", || {
        Ok((node.host.health().auth.oidc == Some(OidcHealth::Ok)).then_some(()))
    })?;
    let started = begin(&node, &idp)?;
    let token = rsa.sign(
        KID,
        &claims(&idp, &started.nonce, &["plant-viewers", "plant-auditors"])?,
    )?;
    let reply = callback(&node, &idp, &started, "code-1", token, &started.state)?;
    assert_eq!(reply.status, 200, "{}", reply.head);
    assert!(reply.body.contains("http-equiv=\"refresh\""));
    let session = reply.cookie("scadar_session").ok_or("no session cookie")?;
    assert!(
        reply.head.contains("HttpOnly; SameSite=Strict; Secure"),
        "{}",
        reply.head
    );
    // Auditor beats viewer: the audit export is allowed.
    let cookie = format!("scadar_session={session}");
    let audit = https(
        node.addr,
        &node.der,
        "GET",
        "/api/audit?limit=1",
        &[("Cookie", &cookie)],
        None,
    )?;
    assert_eq!(audit.status, 200, "{}", audit.head);
    assert!(idp.script().refused.is_empty());
    let report = node.host.shutdown();
    assert!(report.clean(), "{report:?}");
    let payloads = chain_payloads(&dir)?;
    let login = payloads
        .iter()
        .find(|p| p.contains("authentication succeeded for oidc:alice"))
        .ok_or("no sealed directory login")?;
    assert!(login.contains(&idp.issuer), "{login}");
    Ok(())
}

#[test]
fn bad_tokens_replays_and_unknown_groups_are_refused_with_security_events() -> TestResult {
    let dir = TempDir::new("oidc-refuse")?;
    let idp = FakeIdp::start(&dir.0)?;
    let good = Signer::es256()?;
    let rogue = Signer::es256()?;
    idp.script().keys.push(good.jwk(KID));
    let node = node(
        &dir,
        oidc_config(&dir, &idp.issuer, idp.ca.clone())?,
        |_| {},
    )?;
    let viewers = ["plant-viewers"];
    type Case = (&'static str, fn(&mut Value), bool);
    let cases: [Case; 5] = [
        (
            "claim: aud",
            |c| set(c, "aud", json!("someone-else")),
            false,
        ),
        ("claim: exp", |c| set(c, "exp", json!(1_000)), false),
        ("signature invalid", |_| {}, true),
        ("claim: nonce", |c| set(c, "nonce", json!("other")), false),
        (
            "no mapped group",
            |c| set(c, "groups", json!(["nobody"])),
            false,
        ),
    ];
    for (i, (_, mutate, rogue_key)) in cases.iter().enumerate() {
        let started = begin(&node, &idp)?;
        let mut c = claims(&idp, &started.nonce, &viewers)?;
        mutate(&mut c);
        let signer = if *rogue_key { &rogue } else { &good };
        let token = signer.sign(KID, &c)?;
        let reply = callback(
            &node,
            &idp,
            &started,
            &format!("c{i}"),
            token,
            &started.state,
        )?;
        assert_eq!(reply.status, 401, "case {i}: {}", reply.head);
        assert!(reply.cookie("scadar_session").is_none());
        assert!(
            !reply.body.contains("nonce") && !reply.body.contains("aud"),
            "{}",
            reply.body
        );
    }
    // A good sign-in, then the same state again.
    let started = begin(&node, &idp)?;
    let token = good.sign(KID, &claims(&idp, &started.nonce, &viewers)?)?;
    let ok = callback(&node, &idp, &started, "ok", token.clone(), &started.state)?;
    assert_eq!(ok.status, 200, "{}", ok.head);
    let replay = callback(&node, &idp, &started, "ok2", token, &started.state)?;
    assert_eq!(replay.status, 401);
    // A state that is not this browser's cookie.
    let started = begin(&node, &idp)?;
    let token = good.sign(KID, &claims(&idp, &started.nonce, &viewers)?)?;
    let other = callback(&node, &idp, &started, "x", token, "someone-elses-state")?;
    assert_eq!(other.status, 401);
    let report = node.host.shutdown();
    assert!(report.clean(), "{report:?}");
    let failures: Vec<String> = chain_payloads(&dir)?
        .into_iter()
        .filter(|p| p.contains("authentication failed for oidc"))
        .collect();
    for (reason, _, _) in cases {
        assert!(
            failures.iter().any(|p| p.contains(reason)),
            "no event for {reason}: {failures:?}"
        );
    }
    assert!(failures.iter().any(
        |p| p.contains("authentication failed for oidc:alice") && p.contains("no mapped group")
    ));
    let state_events = failures
        .iter()
        .filter(|p| p.contains("sign-in state"))
        .count();
    assert_eq!(state_events, 2, "{failures:?}");
    Ok(())
}

#[test]
fn mfa_roles_need_the_configured_claim() -> TestResult {
    let dir = TempDir::new("oidc-mfa")?;
    let idp = FakeIdp::start(&dir.0)?;
    let key = Signer::es256()?;
    idp.script().keys.push(key.jwk(KID));
    let mut oidc = oidc_config(&dir, &idp.issuer, idp.ca.clone())?;
    oidc.require_mfa_claim = Some(MfaClaim {
        claim: "amr".to_owned(),
        values: vec!["mfa".to_owned()],
    });
    let node = node(&dir, oidc, |l| {
        l.config.security.mfa_required_roles = vec![Role::Engineer];
    })?;
    let engineers = ["plant-engineers"];
    let started = begin(&node, &idp)?;
    let token = key.sign(KID, &claims(&idp, &started.nonce, &engineers)?)?;
    let refused = callback(&node, &idp, &started, "m1", token, &started.state)?;
    assert_eq!(refused.status, 401);
    let started = begin(&node, &idp)?;
    let mut c = claims(&idp, &started.nonce, &engineers)?;
    set(&mut c, "amr", json!(["pwd", "mfa"]));
    let accepted = callback(
        &node,
        &idp,
        &started,
        "m2",
        key.sign(KID, &c)?,
        &started.state,
    )?;
    assert_eq!(accepted.status, 200, "{}", accepted.head);
    let report = node.host.shutdown();
    assert!(report.clean(), "{report:?}");
    let payloads = chain_payloads(&dir)?;
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("role engineer needs a second factor"))
    );
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("authentication succeeded for oidc:alice"))
    );
    Ok(())
}

#[test]
fn one_address_cannot_hold_more_than_its_share_of_sign_ins() -> TestResult {
    let dir = TempDir::new("oidc-busy")?;
    let idp = FakeIdp::start(&dir.0)?;
    let node = node(
        &dir,
        oidc_config(&dir, &idp.issuer, idp.ca.clone())?,
        |_| {},
    )?;
    for _ in 0..8 {
        begin(&node, &idp)?;
    }
    let reply = https(node.addr, &node.der, "GET", "/auth/oidc/login", &[], None)?;
    assert_eq!(reply.status, 429, "{}", reply.head);
    let report = node.host.shutdown();
    assert!(report.clean(), "{report:?}");
    assert!(
        chain_payloads(&dir)?
            .iter()
            .any(|p| p.contains("too many sign-ins in progress from this address"))
    );
    Ok(())
}
