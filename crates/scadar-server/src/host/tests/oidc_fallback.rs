//! Directory sign-in while the provider is down: local logins keep working and each one
//! raises a fallback event.

use std::net::TcpListener;

use scadar_core::Role;
use serde_json::json;

use super::api::eventually;
use super::oidc::{chain_payloads, node, oidc_config};
use super::oidc_client::https;
use super::oidc_idp::{FakeIdp, localhost_cert};
use super::support::{TempDir, TestResult, loaded};
use crate::config::OidcConfig;
use crate::host::{OidcHealth, add_user};

/// With the provider down for `oidc`, local logins work and each raises a fallback event.
fn local_logins_raise_fallback_events(dir: &TempDir, oidc: OidcConfig) -> TestResult {
    let base = loaded(dir, 1_000)?;
    add_user(
        &base,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    let node = node(dir, oidc, |_| {})?;
    eventually("provider unreachable", || {
        Ok((node.host.health().auth.oidc == Some(OidcHealth::Unreachable)).then_some(()))
    })?;
    let body = json!({"user": "op", "password": "op-pass-1"}).to_string();
    for _ in 0..2 {
        let reply = https(node.addr, &node.der, "POST", "/api/login", &[], Some(&body))?;
        assert_eq!(reply.status, 200, "{}", reply.head);
    }
    let start = https(node.addr, &node.der, "GET", "/auth/oidc/login", &[], None)?;
    assert_eq!(start.status, 503);
    let report = node.host.shutdown();
    assert!(report.clean(), "{report:?}");
    let fallbacks = chain_payloads(dir)?
        .into_iter()
        .filter(|p| p.contains("local sign-in fallback used by op"))
        .count();
    assert_eq!(fallbacks, 2);
    Ok(())
}

#[test]
fn local_login_works_while_the_provider_is_down_and_raises_a_fallback_event() -> TestResult {
    let dir = TempDir::new("oidc-down")?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let (ca, _, _) = localhost_cert(&dir.0, "idp")?;
    let oidc = oidc_config(&dir, &format!("https://localhost:{port}"), ca)?;
    local_logins_raise_fallback_events(&dir, oidc)
}

#[test]
fn a_provider_answering_discovery_with_404_counts_as_down() -> TestResult {
    let dir = TempDir::new("oidc-404")?;
    let idp = FakeIdp::start(&dir.0)?;
    let issuer = format!("{}/missing", idp.issuer);
    let oidc = oidc_config(&dir, &issuer, idp.ca.clone())?;
    local_logins_raise_fallback_events(&dir, oidc)
}
