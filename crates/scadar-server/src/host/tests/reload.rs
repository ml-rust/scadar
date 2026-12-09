//! Configuration reload over the HTTP API on a running host: stage, two-person approval,
//! apply with a driver restart, rollback, and the audit trail of every step.

use std::error::Error;
use std::fs;
use std::net::SocketAddr;

use scadar_core::Role;

use super::client::{Reply, request, request_typed};
use super::support::{TempDir, TestResult, loaded, options, stored_chain};
use crate::config::sha256_hex;
use crate::host::{Host, add_user};

const YAML: &str = "application/yaml";

fn login(addr: SocketAddr, user: &str) -> Result<String, Box<dyn Error>> {
    let body = serde_json::json!({ "user": user, "password": "pass-word-1" }).to_string();
    let reply = request(addr, "POST", "/api/login", None, Some(&body))?;
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    Ok(json
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token")?
        .to_owned())
}

fn stage(addr: SocketAddr, token: &str, yaml: &str) -> Result<Reply, Box<dyn Error>> {
    request_typed(
        addr,
        "POST",
        "/api/config/stage",
        Some(token),
        Some(yaml),
        YAML,
    )
}

fn post(addr: SocketAddr, token: &str, path: &str) -> Result<Reply, Box<dyn Error>> {
    request(addr, "POST", path, Some(token), Some("{}"))
}

fn field(reply: &Reply, key: &str) -> Result<serde_json::Value, Box<dyn Error>> {
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    Ok(json
        .get(key)
        .cloned()
        .ok_or(format!("no '{key}' in {}", reply.body))?)
}

#[test]
fn staged_change_needs_a_second_engineer_then_applies_and_rolls_back() -> TestResult {
    let dir = TempDir::new("reload")?;
    let loaded = loaded(&dir, 1_000)?;
    for (user, role) in [
        ("eng-a", Role::Engineer),
        ("eng-b", Role::Engineer),
        ("op", Role::Operator),
        ("aud", Role::Auditor),
    ] {
        add_user(&loaded, Some(dir.0.as_path()), user, role, "pass-word-1")?;
    }
    let original = fs::read_to_string(dir.0.join("scadar.yaml"))?;
    let mut opts = options(&dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::build(loaded, opts)?;
    let addr = host.http_addr().ok_or("http not served")?;
    assert_eq!(host.health().config.sha, sha256_hex(original.as_bytes()));
    let (a, b, op) = (
        login(addr, "eng-a")?,
        login(addr, "eng-b")?,
        login(addr, "op")?,
    );

    assert_eq!(stage(addr, &op, &original)?.status, 403);
    let wrong_type = request(addr, "POST", "/api/config/stage", Some(&a), Some(&original))?;
    assert_eq!(wrong_type.status, 415);
    let rebind = original.replace("127.0.0.1:8080", "127.0.0.1:9090");
    let refused = stage(addr, &a, &rebind)?;
    assert_eq!(refused.status, 409);
    assert!(
        refused.body.contains("requires restart"),
        "{}",
        refused.body
    );

    let changed = original
        .replace("lo: 1.0", "lo: 2.0")
        .replace("poll_ms: 50", "poll_ms: 60");
    let staged = stage(addr, &a, &changed)?;
    assert_eq!(staged.status, 200, "{}", staged.body);
    assert_eq!(field(&staged, "sensitive")?, true);
    assert_eq!(field(&staged, "sha")?, sha256_hex(changed.as_bytes()));
    let id = field(&staged, "id")?.as_u64().ok_or("id not a number")?;

    let early = post(addr, &a, &format!("/api/config/apply/{id}"))?;
    assert_eq!(early.status, 409);
    assert!(early.body.contains("second engineer"), "{}", early.body);
    assert_eq!(
        post(addr, &a, &format!("/api/config/approve/{id}"))?.status,
        403
    );
    assert_eq!(
        post(addr, &b, &format!("/api/config/approve/{id}"))?.status,
        200
    );
    let applied = post(addr, &a, &format!("/api/config/apply/{id}"))?;
    assert_eq!(applied.status, 200, "{}", applied.body);
    let summary = field(&applied, "summary")?;
    assert_eq!(summary.get("alarms_kept"), Some(&serde_json::json!(1)));
    let health = host.health();
    assert_eq!(health.config.sha, sha256_hex(changed.as_bytes()));
    assert_eq!(health.config.reloads, 1);
    assert!(health.config.last_reload_ms.is_some());
    assert_eq!(health.drivers.len(), 1);
    let window = serde_json::json!({ "from": 0, "to": "2100-01-01T00:00:00Z" }).to_string();
    let aud = login(addr, "aud")?;
    let bundle = request(
        addr,
        "POST",
        "/api/incident/export",
        Some(&aud),
        Some(&window),
    )?;
    assert_eq!(bundle.status, 200, "{}", bundle.body);
    assert!(
        bundle.body.contains(&sha256_hex(changed.as_bytes())),
        "incident bundle reports the applied configuration"
    );

    let again = post(addr, &a, &format!("/api/config/apply/{id}"))?;
    assert_eq!(again.status, 409);
    let back = post(addr, &b, "/api/config/rollback")?;
    assert_eq!(back.status, 200, "{}", back.body);
    assert_eq!(host.health().config.sha, sha256_hex(original.as_bytes()));

    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let types: Vec<String> = stored_chain(&dir.db())?
        .into_iter()
        .map(|r| r.event_type)
        .filter(|t| t.starts_with("config."))
        .collect();
    assert_eq!(
        types,
        vec![
            "config.refuse",
            "config.refuse",
            "config.stage",
            "config.refuse",
            "config.refuse",
            "config.approve",
            "config.apply",
            "config.refuse",
            "config.rollback",
        ]
    );
    Ok(())
}
