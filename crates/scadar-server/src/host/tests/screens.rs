//! Operator screen routes against a real host: shell, session, alarm list, sign-out.

use super::api::{eventually, login, start, token_of};
use super::client::request;
use super::support::{TempDir, TestResult, stored_chain};

#[test]
fn screens_list_the_raised_alarm_and_sign_out_revokes() -> TestResult {
    let dir = TempDir::new("screens")?;
    let (host, addr) = start(&dir)?;
    let shell = request(addr, "GET", "/", None, None)?;
    assert_eq!(shell.status, 200);
    assert!(shell.body.contains("/ui/app.js"));
    let methods = request(addr, "GET", "/api/auth/methods", None, None)?;
    assert_eq!(methods.body, r#"{"password":true,"oidc":false}"#);

    let token = token_of(&login(addr, "op", "op-pass-1")?)?;
    let session = request(addr, "GET", "/api/session", Some(&token), None)?;
    let json: serde_json::Value = serde_json::from_str(&session.body)?;
    assert_eq!(json.get("node"), Some(&serde_json::json!("node-a")));
    assert_eq!(json.get("role"), Some(&serde_json::json!("operator")));

    let alarm = eventually("FLOW alarm listed", || {
        let reply = request(addr, "GET", "/api/alarms", Some(&token), None)?;
        let json: serde_json::Value = serde_json::from_str(&reply.body)?;
        Ok(json
            .pointer("/alarms/0")
            .filter(|a| a.get("tag") == Some(&serde_json::json!("FLOW")))
            .cloned())
    })?;
    assert_eq!(alarm.get("state"), Some(&serde_json::json!("unack_active")));
    assert_eq!(alarm.get("priority"), Some(&serde_json::json!("high")));
    assert!(alarm.get("since_ms").is_some_and(serde_json::Value::is_i64));

    let out = request(addr, "POST", "/api/logout", Some(&token), Some("{}"))?;
    assert_eq!(out.status, 200);
    let after = request(addr, "GET", "/api/session", Some(&token), None)?;
    assert_eq!(after.status, 401);
    assert!(host.shutdown().clean());
    let chain = stored_chain(&dir.db())?;
    assert!(
        chain
            .iter()
            .any(|r| r.event_type == "auth.logout" && r.payload.contains("\"actor\":\"op\"")),
        "no auth.logout record naming the user"
    );
    Ok(())
}
