//! Operator screen routes against a real host: shell, session, alarm list, sign-out,
//! tag metadata, and alarm-change notices on the WebSocket feed.

use std::error::Error;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::api::{eventually, login, start, start_loaded, token_of};
use super::client::request;
use super::support::{TempDir, TestResult, loaded, stored_chain};
use crate::config::LoadedMimic;
use crate::http::{WsClient, WsMessage};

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

/// FLOW's alarm row and the list revision, from `GET /api/alarms`.
fn flow_alarm(
    addr: SocketAddr,
    token: &str,
) -> Result<(Option<serde_json::Value>, u64), Box<dyn Error>> {
    let reply = request(addr, "GET", "/api/alarms", Some(token), None)?;
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    let rev = json
        .get("rev")
        .and_then(serde_json::Value::as_u64)
        .ok_or("no rev")?;
    let row = json
        .get("alarms")
        .and_then(serde_json::Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|a| a.get("tag") == Some(&serde_json::json!("FLOW")))
        })
        .cloned();
    Ok((row, rev))
}

/// Next alarm notice revision on `ws`, skipping value frames; `None` on timeout.
fn next_notice(ws: &mut WsClient, until: Instant) -> Result<Option<u64>, Box<dyn Error>> {
    while Instant::now() < until {
        match ws.next_message(Duration::from_millis(500))? {
            Some(WsMessage::Text(text)) => {
                let json: serde_json::Value = serde_json::from_slice(&text)?;
                assert_eq!(json.get("type"), Some(&serde_json::json!("alarms")));
                return Ok(json.get("rev").and_then(serde_json::Value::as_u64));
            }
            Some(WsMessage::Close(code)) => return Err(format!("closed: {code:?}").into()),
            Some(WsMessage::Binary(_)) | None => {}
        }
    }
    Ok(None)
}

#[test]
fn ws_pushes_alarm_changes_and_tags_carry_units() -> TestResult {
    let dir = TempDir::new("screens-push")?;
    let (host, addr) = start(&dir)?;
    let token = token_of(&login(addr, "op", "op-pass-1")?)?;
    let tags = request(addr, "GET", "/api/tags", Some(&token), None)?;
    let json: serde_json::Value = serde_json::from_str(&tags.body)?;
    let flow = json
        .get("tags")
        .and_then(serde_json::Value::as_array)
        .and_then(|t| {
            t.iter()
                .find(|t| t.get("name") == Some(&serde_json::json!("FLOW")))
        })
        .ok_or("FLOW not listed")?;
    assert_eq!(flow.get("id"), Some(&serde_json::json!(2)));
    assert_eq!(flow.get("data_type"), Some(&serde_json::json!("float")));

    let authority = addr.to_string();
    let mut plain = WsClient::connect(&authority, "/ws", Some(&token), Duration::from_secs(5))?;
    let mut ws = WsClient::connect(
        &authority,
        "/ws?alarms=1",
        Some(&token),
        Duration::from_secs(5),
    )?;
    let until = Instant::now()
        .checked_add(Duration::from_secs(20))
        .ok_or("deadline")?;
    // Each notice prompts a fetch, as the screens do, until FLOW is raised.
    let mut rev = next_notice(&mut ws, until)?.ok_or("no first notice")?;
    let raised_rev = loop {
        let (row, now) = flow_alarm(addr, &token)?;
        if row.is_some_and(|r| r.get("state") == Some(&serde_json::json!("unack_active"))) {
            break now;
        }
        rev = next_notice(&mut ws, until)?.ok_or("no notice for the raised alarm")?;
    };
    assert!(rev >= 1, "a raised alarm moves the revision");

    let body = r#"{"action":"ack","tag":"FLOW"}"#;
    let ack = request(addr, "POST", "/api/control", Some(&token), Some(body))?;
    assert_eq!(ack.status, 200, "{}", ack.body);
    loop {
        let pushed = next_notice(&mut ws, until)?.ok_or("no notice after the ack")?;
        if pushed > raised_rev {
            break;
        }
    }
    let (row, _) = flow_alarm(addr, &token)?;
    assert_eq!(
        row.and_then(|r| r.get("state").cloned()),
        Some(serde_json::json!("ack_active"))
    );

    // A client that did not ask for notices only ever gets value frames.
    let quiet_until = Instant::now()
        .checked_add(Duration::from_secs(1))
        .ok_or("deadline")?;
    while Instant::now() < quiet_until {
        match plain.next_message(Duration::from_millis(200))? {
            Some(WsMessage::Text(_)) => return Err("notice sent without alarms=1".into()),
            Some(WsMessage::Close(code)) => return Err(format!("closed: {code:?}").into()),
            Some(WsMessage::Binary(_)) | None => {}
        }
    }
    ws.close();
    plain.close();
    assert!(host.shutdown().clean());
    Ok(())
}

#[test]
fn host_serves_configured_mimics() -> TestResult {
    let dir = TempDir::new("screens-mimic")?;
    let mut config = loaded(&dir, 1_000)?;
    let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><text data-tag="FLOW" data-bind="text">0</text></svg>"#;
    config.mimics.push(LoadedMimic {
        id: "plant".to_owned(),
        title: "Plant".to_owned(),
        svg: svg.to_owned(),
    });
    let (host, addr) = start_loaded(&dir, config)?;
    assert_eq!(request(addr, "GET", "/api/mimics", None, None)?.status, 401);
    let token = token_of(&login(addr, "op", "op-pass-1")?)?;
    let list = request(addr, "GET", "/api/mimics", Some(&token), None)?;
    assert_eq!(list.body, r#"{"mimics":[{"id":"plant","title":"Plant"}]}"#);
    let one = request(addr, "GET", "/api/mimics/plant", Some(&token), None)?;
    assert_eq!(one.status, 200);
    assert_eq!(one.body, svg);
    assert!(
        one.head
            .contains("Content-Security-Policy: default-src 'none'; style-src 'self'\r\n")
    );
    let missing = request(addr, "GET", "/api/mimics/other", Some(&token), None)?;
    assert_eq!(missing.status, 404);
    assert!(host.shutdown().clean());
    Ok(())
}
