use scadar_core::TagValue;

use super::mock::{AUDITOR_TOKEN, MockBackend, OPERATOR_TOKEN, TestResult, parse, render};
use crate::http::response::Response;
use crate::http::routes::handle;
use crate::http::state::ControlVerb;

fn call(backend: &MockBackend, raw: &str) -> Result<Response, Box<dyn std::error::Error>> {
    let mut req = parse(raw)?;
    Ok(handle(backend, &mut req, "127.0.0.1"))
}

fn post(path: &str, token: Option<&str>, body: &str) -> String {
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn get(path: &str, token: Option<&str>) -> String {
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    format!("GET {path} HTTP/1.1\r\n{auth}\r\n")
}

#[test]
fn health_ready_and_metrics() -> TestResult {
    let mut backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/healthz", None))?.status(), 200);
    assert_eq!(call(&backend, &get("/readyz", None))?.status(), 200);
    backend.ready = false;
    assert_eq!(call(&backend, &get("/readyz", None))?.status(), 503);
    let metrics = render(&call(&backend, &get("/metrics", None))?)?;
    assert!(metrics.contains("text/plain; version=0.0.4"));
    assert!(metrics.ends_with("scadar_up 1\n"));
    Ok(())
}

#[test]
fn routing_404_405_and_security_headers() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/nope", None))?.status(), 404);
    assert_eq!(call(&backend, &get("/api/login", None))?.status(), 405);
    assert_eq!(
        call(&backend, "DELETE /healthz HTTP/1.1\r\n\r\n")?.status(),
        405
    );
    let text = render(&call(&backend, &get("/api/cvt", None))?)?;
    assert!(text.contains("Content-Security-Policy: default-src 'self'; script-src 'self';"));
    assert!(text.contains("X-Content-Type-Options: nosniff\r\n"));
    assert!(text.contains("Referrer-Policy: no-referrer\r\n"));
    assert!(text.contains("Cache-Control: no-store\r\n"));
    assert!(text.contains("Connection: close\r\n"));
    let health = render(&call(&backend, &get("/healthz", None))?)?;
    assert!(!health.contains("Cache-Control"));
    Ok(())
}

#[test]
fn api_requires_auth() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/api/cvt", None))?.status(), 401);
    assert_eq!(
        call(&backend, &get("/api/cvt", Some("unknown")))?.status(),
        401
    );
    assert_eq!(
        call(&backend, &get("/api/cvt", Some("bad token!")))?.status(),
        401
    );
    assert_eq!(
        call(&backend, &post("/api/control", None, "{}"))?.status(),
        401
    );
    assert_eq!(call(&backend, &get("/api/audit", None))?.status(), 401);
    let ok = call(&backend, &get("/api/cvt", Some(OPERATOR_TOKEN)))?;
    assert_eq!(ok.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(ok.body())?;
    assert_eq!(
        body.pointer("/samples/0/tag_id"),
        Some(&serde_json::json!(1))
    );
    Ok(())
}

#[test]
fn login_without_code_answers_mfa_required_then_code_logs_in() -> TestResult {
    let backend = MockBackend::new();
    let prompt = call(
        &backend,
        &post("/api/login", None, r#"{"user":"eng","password":"pw"}"#),
    )?;
    assert_eq!(prompt.status(), 401);
    let body: serde_json::Value = serde_json::from_slice(prompt.body())?;
    assert_eq!(
        body.get("error").and_then(|e| e.as_str()),
        Some("mfa_required")
    );
    let wrong = r#"{"user":"eng","password":"pw","code":"000000"}"#;
    let wrong = call(&backend, &post("/api/login", None, wrong))?;
    assert_eq!(wrong.status(), 401);
    let body: serde_json::Value = serde_json::from_slice(wrong.body())?;
    assert_ne!(
        body.get("error").and_then(|e| e.as_str()),
        Some("mfa_required")
    );
    let right = r#"{"user":"eng","password":"pw","code":"123456"}"#;
    assert_eq!(
        call(&backend, &post("/api/login", None, right))?.status(),
        200
    );
    Ok(())
}

#[test]
fn login_sets_cookie_and_cookie_authenticates() -> TestResult {
    let backend = MockBackend::new();
    let resp = call(
        &backend,
        &post("/api/login", None, r#"{"user":"op","password":"pw"}"#),
    )?;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(resp.body())?;
    assert_eq!(
        body.get("token").and_then(|t| t.as_str()),
        Some(OPERATOR_TOKEN)
    );
    let cookie = resp.header("set-cookie").unwrap_or_default();
    assert!(cookie.starts_with("scadar_session=tok-operator;"));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    assert!(!cookie.contains("Secure"), "clear-text cookie: {cookie}");

    let bad = call(
        &backend,
        &post("/api/login", None, r#"{"user":"op","password":"no"}"#),
    )?;
    assert_eq!(bad.status(), 401);
    let form = "POST /api/login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=b";
    assert_eq!(call(&backend, form)?.status(), 415);
    let extra = call(
        &backend,
        &post("/api/login", None, r#"{"user":"op","password":"pw","x":1}"#),
    )?;
    assert_eq!(extra.status(), 400);
    let long_user = format!(r#"{{"user":"{}","password":"pw"}}"#, "u".repeat(65));
    assert_eq!(
        call(&backend, &post("/api/login", None, &long_user))?.status(),
        400
    );
    let control_char = post("/api/login", None, r#"{"user":"op\u0007","password":"pw"}"#);
    assert_eq!(call(&backend, &control_char)?.status(), 400);

    let with_cookie = "GET /api/cvt HTTP/1.1\r\nCookie: a=b; scadar_session=tok-operator\r\n\r\n";
    assert_eq!(call(&backend, with_cookie)?.status(), 200);
    Ok(())
}

#[test]
fn control_forwards_request_and_maps_errors() -> TestResult {
    let backend = MockBackend::new();
    let body = r#"{"action":"operate","tag":"PUMP","command_id":"c1","value":3,"reason":"test"}"#;
    let resp = call(&backend, &post("/api/control", Some(OPERATOR_TOKEN), body))?;
    assert_eq!(resp.status(), 200);
    let reply: serde_json::Value = serde_json::from_slice(resp.body())?;
    assert_eq!(
        reply.get("correlation_id").and_then(|v| v.as_u64()),
        Some(42)
    );
    assert_eq!(reply.get("verb").and_then(|v| v.as_str()), Some("operate"));
    let last = backend.last_request.lock().ok().and_then(|g| g.clone());
    let last = last.ok_or("no request forwarded")?;
    assert_eq!(last.verb, ControlVerb::Operate);
    assert_eq!(last.value, Some(TagValue::Int(3)));
    assert_eq!(last.token.as_str(), OPERATOR_TOKEN);

    let ack = r#"{"action":"ack","tag":"PUMP"}"#;
    assert_eq!(
        call(&backend, &post("/api/control", Some(OPERATOR_TOKEN), ack))?.status(),
        200
    );

    let cases = [
        (r#"{"action":"operate","tag":"PUMP"}"#, 400),
        (r#"{"action":"launch","tag":"PUMP"}"#, 400),
        (
            r#"{"action":"shelve","tag":"PUMP","duration_ms":0,"reason":"r"}"#,
            400,
        ),
        (
            r#"{"action":"select","tag":"PUMP","command_id":"c","value":"x","reason":"r"}"#,
            400,
        ),
        (r#"{"action":"ack","tag":"LOCKED"}"#, 409),
        (r#"{"action":"ack","tag":"DENIED"}"#, 403),
        (r#"{"action":"ack","tag":"BUSY"}"#, 503),
    ];
    for (body, status) in cases {
        let resp = call(&backend, &post("/api/control", Some(OPERATOR_TOKEN), body))?;
        assert_eq!(resp.status(), status, "{body}");
    }
    Ok(())
}

#[test]
fn audit_checks_role_and_limits() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(
        call(&backend, &get("/api/audit", Some(OPERATOR_TOKEN)))?.status(),
        403
    );
    let resp = call(
        &backend,
        &get("/api/audit?from=5&limit=10", Some(AUDITOR_TOKEN)),
    )?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.body(), b"{\"from\":5,\"limit\":10}\n");
    let default = call(&backend, &get("/api/audit", Some(AUDITOR_TOKEN)))?;
    assert_eq!(default.body(), b"{\"from\":0,\"limit\":1000}\n");
    for query in ["limit=0", "limit=10001", "from=x"] {
        let path = format!("/api/audit?{query}");
        assert_eq!(
            call(&backend, &get(&path, Some(AUDITOR_TOKEN)))?.status(),
            400
        );
    }
    Ok(())
}

#[test]
fn ha_lease_is_signed_and_needs_a_hex_nonce() -> TestResult {
    let backend = MockBackend::new();
    let nonce = "0123456789abcdef0123456789abcdef";
    let resp = call(
        &backend,
        &get(&format!("/api/ha/lease?nonce={nonce}"), None),
    )?;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.header("X-Scadar-Ha-Mac"),
        Some("ab".repeat(32).as_str())
    );
    assert!(String::from_utf8(resp.body().to_vec())?.contains(nonce));
    for bad in [
        "",
        "?nonce=",
        "?nonce=0123",
        "?nonce=0123456789ABCDEF0123456789ABCDEF",
    ] {
        let resp = call(&backend, &get(&format!("/api/ha/lease{bad}"), None))?;
        assert_eq!(resp.status(), 400, "{bad}");
    }
    let post = post(&format!("/api/ha/lease?nonce={nonce}"), None, "{}");
    assert_eq!(call(&backend, &post)?.status(), 405);
    Ok(())
}

#[test]
fn history_routes_check_auth_and_parameters() -> TestResult {
    let backend = MockBackend::new();
    let raw = "/api/history/raw?tag=LEVEL&start=0&end=10";
    assert_eq!(call(&backend, &get(raw, None))?.status(), 401);
    // The mock has no historian, so a valid query reaches the backend default.
    assert_eq!(
        call(&backend, &get(raw, Some(OPERATOR_TOKEN)))?.status(),
        404
    );
    for bad in [
        "/api/history/raw?tag=LEVEL&start=10&end=10",
        "/api/history/raw?tag=LEVEL&start=0&end=10&limit=0",
        "/api/history/raw?tag=LEVEL&start=0&end=10&limit=100001",
        "/api/history/raw?start=0&end=10",
        "/api/history/agg?tag=LEVEL&start=0&end=10",
        "/api/history/agg?tag=LEVEL&start=0&end=10&step_ms=1&fn=median",
        "/api/history/agg?tag=LEVEL&start=0&end=10001&step_ms=1",
    ] {
        assert_eq!(
            call(&backend, &get(bad, Some(OPERATOR_TOKEN)))?.status(),
            400,
            "{bad}"
        );
    }
    assert_eq!(
        call(&backend, &get("/api/history/agg", Some(OPERATOR_TOKEN)))?.status(),
        400
    );
    assert_eq!(
        call(
            &backend,
            &post("/api/history/raw", Some(OPERATOR_TOKEN), "{}")
        )?
        .status(),
        405
    );
    Ok(())
}
