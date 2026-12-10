use super::mock::{AUDITOR_TOKEN, MockBackend, OPERATOR_TOKEN, TestResult, parse, render};
use crate::http::assets::ASSETS;
use crate::http::response::Response;
use crate::http::routes::handle;

const CSP: &str = "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n";

fn call(backend: &MockBackend, raw: &str) -> Result<Response, Box<dyn std::error::Error>> {
    let mut req = parse(raw)?;
    Ok(handle(backend, &mut req, "127.0.0.1"))
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\n{extra}\r\n")
}

fn cookie(token: &str) -> String {
    format!("Cookie: scadar_session={token}\r\n")
}

#[test]
fn shell_and_assets_carry_csp_and_types() -> TestResult {
    let backend = MockBackend::new();
    let cases = [
        ("/", "text/html; charset=utf-8"),
        ("/ui/app.css", "text/css; charset=utf-8"),
        ("/ui/mimic.css", "text/css; charset=utf-8"),
        ("/ui/app.js", "text/javascript; charset=utf-8"),
        ("/ui/alarms.js", "text/javascript; charset=utf-8"),
        ("/ui/values.js", "text/javascript; charset=utf-8"),
        ("/ui/live.js", "text/javascript; charset=utf-8"),
    ];
    for (path, content_type) in cases {
        let resp = call(&backend, &get(path, ""))?;
        assert_eq!(resp.status(), 200, "{path}");
        let text = render(&resp)?;
        assert!(
            text.contains(&format!("Content-Type: {content_type}\r\n")),
            "{path}"
        );
        assert!(text.contains(CSP), "{path}");
        assert!(text.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(text.contains("Referrer-Policy: no-referrer\r\n"));
        assert!(text.contains("Cache-Control: no-cache\r\n"));
        assert!(resp.header("etag").is_some());
    }
    Ok(())
}

#[test]
fn every_asset_is_served() -> TestResult {
    let backend = MockBackend::new();
    for asset in ASSETS {
        let resp = call(&backend, &get(&format!("/ui/{}", asset.name), ""))?;
        assert_eq!(resp.status(), 200, "{}", asset.name);
        assert_eq!(resp.body(), asset.body.as_bytes());
    }
    Ok(())
}

#[test]
fn matching_etag_answers_304() -> TestResult {
    let backend = MockBackend::new();
    let first = call(&backend, &get("/ui/app.js", ""))?;
    let etag = first.header("etag").ok_or("no etag")?.to_owned();
    let again = call(
        &backend,
        &get("/ui/app.js", &format!("If-None-Match: {etag}\r\n")),
    )?;
    assert_eq!(again.status(), 304);
    assert!(again.body().is_empty());
    let stale = call(&backend, &get("/ui/app.js", "If-None-Match: \"0\"\r\n"))?;
    assert_eq!(stale.status(), 200);
    Ok(())
}

#[test]
fn unknown_ui_paths_are_404() -> TestResult {
    let backend = MockBackend::new();
    for path in [
        "/ui/",
        "/ui/nope.js",
        "/ui/../Cargo.toml",
        "/ui/web/app.js",
        "/index.html",
    ] {
        assert_eq!(call(&backend, &get(path, ""))?.status(), 404, "{path}");
    }
    assert_eq!(call(&backend, "POST / HTTP/1.1\r\n\r\n")?.status(), 405);
    Ok(())
}

/// No inline script bodies, inline styles, inline handlers, or HTML injection sinks.
#[test]
fn assets_have_no_inline_code() {
    for asset in ASSETS {
        let lower = asset.body.to_ascii_lowercase();
        assert!(!lower.contains("innerhtml"), "{}", asset.name);
        assert!(!lower.contains("outerhtml"), "{}", asset.name);
        assert!(!lower.contains("insertadjacenthtml"), "{}", asset.name);
        assert!(!lower.contains("document.write"), "{}", asset.name);
        if asset.name.ends_with(".html") {
            assert!(!lower.contains("style="), "{}", asset.name);
            assert!(!lower.contains("<style"), "{}", asset.name);
            assert!(!lower.contains("javascript:"), "{}", asset.name);
            for (i, _) in lower.match_indices("<script") {
                let rest = lower.get(i..).unwrap_or_default();
                assert!(
                    rest.starts_with("<script type=\"module\" src=\"/ui/"),
                    "{}",
                    asset.name
                );
                let close = rest.find('>').unwrap_or(rest.len());
                assert!(
                    rest.get(close..)
                        .unwrap_or_default()
                        .starts_with("></script>")
                );
            }
            for word in lower.split(|c: char| c.is_whitespace() || c == '<') {
                let handler = word.starts_with("on")
                    && word.split_once('=').is_some_and(|(name, _)| {
                        name.len() > 2 && name.bytes().all(|b| b.is_ascii_lowercase())
                    });
                assert!(!handler, "{}: {word}", asset.name);
            }
        }
    }
}

#[test]
fn auth_methods_reflect_oidc_without_a_session() -> TestResult {
    let mut backend = MockBackend::new();
    let off = call(&backend, &get("/api/auth/methods", ""))?;
    assert_eq!(off.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(off.body())?;
    assert_eq!(body, serde_json::json!({ "password": true, "oidc": false }));
    backend.oidc = true;
    let on = call(&backend, &get("/api/auth/methods", ""))?;
    let body: serde_json::Value = serde_json::from_slice(on.body())?;
    assert_eq!(body, serde_json::json!({ "password": true, "oidc": true }));
    assert!(render(&on)?.contains("Cache-Control: no-store\r\n"));
    Ok(())
}

#[test]
fn session_reports_user_role_and_actions() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/api/session", ""))?.status(), 401);
    let op = call(&backend, &get("/api/session", &cookie(OPERATOR_TOKEN)))?;
    let body: serde_json::Value = serde_json::from_slice(op.body())?;
    assert_eq!(body.get("user"), Some(&serde_json::json!("op")));
    assert_eq!(body.get("role"), Some(&serde_json::json!("operator")));
    assert_eq!(body.get("node"), Some(&serde_json::json!("node-a")));
    assert_eq!(body.get("can_ack"), Some(&serde_json::json!(true)));
    let aud = call(&backend, &get("/api/session", &cookie(AUDITOR_TOKEN)))?;
    let body: serde_json::Value = serde_json::from_slice(aud.body())?;
    assert_eq!(body.get("can_ack"), Some(&serde_json::json!(false)));
    Ok(())
}

#[test]
fn alarms_need_a_session() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/api/alarms", ""))?.status(), 401);
    let ok = call(&backend, &get("/api/alarms", &cookie(OPERATOR_TOKEN)))?;
    assert_eq!(ok.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(ok.body())?;
    assert_eq!(body, serde_json::json!({ "alarms": [], "rev": 0 }));
    Ok(())
}

#[test]
fn tags_list_catalog_metadata_for_telemetry_viewers() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/api/tags", ""))?.status(), 401);
    let ok = call(&backend, &get("/api/tags", &cookie(AUDITOR_TOKEN)))?;
    assert_eq!(ok.status(), 200);
    assert!(render(&ok)?.contains("Cache-Control: no-store\r\n"));
    let body: serde_json::Value = serde_json::from_slice(ok.body())?;
    assert_eq!(
        body,
        serde_json::json!({ "tags": [
            { "id": 1, "name": "FLOW", "unit": "m3/h", "data_type": "float" },
            { "id": 2, "name": "PUMP.RUN", "data_type": "bool" },
        ] })
    );
    let post = "POST /api/tags HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(call(&backend, post)?.status(), 405);
    Ok(())
}

#[test]
fn logout_revokes_the_session_and_clears_the_cookie() -> TestResult {
    let backend = MockBackend::new();
    let raw = |ct: &str| {
        format!(
            "POST /api/logout HTTP/1.1\r\n{}{ct}Content-Length: 2\r\n\r\n{{}}",
            cookie(OPERATOR_TOKEN)
        )
    };
    let form = call(
        &backend,
        &raw("Content-Type: application/x-www-form-urlencoded\r\n"),
    )?;
    assert_eq!(form.status(), 415);
    assert_eq!(
        call(&backend, &get("/api/session", &cookie(OPERATOR_TOKEN)))?.status(),
        200
    );
    let out = call(&backend, &raw("Content-Type: application/json\r\n"))?;
    assert_eq!(out.status(), 200);
    let cleared = out.header("set-cookie").ok_or("no cookie")?;
    assert!(cleared.starts_with("scadar_session=;"));
    assert!(cleared.contains("Max-Age=0"));
    assert_eq!(
        call(&backend, &get("/api/session", &cookie(OPERATOR_TOKEN)))?.status(),
        401
    );
    assert_eq!(call(&backend, &get("/api/logout", ""))?.status(), 405);
    Ok(())
}
