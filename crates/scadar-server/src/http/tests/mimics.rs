use super::mock::{
    AUDITOR_TOKEN, MIMIC_SVG, MockBackend, OPERATOR_TOKEN, TestResult, parse, render,
};
use crate::http::assets::find;
use crate::http::response::Response;
use crate::http::routes::handle;

fn call(backend: &MockBackend, raw: &str) -> Result<Response, Box<dyn std::error::Error>> {
    let mut req = parse(raw)?;
    Ok(handle(backend, &mut req, "127.0.0.1"))
}

fn get(path: &str, token: Option<&str>) -> String {
    let cookie = token
        .map(|t| format!("Cookie: scadar_session={t}\r\n"))
        .unwrap_or_default();
    format!("GET {path} HTTP/1.1\r\n{cookie}\r\n")
}

#[test]
fn mimic_list_and_svg_need_a_session() -> TestResult {
    let backend = MockBackend::new();
    assert_eq!(call(&backend, &get("/api/mimics", None))?.status(), 401);
    assert_eq!(
        call(&backend, &get("/api/mimics/plant", None))?.status(),
        401
    );
    let list = call(&backend, &get("/api/mimics", Some(AUDITOR_TOKEN)))?;
    assert_eq!(list.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(list.body())?;
    assert_eq!(
        body,
        serde_json::json!({ "mimics": [{ "id": "plant", "title": "Plant" }] })
    );
    let post = "POST /api/mimics HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(call(&backend, post)?.status(), 405);
    Ok(())
}

#[test]
fn mimic_svg_is_served_under_a_locked_down_policy() -> TestResult {
    let backend = MockBackend::new();
    let resp = call(&backend, &get("/api/mimics/plant", Some(OPERATOR_TOKEN)))?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.body(), MIMIC_SVG.as_bytes());
    let text = render(&resp)?;
    assert!(text.contains("Content-Type: image/svg+xml\r\n"));
    assert!(text.contains("Content-Security-Policy: default-src 'none'; style-src 'self'\r\n"));
    assert_eq!(text.matches("Content-Security-Policy:").count(), 1);
    assert!(text.contains("X-Content-Type-Options: nosniff\r\n"));
    assert!(text.contains("Cache-Control: no-store\r\n"));
    Ok(())
}

#[test]
fn unknown_mimic_is_404() -> TestResult {
    let backend = MockBackend::new();
    for path in [
        "/api/mimics/nope",
        "/api/mimics/",
        "/api/mimics/plant/x",
        "/api/mimics/../tags",
    ] {
        let resp = call(&backend, &get(path, Some(OPERATOR_TOKEN)))?;
        assert_eq!(resp.status(), 404, "{path}");
    }
    Ok(())
}

/// The Graphics screen parses SVG as XML and imports nodes; it never parses HTML.
#[test]
fn graphics_script_imports_parsed_svg() -> TestResult {
    let js = find("mimic.js").ok_or("mimic.js not embedded")?.body;
    assert!(js.contains("'image/svg+xml'"));
    assert!(js.contains("importNode"));
    assert!(!js.contains("text/html"));
    assert!(js.contains("attachShadow"));
    assert!(js.contains("/ui/mimic.css"));
    Ok(())
}
