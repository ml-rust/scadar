use super::mock::{TestResult, parse};
use crate::http::error::ApiError;
use crate::http::request::{MAX_HEADERS, read_request};
use crate::http::server::HttpLimits;

#[test]
fn parses_line_headers_query_and_body() -> TestResult {
    let req =
        parse("POST /api/x?from=3&limit=9 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi")?;
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/api/x");
    assert_eq!(req.query_param("from"), Some("3"));
    assert_eq!(req.query_param("limit"), Some("9"));
    assert_eq!(req.header("host"), Some("a"));
    assert_eq!(req.body, b"hi");
    Ok(())
}

#[test]
fn malformed_requests_are_400() {
    for raw in [
        "GET\r\n\r\n",
        "GET noslash HTTP/1.1\r\n\r\n",
        "GET / HTTP/2\r\n\r\n",
        "GET / HTTP/1.1 extra\r\n\r\n",
        "GET / HTTP/1.1\r\nno-colon\r\n\r\n",
        "GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n",
        "GET / HTTP/1.1\r\nContent-Length: x\r\n\r\n",
        "GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
        "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a",
    ] {
        assert!(
            matches!(parse(raw), Err(ApiError::BadRequest(_))),
            "{raw:?} should be 400"
        );
    }
}

#[test]
fn oversized_body_is_413() {
    let raw = "POST / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n";
    let err = parse(raw).err();
    assert_eq!(err, Some(ApiError::PayloadTooLarge { limit: 65_536 }));
    assert_eq!(err.map(|e| e.status().0), Some(413));
}

#[test]
fn oversized_head_is_431() {
    let limits = HttpLimits {
        max_header_bytes: 256,
        ..HttpLimits::default()
    };
    let long = format!("GET / HTTP/1.1\r\nX-Long: {}\r\n\r\n", "a".repeat(300));
    let err = read_request(&mut long.as_bytes(), &limits).err();
    assert_eq!(err, Some(ApiError::HeaderTooLarge { limit: 256 }));
    assert_eq!(err.map(|e| e.status().0), Some(431));

    let many = format!(
        "GET / HTTP/1.1\r\n{}\r\n",
        "A: b\r\n".repeat(MAX_HEADERS + 1)
    );
    assert!(matches!(parse(&many), Err(ApiError::HeaderTooLarge { .. })));
}

#[test]
fn closed_or_short_body_is_io() {
    assert!(matches!(parse(""), Err(ApiError::Io(_))));
    assert!(matches!(
        parse("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab"),
        Err(ApiError::Io(_))
    ));
}
