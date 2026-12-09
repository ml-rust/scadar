//! Response framing of the peer poll client.

use super::mock::TestResult;
use crate::http::client::{ClientError, parse};

#[test]
fn parses_status_headers_and_body() -> TestResult {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Scadar-Ha-Mac: AB\r\n\r\n{}";
    let resp = parse(raw)?;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("x-scadar-ha-mac"), Some("AB"));
    assert_eq!(resp.header("X-SCADAR-HA-MAC"), Some("AB"));
    assert_eq!(resp.body, b"{}");
    Ok(())
}

#[test]
fn refuses_malformed_responses() {
    let cases: [&[u8]; 5] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
        b"SMTP 200 OK\r\n\r\n",
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
    ];
    for raw in cases {
        assert!(
            matches!(parse(raw), Err(ClientError::Malformed(_))),
            "{}",
            String::from_utf8_lossy(raw)
        );
    }
}
