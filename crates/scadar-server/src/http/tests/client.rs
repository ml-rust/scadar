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

#[test]
fn masked_client_frames_parse_on_the_server_side() -> TestResult {
    use crate::http::ws::{ClientFrame, OP_PING, parse_frame};
    use crate::http::ws_client::encode_masked_frame;
    let payload = vec![7_u8; 100];
    let frame = encode_masked_frame(OP_PING, &payload, [1, 2, 3, 4]);
    assert_eq!(frame.get(1).map(|b| b & 0x80), Some(0x80), "mask bit set");
    let parsed = parse_frame(&frame)?;
    let Some((ClientFrame::Ping(echo), used)) = parsed else {
        return Err("expected a ping".into());
    };
    assert_eq!(used, frame.len());
    assert_eq!(echo, payload);
    Ok(())
}

#[test]
fn server_frames_parse_and_masked_server_frames_are_refused() -> TestResult {
    use crate::http::ws::{OP_BINARY, encode_frame};
    use crate::http::ws_client::{encode_masked_frame, parse_server_frame};
    let long = vec![9_u8; 300];
    let frame = encode_frame(OP_BINARY, &long);
    assert_eq!(
        parse_server_frame(frame.get(..3).unwrap_or_default())?,
        None
    );
    let (op, body, used) = parse_server_frame(&frame)?.ok_or("incomplete")?;
    assert_eq!((op, body, used), (OP_BINARY, long, frame.len()));
    let masked = encode_masked_frame(OP_BINARY, b"x", [0; 4]);
    assert!(matches!(
        parse_server_frame(&masked),
        Err(ClientError::Protocol(_))
    ));
    Ok(())
}

#[test]
fn requests_with_line_breaks_are_refused() {
    use std::time::Duration;

    use crate::http::client::{ClientRequest, send_request};
    let mut req = ClientRequest::get("/a b");
    assert!(matches!(
        send_request("127.0.0.1:1", &req, Duration::from_millis(10), 64),
        Err(ClientError::InvalidRequest(_))
    ));
    req.path = "/ok";
    req.bearer = Some("tok\r\nX: y");
    assert!(matches!(
        send_request("127.0.0.1:1", &req, Duration::from_millis(10), 64),
        Err(ClientError::InvalidRequest(_))
    ));
}
