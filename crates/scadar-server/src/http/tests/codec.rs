use scadar_core::CoreError;
use scadar_hmi::decode_batch;

use super::mock::{MockBackend, OPERATOR_TOKEN, TestResult, parse, sample};
use crate::engine::EngineError;
use crate::http::base64;
use crate::http::error::ApiError;
use crate::http::server::ClientGate;
use crate::http::ws::{
    CLOSE_PROTOCOL, ClientFrame, MAX_CLIENT_PAYLOAD, OP_BINARY, OP_CLOSE, OP_PING, OP_TEXT,
    WsError, accept_key, close_frame, delta_payload, encode_frame, parse_frame, prepare,
};

/// Masked client frame as a browser sends it.
pub(super) fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37_u8, 0xfa, 0x21, 0x3d];
    let mut out = vec![0x80 | opcode];
    match u16::try_from(payload.len()) {
        Ok(len) if len <= 125 => out.push(0x80 | u8::try_from(len).unwrap_or(125)),
        Ok(len) => {
            out.push(0x80 | 126);
            out.extend_from_slice(&len.to_be_bytes());
        }
        Err(_) => {
            out.push(0x80 | 127);
            out.extend_from_slice(&u64::try_from(payload.len()).unwrap_or(0).to_be_bytes());
        }
    }
    out.extend_from_slice(&mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, k)| b ^ k));
    out
}

#[test]
fn base64_rfc4648_vectors() {
    let vectors = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (input, expected) in vectors {
        assert_eq!(base64::encode(input.as_bytes()), expected);
    }
}

#[test]
fn accept_key_matches_rfc6455_sample() {
    assert_eq!(
        accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn server_frames_use_minimal_length_encoding() {
    assert_eq!(encode_frame(OP_BINARY, &[1, 2]), vec![0x82, 2, 1, 2]);
    let mid = encode_frame(OP_BINARY, &[0; 126]);
    assert_eq!(mid.get(..4), Some(&[0x82_u8, 126, 0, 126][..]));
    let big = encode_frame(OP_BINARY, &[0; 70_000]);
    assert_eq!(big.get(1), Some(&127));
    assert_eq!(big.len(), 70_010);
    assert_eq!(close_frame(1000), vec![0x88, 2, 0x03, 0xe8]);
}

#[test]
fn parses_masked_client_frames() -> TestResult {
    let ping = client_frame(OP_PING, b"hey");
    assert_eq!(
        parse_frame(&ping)?,
        Some((ClientFrame::Ping(b"hey".to_vec()), ping.len()))
    );
    let close = client_frame(OP_CLOSE, &1001_u16.to_be_bytes());
    assert_eq!(
        parse_frame(&close)?,
        Some((ClientFrame::Close(Some(1001)), close.len()))
    );
    let text = client_frame(OP_TEXT, &[b'a'; 300]);
    assert_eq!(
        parse_frame(&text)?,
        Some((ClientFrame::Ignored, text.len()))
    );
    assert_eq!(parse_frame(text.get(..5).unwrap_or_default())?, None);
    assert_eq!(parse_frame(&[])?, None);
    Ok(())
}

#[test]
fn rejects_bad_client_frames() {
    let unmasked = encode_frame(OP_TEXT, b"x");
    assert_eq!(parse_frame(&unmasked), Err(WsError::Unmasked));
    let too_big = client_frame(OP_TEXT, &vec![0; MAX_CLIENT_PAYLOAD + 1]);
    assert_eq!(parse_frame(&too_big), Err(WsError::TooLarge));
    let long_ping = client_frame(OP_PING, &[0; 126]);
    assert_eq!(parse_frame(&long_ping), Err(WsError::BadControl));
    let short_close = client_frame(OP_CLOSE, &[3]);
    assert_eq!(parse_frame(&short_close), Err(WsError::BadControl));
    let mut rsv = client_frame(OP_TEXT, b"x");
    if let Some(b0) = rsv.first_mut() {
        *b0 |= 0x40;
    }
    assert_eq!(parse_frame(&rsv), Err(WsError::Reserved));
    assert_eq!(parse_frame(&client_frame(0x3, b"")), Err(WsError::Reserved));
    assert_eq!(close_frame(CLOSE_PROTOCOL), vec![0x88, 2, 0x03, 0xea]);
}

#[test]
fn delta_payload_uses_13_byte_codec_and_skips_nan() -> TestResult {
    let payload = delta_payload(&[sample(3, 2.5), sample(4, f64::NAN), sample(5, -1.0)]);
    assert_eq!(payload.len(), 26);
    let decoded = decode_batch(&payload)?;
    assert_eq!(
        decoded.iter().map(|d| d.tag_id).collect::<Vec<_>>(),
        vec![3, 5]
    );
    Ok(())
}

fn upgrade(extra: &str) -> String {
    format!(
        "GET /ws?token={OPERATOR_TOKEN} HTTP/1.1\r\nHost: plant:8080\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{extra}\r\n"
    )
}

#[test]
fn upgrade_checks_handshake_auth_origin_and_capacity() -> TestResult {
    let mut backend = MockBackend::new();
    backend.max_subscribers = 1;
    let (accept, _feed) = prepare(&backend, &parse(&upgrade("Origin: http://plant:8080\r\n"))?)?;
    assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(backend.subscribers(), 1);
    let full = prepare(&backend, &parse(&upgrade(""))?).err();
    assert!(matches!(full, Some(ApiError::Unavailable(_))));

    let cross = prepare(&backend, &parse(&upgrade("Origin: http://evil\r\n"))?).err();
    assert!(matches!(cross, Some(ApiError::Forbidden(_))));
    let no_token = upgrade("").replace(&format!("?token={OPERATOR_TOKEN}"), "");
    assert_eq!(
        prepare(&backend, &parse(&no_token)?).err(),
        Some(ApiError::Unauthorized)
    );
    let old = upgrade("").replace("Version: 13", "Version: 8");
    assert!(matches!(
        prepare(&backend, &parse(&old)?),
        Err(ApiError::BadRequest(_))
    ));
    let plain = upgrade("").replace("Upgrade: websocket\r\n", "");
    assert!(matches!(
        prepare(&backend, &parse(&plain)?),
        Err(ApiError::BadRequest(_))
    ));
    Ok(())
}

#[test]
fn client_gate_admits_up_to_max() {
    let gate = ClientGate::new(2);
    let a = gate.try_acquire();
    let b = gate.try_acquire();
    assert!(a.is_some() && b.is_some());
    assert!(gate.try_acquire().is_none());
    drop(a);
    assert!(gate.try_acquire().is_some());
}

#[test]
fn engine_errors_map_to_status() {
    let cases = [
        (EngineError::ShadowMode, 409),
        (EngineError::NotWritable { tag_id: 1 }, 400),
        (
            EngineError::Core(CoreError::PermissionDenied {
                actor: "op".into(),
                role: "viewer",
                permission: "operate_control",
            }),
            403,
        ),
    ];
    for (err, status) in cases {
        assert_eq!(ApiError::from(&err).status().0, status);
    }
}
