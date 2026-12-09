use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::codec::client_frame;
use super::e2e::{Running, connect, open_ws, read_all, read_frame};
use super::mock::{MockBackend, TestResult, sample};
use crate::http::error::ApiError;
use crate::http::server::{HttpLimits, HttpServer};
use crate::http::state::ApiBackend;
use crate::http::ws::{CLOSE_GOING_AWAY, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG};

fn fast_limits() -> HttpLimits {
    HttpLimits {
        io_timeout_ms: 250,
        request_timeout_ms: 300,
        ws_ping_ms: 100,
        ..HttpLimits::default()
    }
}

#[test]
fn limits_are_validated() {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backend: Arc<dyn ApiBackend> = Arc::new(MockBackend::new());
    let bad = [
        HttpLimits {
            request_timeout_ms: 100,
            io_timeout_ms: 200,
            ..HttpLimits::default()
        },
        HttpLimits {
            ws_ping_ms: 10,
            ..HttpLimits::default()
        },
    ];
    for limits in bad {
        let spawned = HttpServer::spawn(
            "127.0.0.1:0",
            limits,
            Arc::clone(&backend),
            Arc::clone(&stop),
        );
        assert!(matches!(spawned, Err(ApiError::InvalidLimits(_))));
    }
}

#[test]
fn trickled_request_gets_408() -> TestResult {
    let backend = Arc::new(MockBackend::new());
    let server = Running::start_with(&backend, fast_limits())?;
    let mut stream = connect(server.addr())?;
    let started = Instant::now();
    stream.write_all(b"GET /healthz HTTP/1.1\r\n")?;
    for byte in [b"X", b"-"] {
        thread::sleep(Duration::from_millis(100));
        stream.write_all(byte)?;
    }
    let reply = read_all(stream)?;
    assert!(reply.starts_with("HTTP/1.1 408 "), "{reply}");
    assert!(started.elapsed() < Duration::from_millis(1_500));
    server.finish()
}

#[test]
fn silent_websocket_client_is_closed() -> TestResult {
    let backend = Arc::new(MockBackend::new());
    let server = Running::start_with(&backend, fast_limits())?;
    let mut ws = open_ws(server.addr())?;
    let mut pings = 0_u32;
    for _ in 0..20 {
        let (opcode, payload) = read_frame(&mut ws)?;
        if opcode == OP_PING {
            pings = pings.saturating_add(1);
        } else if opcode == OP_CLOSE {
            assert_eq!(payload, CLOSE_GOING_AWAY.to_be_bytes().to_vec());
            assert!(pings >= 1);
            let mut rest = Vec::new();
            assert_eq!(ws.read_to_end(&mut rest)?, 0);
            return server.finish();
        }
    }
    Err("silent client was not closed".into())
}

#[test]
fn responsive_websocket_client_stays_open() -> TestResult {
    let backend = Arc::new(MockBackend::new());
    let server = Running::start_with(&backend, fast_limits())?;
    let mut ws = open_ws(server.addr())?;
    let started = Instant::now();
    let mut published = false;
    for _ in 0..200 {
        if !published && started.elapsed() >= Duration::from_millis(600) {
            assert_eq!(backend.publish(&[sample(8, 2.0)]), 1);
            published = true;
        }
        let (opcode, payload) = read_frame(&mut ws)?;
        match opcode {
            OP_PING => ws.write_all(&client_frame(OP_PONG, &payload))?,
            OP_BINARY if published => return server.finish(),
            OP_CLOSE => return Err("responsive client was closed".into()),
            _ => {}
        }
    }
    Err("delta not received".into())
}
