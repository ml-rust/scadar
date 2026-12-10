use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use scadar_hmi::decode_batch;

use super::codec::client_frame;
use super::mock::{MockBackend, OPERATOR_TOKEN, TestResult, sample};
use crate::http::server::{HttpHandle, HttpLimits, HttpServer};
use crate::http::state::ApiBackend;
use crate::http::ws::{CLOSE_POLICY, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG};

pub(super) type Error = Box<dyn std::error::Error>;

pub(super) struct Running {
    handle: HttpHandle,
    stop: Arc<AtomicBool>,
}

impl Running {
    fn start(backend: &Arc<MockBackend>, max_clients: usize) -> Result<Self, Error> {
        let limits = HttpLimits {
            max_clients,
            io_timeout_ms: 2_000,
            ..HttpLimits::default()
        };
        Self::start_with(backend, limits)
    }

    pub(super) fn start_with(
        backend: &Arc<MockBackend>,
        limits: HttpLimits,
    ) -> Result<Self, Error> {
        let stop = Arc::new(AtomicBool::new(false));
        let shared: Arc<dyn ApiBackend> = backend.clone();
        let handle = HttpServer::spawn("127.0.0.1:0", limits, shared, Arc::clone(&stop))?;
        Ok(Self { handle, stop })
    }

    pub(super) fn addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    pub(super) fn finish(self) -> TestResult {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.join()?;
        Ok(())
    }
}

pub(super) fn connect(addr: SocketAddr) -> Result<TcpStream, Error> {
    let stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    Ok(stream)
}

pub(super) fn read_all(mut stream: TcpStream) -> Result<String, Error> {
    let mut out = String::new();
    stream.read_to_string(&mut out)?;
    Ok(out)
}

/// Read the response head byte by byte so no frame bytes are consumed.
pub(super) fn read_head<S: Read>(stream: &mut S) -> Result<String, Error> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.extend_from_slice(&byte);
        if head.len() > 4_096 {
            return Err("response head too long".into());
        }
    }
    Ok(String::from_utf8(head)?)
}

/// Read one unmasked server frame.
pub(super) fn read_frame<S: Read>(stream: &mut S) -> Result<(u8, Vec<u8>), Error> {
    let mut hdr = [0_u8; 2];
    stream.read_exact(&mut hdr)?;
    let [b0, b1] = hdr;
    let len = match b1 & 0x7f {
        126 => {
            let mut ext = [0_u8; 2];
            stream.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0_u8; 8];
            stream.read_exact(&mut ext)?;
            usize::try_from(u64::from_be_bytes(ext))?
        }
        n => usize::from(n),
    };
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload)?;
    Ok((b0 & 0x0f, payload))
}

pub(super) fn open_ws(addr: SocketAddr) -> Result<TcpStream, Error> {
    let mut stream = connect(addr)?;
    let req = format!(
        "GET /ws?token={OPERATOR_TOKEN} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let head = read_head(&mut stream)?;
    if !head.starts_with("HTTP/1.1 101 ")
        || !head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    {
        return Err(format!("unexpected upgrade reply: {head}").into());
    }
    let (opcode, snapshot) = read_frame(&mut stream)?;
    assert_eq!(opcode, OP_BINARY);
    assert_eq!(decode_batch(&snapshot)?.len(), 1);
    Ok(stream)
}

#[test]
fn loopback_healthz() -> TestResult {
    let backend = Arc::new(MockBackend::new());
    let server = Running::start(&backend, 4)?;
    let mut stream = connect(server.addr())?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")?;
    let reply = read_all(stream)?;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.contains("\"live\":true"));
    server.finish()
}

#[test]
fn loopback_websocket_delta_ping_and_close() -> TestResult {
    let backend = Arc::new(MockBackend::new());
    let server = Running::start(&backend, 4)?;
    let mut ws = open_ws(server.addr())?;

    assert_eq!(backend.publish(&[sample(9, 4.25)]), 1);
    let (opcode, payload) = read_frame(&mut ws)?;
    assert_eq!(opcode, OP_BINARY);
    assert_eq!(payload.len(), 13);
    let deltas = decode_batch(&payload)?;
    assert_eq!(deltas.first().map(|d| (d.tag_id, d.value)), Some((9, 4.25)));

    ws.write_all(&client_frame(OP_PING, b"p"))?;
    assert_eq!(read_frame(&mut ws)?, (OP_PONG, b"p".to_vec()));
    ws.write_all(&client_frame(OP_CLOSE, &1000_u16.to_be_bytes()))?;
    assert_eq!(
        read_frame(&mut ws)?,
        (OP_CLOSE, 1000_u16.to_be_bytes().to_vec())
    );
    server.finish()
}

#[test]
fn loopback_max_clients_gets_503() -> TestResult {
    let backend = Arc::new(MockBackend::new());
    let server = Running::start(&backend, 1)?;
    let _held = open_ws(server.addr())?;
    let reply = read_all(connect(server.addr())?)?;
    assert!(reply.starts_with("HTTP/1.1 503 "), "{reply}");
    server.finish()
}

#[test]
fn loopback_slow_client_is_dropped() -> TestResult {
    let backend = Arc::new(MockBackend {
        feed_capacity: 1,
        ..MockBackend::new()
    });
    let server = Running::start(&backend, 4)?;
    let mut ws = open_ws(server.addr())?;
    let mut published = 0_u32;
    while backend.publish(&[sample(2, 1.0)]) > 0 {
        published = published.saturating_add(1);
        if published > 100_000 {
            return Err("feed never filled".into());
        }
    }
    for _ in 0..=published {
        let (opcode, payload) = read_frame(&mut ws)?;
        if opcode == OP_CLOSE {
            assert_eq!(payload, CLOSE_POLICY.to_be_bytes().to_vec());
            return server.finish();
        }
    }
    Err("no close frame after feed drop".into())
}
