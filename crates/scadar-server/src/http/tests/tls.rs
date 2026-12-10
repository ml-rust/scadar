//! HTTPS: probes, login cookie, WebSocket, and handshake bounds over TLS 1.3.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::codec::client_frame;
use super::e2e::{Error, read_frame, read_head};
use super::mock::{MockBackend, OPERATOR_TOKEN, TestResult};
use crate::host::web_tls_config;
use crate::http::server::{HttpHandle, HttpLimits, HttpServer};
use crate::http::state::ApiBackend;
use crate::http::ws::{OP_BINARY, OP_CLOSE, OP_PING, OP_PONG};

type Tls = StreamOwned<ClientConnection, TcpStream>;

#[expect(deprecated, reason = "the server uses the ring provider too")]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

struct Server {
    handle: HttpHandle,
    stop: Arc<AtomicBool>,
    client: Arc<ClientConfig>,
}

impl Server {
    fn start(limits: HttpLimits) -> Result<Self, Error> {
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
        let der: CertificateDer<'static> = cert.der().clone();
        let pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = web_tls_config(vec![der.clone()], pkcs8)?;
        let mut roots = RootCertStore::empty();
        roots.add(der)?;
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let stop = Arc::new(AtomicBool::new(false));
        let backend: Arc<dyn ApiBackend> = Arc::new(MockBackend::new());
        let handle =
            HttpServer::spawn_tls("127.0.0.1:0", limits, backend, Arc::clone(&stop), config)?;
        Ok(Self {
            handle,
            stop,
            client: Arc::new(client),
        })
    }

    fn addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    fn connect(&self) -> Result<Tls, Error> {
        let sock = TcpStream::connect(self.addr())?;
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;
        let conn =
            ClientConnection::new(Arc::clone(&self.client), ServerName::try_from("localhost")?)?;
        Ok(StreamOwned::new(conn, sock))
    }

    /// Send `raw` over TLS and read the reply until the server closes.
    fn exchange(&self, raw: &str) -> Result<String, Error> {
        let mut tls = self.connect()?;
        tls.write_all(raw.as_bytes())?;
        let mut out = String::new();
        tls.read_to_string(&mut out)?;
        assert_eq!(tls.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        Ok(out)
    }

    fn finish(self) -> TestResult {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.join()?;
        Ok(())
    }
}

fn fast_limits() -> HttpLimits {
    HttpLimits {
        io_timeout_ms: 250,
        request_timeout_ms: 300,
        ..HttpLimits::default()
    }
}

#[test]
fn https_healthz_carries_hsts() -> TestResult {
    let server = Server::start(HttpLimits::default())?;
    let reply = server.exchange("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")?;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.contains("\"live\":true"));
    assert!(reply.contains("Strict-Transport-Security: max-age=31536000\r\n"));
    server.finish()
}

#[test]
fn https_login_sets_a_secure_cookie() -> TestResult {
    let server = Server::start(HttpLimits::default())?;
    let body = r#"{"user":"op","password":"pw"}"#;
    let reply = server.exchange(&format!(
        "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ))?;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    let cookie = reply
        .lines()
        .find(|l| l.starts_with("Set-Cookie: "))
        .ok_or("no cookie")?;
    assert!(cookie.contains("scadar_session=tok-operator;"), "{cookie}");
    assert!(cookie.ends_with("; Secure"), "{cookie}");
    server.finish()
}

#[test]
fn websocket_works_over_tls() -> TestResult {
    let server = Server::start(HttpLimits::default())?;
    let mut ws = server.connect()?;
    let req = format!(
        "GET /ws?token={OPERATOR_TOKEN} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    ws.write_all(req.as_bytes())?;
    let head = read_head(&mut ws)?;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    assert!(head.contains("Strict-Transport-Security: max-age=31536000\r\n"));
    let (opcode, _snapshot) = read_frame(&mut ws)?;
    assert_eq!(opcode, OP_BINARY);
    ws.write_all(&client_frame(OP_PING, b"p"))?;
    assert_eq!(read_frame(&mut ws)?, (OP_PONG, b"p".to_vec()));
    ws.write_all(&client_frame(OP_CLOSE, &1000_u16.to_be_bytes()))?;
    assert_eq!(
        read_frame(&mut ws)?,
        (OP_CLOSE, 1000_u16.to_be_bytes().to_vec())
    );
    server.finish()
}

/// Read until the server closes; an alert, EOF, or reset all count.
fn drain_until_closed(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 512];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(buf.get(..n).unwrap_or_default()),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err("server kept the connection open".into());
            }
            Err(_) => return Ok(out),
        }
    }
}

#[test]
fn plaintext_request_to_the_tls_port_is_refused_at_once() -> TestResult {
    let server = Server::start(HttpLimits::default())?;
    let mut stream = TcpStream::connect(server.addr())?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let started = Instant::now();
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")?;
    let reply = drain_until_closed(&mut stream)?;
    assert!(!reply.starts_with(b"HTTP/"));
    // Well under the 10 s request deadline: no wait for more bytes.
    assert!(started.elapsed() < Duration::from_secs(2));
    server.finish()
}

#[test]
fn trickled_handshake_is_closed_at_the_deadline() -> TestResult {
    let server = Server::start(fast_limits())?;
    let mut stream = TcpStream::connect(server.addr())?;
    stream.set_read_timeout(Some(Duration::from_millis(20)))?;
    let started = Instant::now();
    // A ClientHello record header announcing 512 bytes, then one byte every 100 ms: each
    // read beats the 250 ms I/O timeout, only the 300 ms deadline can end it.
    let mut bytes = vec![0x16_u8, 0x03, 0x01, 0x02, 0x00, 0x01];
    bytes.resize(512, 0);
    for byte in bytes {
        if stream.write_all(&[byte]).is_err() {
            break;
        }
        let mut probe = [0_u8; 16];
        match stream.read(&mut probe) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            _ => break,
        }
        if started.elapsed() > Duration::from_secs(3) {
            return Err("handshake held past the deadline".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1_500), "{elapsed:?}");
    server.finish()
}
