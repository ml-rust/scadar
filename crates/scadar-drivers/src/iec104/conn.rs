//! One TCP or TLS connection to a controlled station, with APCI frame reassembly.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fieldr_iec104::{APCI_HEADER_LEN, APCI_MAX_LEN, APCI_MIN_LEN, APCI_START_BYTE, ApciFrame};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

/// Bytes read from the socket per call.
const READ_CHUNK: usize = 512;

/// TLS settings of a connection attempt.
pub(super) struct TlsTarget<'a> {
    /// Client config.
    pub config: &'a Arc<ClientConfig>,
    /// Name checked against the station certificate.
    pub server_name: &'a str,
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).and_then(|()| s.flush()),
            Self::Tls(s) => s.write_all(buf).and_then(|()| s.flush()),
        }
    }
}

/// Open connection with a reassembly buffer.
pub(super) struct Conn {
    stream: Stream,
    buf: Vec<u8>,
}

fn io_text(what: &str, e: &std::io::Error) -> String {
    format!("{what}: {e}")
}

fn tcp(host: &str, port: u16, t0: Duration) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| io_text("resolve", &e))?;
    let mut last = format!("endpoint '{host}:{port}' does not resolve");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, t0) {
            Ok(s) => return Ok(s),
            Err(e) => last = io_text("connect", &e),
        }
    }
    Err(last)
}

fn handshake(
    sock: TcpStream,
    tls: &TlsTarget<'_>,
    t0: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let name = ServerName::try_from(tls.server_name.to_owned())
        .map_err(|e| format!("tls server name '{}': {e}", tls.server_name))?;
    let conn =
        ClientConnection::new(Arc::clone(tls.config), name).map_err(|e| format!("tls: {e}"))?;
    let mut s = StreamOwned::new(conn, sock);
    let deadline = Instant::now() + t0;
    while s.conn.is_handshaking() {
        if Instant::now() >= deadline {
            return Err("tls handshake: t0 expired".to_owned());
        }
        match s.conn.complete_io(&mut s.sock) {
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(io_text("tls handshake", &e)),
        }
    }
    Ok(s)
}

/// Take one whole frame from the front of `buf`; `Ok(None)` while incomplete.
///
/// # Errors
///
/// A reason for a bad start byte, an APDU length outside 4..=253, or malformed control bits.
pub(super) fn take_frame(buf: &mut Vec<u8>) -> Result<Option<ApciFrame>, String> {
    let Some(&start) = buf.first() else {
        return Ok(None);
    };
    if start != APCI_START_BYTE {
        return Err(format!("start byte 0x{start:02x}"));
    }
    let Some(&len) = buf.get(1) else {
        return Ok(None);
    };
    let len = usize::from(len);
    if !(APCI_MIN_LEN..=APCI_MAX_LEN).contains(&len) {
        return Err(format!("APDU length {len}"));
    }
    let total = APCI_HEADER_LEN + len;
    let Some(bytes) = buf.get(..total) else {
        return Ok(None);
    };
    let frame = ApciFrame::decode(bytes).map_err(|e| e.to_string())?;
    buf.drain(..total);
    Ok(Some(frame))
}

impl Conn {
    /// Connect within `t0`, with TLS when `tls` is given. Reads wait at most `slice`; writes
    /// at most `write_timeout`.
    pub(super) fn connect(
        host: &str,
        port: u16,
        tls: Option<&TlsTarget<'_>>,
        t0: Duration,
        slice: Duration,
        write_timeout: Duration,
    ) -> Result<Self, String> {
        let sock = tcp(host, port, t0)?;
        sock.set_nodelay(true)
            .and_then(|()| sock.set_read_timeout(Some(slice.min(t0))))
            .and_then(|()| sock.set_write_timeout(Some(write_timeout)))
            .map_err(|e| io_text("configure", &e))?;
        let stream = match tls {
            Some(t) => Stream::Tls(Box::new(handshake(sock, t, t0)?)),
            None => Stream::Plain(sock),
        };
        Ok(Self {
            stream,
            buf: Vec::new(),
        })
    }

    /// Write one frame.
    pub(super) fn send(&mut self, frame: &ApciFrame) -> Result<(), String> {
        let wire = frame.encode().map_err(|e| e.to_string())?;
        self.stream
            .write_all(&wire)
            .map_err(|e| io_text("write", &e))
    }

    /// One received frame, waiting at most the read slice; `Ok(None)` when none is complete.
    pub(super) fn recv(&mut self) -> Result<Option<ApciFrame>, String> {
        if let Some(f) = take_frame(&mut self.buf)? {
            return Ok(Some(f));
        }
        let mut chunk = [0u8; READ_CHUNK];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err("connection closed by the station".to_owned()),
            Ok(n) => {
                self.buf
                    .extend_from_slice(chunk.get(..n).unwrap_or_default());
                take_frame(&mut self.buf)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(None),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(None),
            Err(e) => Err(io_text("read", &e)),
        }
    }
}
