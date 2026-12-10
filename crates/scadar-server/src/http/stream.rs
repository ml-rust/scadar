//! Byte stream of one web client: plain TCP, or TLS 1.3 over the same deadline-bounded
//! socket. Request, response, and WebSocket code read and write it without knowing which.

use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection};

use super::deadline::DeadlineStream;

/// TLS session over a deadline-bounded socket.
#[derive(Debug)]
pub(super) struct TlsConn {
    conn: ServerConnection,
    sock: DeadlineStream,
}

/// Byte stream of one client connection.
#[derive(Debug)]
pub(super) enum HttpStream {
    /// Clear text.
    Plain(DeadlineStream),
    /// TLS 1.3, handshake done.
    Tls(Box<TlsConn>),
}

fn tls_error(e: rustls::Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

impl TlsConn {
    /// Hand every queued TLS record to the socket.
    fn push(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.sock)? == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
        }
        self.sock.flush()
    }

    /// Read one batch of records off the socket and decrypt them; on a protocol error
    /// send the alert rustls queued, best effort. Returns the socket bytes read, 0 at EOF.
    fn pull(&mut self) -> io::Result<usize> {
        let n = self.conn.read_tls(&mut self.sock)?;
        if let Err(e) = self.conn.process_new_packets() {
            let _alert = self.push();
            return Err(tls_error(e));
        }
        Ok(n)
    }

    /// Run the server handshake. Each socket read is bounded by the deadline of `sock`,
    /// so a client that stalls or trickles the handshake is cut off at that deadline.
    fn accept(config: Arc<ServerConfig>, sock: DeadlineStream) -> io::Result<Self> {
        let conn = ServerConnection::new(config).map_err(tls_error)?;
        let mut tls = Self { conn, sock };
        while tls.conn.is_handshaking() {
            tls.push()?;
            if !tls.conn.is_handshaking() {
                break;
            }
            if !tls.conn.wants_read() {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "tls handshake stalled",
                ));
            }
            if tls.pull()? == 0 && tls.conn.is_handshaking() {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }
        tls.push()?;
        Ok(tls)
    }

    /// Send close_notify, best effort.
    fn close_notify(&mut self) -> io::Result<()> {
        self.conn.send_close_notify();
        self.push()
    }
}

impl Read for TlsConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.conn.reader().read(buf) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                other => return other,
            }
            self.pull()?;
            // Key updates and alerts produced while reading go out now.
            self.push()?;
        }
    }
}

impl Write for TlsConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.conn.writer().write(buf)?;
        self.push()?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.writer().flush()?;
        self.push()
    }
}

impl HttpStream {
    /// TLS server handshake over `sock`, under its deadline.
    ///
    /// # Errors
    ///
    /// The socket error, a timeout once the deadline passed, or `InvalidData` when the
    /// client does not speak TLS 1.3, such as a clear-text HTTP request.
    pub(super) fn accept_tls(config: Arc<ServerConfig>, sock: DeadlineStream) -> io::Result<Self> {
        TlsConn::accept(config, sock).map(|tls| Self::Tls(Box::new(tls)))
    }

    /// True for a TLS connection.
    pub(super) const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    fn sock(&self) -> &DeadlineStream {
        match self {
            Self::Plain(sock) => sock,
            Self::Tls(tls) => &tls.sock,
        }
    }

    fn sock_mut(&mut self) -> &mut DeadlineStream {
        match self {
            Self::Plain(sock) => sock,
            Self::Tls(tls) => &mut tls.sock,
        }
    }

    /// True once a read ran past the request deadline.
    pub(super) const fn expired(&self) -> bool {
        match self {
            Self::Plain(sock) => sock.expired(),
            Self::Tls(tls) => tls.sock.expired(),
        }
    }

    /// Lift the request deadline and restore the plain I/O timeout.
    pub(super) fn clear_deadline(&mut self) -> io::Result<()> {
        self.sock_mut().clear_deadline()
    }

    /// Set the socket read timeout.
    pub(super) fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.sock().set_read_timeout(timeout)
    }

    /// End the write side: close_notify first over TLS, then a TCP half-close.
    pub(super) fn close_write(&mut self) -> io::Result<()> {
        if let Self::Tls(tls) = self {
            tls.close_notify()?;
        }
        self.sock().shutdown_write()
    }

    /// Read raw socket bytes, bypassing TLS; used to drain a closing connection.
    pub(super) fn read_raw(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sock_mut().read(buf)
    }
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(sock) => sock.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(sock) => sock.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(sock) => sock.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}
