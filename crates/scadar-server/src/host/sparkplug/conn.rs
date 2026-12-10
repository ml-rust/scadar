//! Blocking broker connection: plain TCP to a loopback broker or TLS, every read and write
//! bounded by a socket timeout, and received bytes cut into MQTT packets.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::mqtt::{MqttError, Packet, take_packet};
use crate::config::{BrokerUrl, SparkplugTls};
use crate::host::ha_allow::resolve_within;
use crate::host::paths::resolve;
use crate::host::tls_client::{ClientTlsLabels, client_config};
use crate::host::tls_files::{load_certs, load_key};

/// Largest packet accepted from the broker.
const MAX_PACKET: usize = 1_024 * 1_024;
/// Bytes asked of the socket per read.
const READ_CHUNK: usize = 16 * 1_024;

fn io(what: &'static str) -> impl Fn(std::io::Error) -> MqttError {
    move |e| MqttError::Io {
        what,
        reason: e.to_string(),
    }
}

/// TLS client setup trusting `tls.ca` (else the operating system's roots) and presenting
/// `tls.cert` when set; paths resolve against `base`.
///
/// # Errors
///
/// A reason when a file cannot be used, no root is trusted, or rustls refuses the setup.
pub(super) fn tls_config(
    tls: Option<&SparkplugTls>,
    base: Option<&Path>,
) -> Result<Arc<ClientConfig>, String> {
    let default = SparkplugTls::default();
    let tls = tls.unwrap_or(&default);
    let ca = match &tls.ca {
        Some(ca) => Some(load_certs(&resolve(base, ca)).map_err(|e| e.to_string())?),
        None => None,
    };
    let client = match (&tls.cert, &tls.key) {
        (Some(cert), Some(key)) => {
            let chain = load_certs(&resolve(base, cert)).map_err(|e| e.to_string())?;
            let key = load_key(&resolve(base, key)).map_err(|e| e.to_string())?;
            Some((chain, key))
        }
        _ => None,
    };
    client_config(
        ca,
        client,
        &ClientTlsLabels {
            ca: "tls.ca",
            cert: "tls.cert",
            no_root: "no trusted CA certificate: set sparkplug.tls.ca",
        },
    )
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

/// One open connection to the broker.
pub(super) struct Link {
    stream: Stream,
    buf: Vec<u8>,
}

fn remaining(deadline: Instant, what: &'static str) -> Result<Duration, MqttError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(MqttError::Timeout(what))
}

impl Link {
    /// Connect to `url`, with TLS when `tls` is given, within `timeout`; afterwards each
    /// read and write waits at most `timeout`.
    ///
    /// # Errors
    ///
    /// [`MqttError::Io`] for resolution, connect, or handshake failures;
    /// [`MqttError::Timeout`] when `timeout` runs out.
    pub(super) fn open(
        url: &BrokerUrl,
        tls: Option<&Arc<ClientConfig>>,
        timeout: Duration,
    ) -> Result<Self, MqttError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(MqttError::Timeout("connect"))?;
        let addrs = resolve_within(&url.authority(), timeout).map_err(|e| MqttError::Io {
            what: "resolve",
            reason: e.to_string(),
        })?;
        let mut sock = None;
        let mut last = MqttError::Timeout("connect");
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, remaining(deadline, "connect")?) {
                Ok(s) => {
                    sock = Some(s);
                    break;
                }
                Err(e) => last = io("connect")(e),
            }
        }
        let sock = sock.ok_or(last)?;
        sock.set_nodelay(true).map_err(io("socket"))?;
        sock.set_read_timeout(Some(timeout))
            .and_then(|()| sock.set_write_timeout(Some(timeout)))
            .map_err(io("socket"))?;
        let stream = match tls {
            None => Stream::Plain(sock),
            Some(config) => {
                let name = ServerName::try_from(url.host.clone()).map_err(|e| MqttError::Io {
                    what: "tls",
                    reason: e.to_string(),
                })?;
                let conn =
                    ClientConnection::new(Arc::clone(config), name).map_err(|e| MqttError::Io {
                        what: "tls",
                        reason: e.to_string(),
                    })?;
                let mut tls = StreamOwned::new(conn, sock);
                while tls.conn.is_handshaking() {
                    remaining(deadline, "TLS handshake")?;
                    tls.conn
                        .complete_io(&mut tls.sock)
                        .map_err(io("tls handshake"))?;
                }
                Stream::Tls(Box::new(tls))
            }
        };
        Ok(Self {
            stream,
            buf: Vec::new(),
        })
    }

    fn sock(&self) -> &TcpStream {
        match &self.stream {
            Stream::Plain(sock) => sock,
            Stream::Tls(tls) => &tls.sock,
        }
    }

    /// Set how long one read waits for data.
    pub(super) fn set_read_timeout(&self, wait: Duration) -> Result<(), MqttError> {
        self.sock()
            .set_read_timeout(Some(wait))
            .map_err(io("socket"))
    }

    /// Write `bytes` whole.
    pub(super) fn send(&mut self, bytes: &[u8]) -> Result<(), MqttError> {
        let sent = match &mut self.stream {
            Stream::Plain(sock) => sock.write_all(bytes).and_then(|()| sock.flush()),
            Stream::Tls(tls) => tls.write_all(bytes).and_then(|()| tls.flush()),
        };
        sent.map_err(io("send"))
    }

    /// The next whole packet, reading at most once; `None` when the read timed out first.
    ///
    /// # Errors
    ///
    /// [`MqttError::Io`] when the broker closed the connection or a read failed;
    /// [`MqttError::Protocol`] for a malformed or oversized packet.
    pub(super) fn poll(&mut self) -> Result<Option<Packet>, MqttError> {
        if let Some(packet) = take_packet(&mut self.buf, MAX_PACKET)? {
            return Ok(Some(packet));
        }
        let mut chunk = [0_u8; READ_CHUNK];
        let read = match &mut self.stream {
            Stream::Plain(sock) => sock.read(&mut chunk),
            Stream::Tls(tls) => tls.read(&mut chunk),
        };
        match read {
            Ok(0) => Err(MqttError::Io {
                what: "read",
                reason: "broker closed the connection".to_owned(),
            }),
            Ok(n) => {
                self.buf
                    .extend_from_slice(chunk.get(..n).unwrap_or_default());
                take_packet(&mut self.buf, MAX_PACKET)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(None),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(None),
            Err(e) => Err(io("read")(e)),
        }
    }

    /// Read until `pick` accepts a packet or `deadline` passes; other packets are dropped.
    pub(super) fn wait_for<T>(
        &mut self,
        deadline: Instant,
        what: &'static str,
        mut pick: impl FnMut(&Packet) -> Option<T>,
    ) -> Result<T, MqttError> {
        loop {
            remaining(deadline, what)?;
            if let Some(found) = self.poll()?.as_ref().and_then(&mut pick) {
                return Ok(found);
            }
        }
    }
}
