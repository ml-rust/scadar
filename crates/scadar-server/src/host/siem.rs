use std::io::Write;
use std::net::{SocketAddr, UdpSocket};

use scadar_core::{SecurityEvent, format_rfc5424};

use super::error::HostError;
use crate::config::SiemSink;

/// SIEM output owned by the engine thread; never blocks it.
#[derive(Debug)]
pub(super) enum SiemWriter {
    /// One RFC 5424 line per event on standard error.
    Stderr,
    /// One RFC 5424 datagram per event; send errors drop the event.
    Udp {
        socket: UdpSocket,
        target: SocketAddr,
    },
}

impl SiemWriter {
    /// Open the configured sink; a UDP socket is bound to an ephemeral local port.
    pub(super) fn open(sink: &SiemSink) -> Result<Self, HostError> {
        match sink {
            SiemSink::Stderr => Ok(Self::Stderr),
            SiemSink::Udp(target) => {
                let local = if target.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(local).map_err(HostError::Siem)?;
                socket.set_nonblocking(true).map_err(HostError::Siem)?;
                Ok(Self::Udp {
                    socket,
                    target: *target,
                })
            }
        }
    }

    /// Send one event; false when it was dropped.
    pub(super) fn emit(&self, event: &SecurityEvent) -> bool {
        let line = format_rfc5424(event);
        match self {
            Self::Stderr => writeln!(std::io::stderr().lock(), "{line}").is_ok(),
            Self::Udp { socket, target } => socket.send_to(line.as_bytes(), target).is_ok(),
        }
    }
}
