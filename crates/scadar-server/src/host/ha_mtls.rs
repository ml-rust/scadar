//! Client side of the `mtls` pair link: one persistent TLS 1.3 connection to the peer's
//! pair port, reopened with backoff after a failure.

use std::io;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use rustls::ClientConnection;

use super::ha_allow::resolve_within;
use super::ha_frame::{
    ALARM_STATE_CAP, FrameError, FrameReader, PAIR_WIRE_VERSION, PairMessage, send,
};
use super::ha_link::{PeerLink, nonce, now_ms, peer_address, sleep_until};
use super::ha_receive::ReplicaReceiver;
use super::ha_tls::{PairTls, TlsStream, tls_cause};
use super::ha_wire::{Expect, PeerFault, check_lease};
use super::options::PeerOverride;
use crate::engine::PeerView;
use scadar_drivers::{Clock, backoff_delay_ms};

/// Socket read timeout; the frame reader re-checks its deadline after each.
pub(super) const READ_SLICE: Duration = Duration::from_millis(20);
/// Longest wait before reconnecting, so a returning peer is heard within a few polls.
const MAX_RECONNECT_MS: u64 = 5_000;

/// Map a frame failure; TLS-layer errors are authentication failures.
pub(super) fn frame_fault(e: FrameError) -> PeerFault {
    match e {
        FrameError::Io(io) => io_fault(&io),
        FrameError::Version(v) => PeerFault::Version(v),
        FrameError::Malformed(m) => PeerFault::Malformed(m),
        FrameError::TooLarge { .. } => PeerFault::Malformed(e.to_string()),
        FrameError::Closed | FrameError::Timeout | FrameError::Stopped => {
            PeerFault::Unreachable(e.to_string())
        }
    }
}

fn io_fault(e: &io::Error) -> PeerFault {
    tls_cause(e).map_or_else(
        || PeerFault::Unreachable(e.to_string()),
        PeerFault::AuthFailed,
    )
}

fn deadline(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

struct Conn {
    tls: TlsStream,
    reader: FrameReader,
    /// Both sides speak `alarm-state-v1`.
    replicating: bool,
}

/// Where and as whom the `mtls` link connects.
pub(super) struct MtlsTarget {
    /// TLS configurations and the expected peer name.
    pub(super) tls: PairTls,
    /// Peer pair port `HOST:PORT`.
    pub(super) addr: String,
    /// Peer address replacing `addr` once set.
    pub(super) addr_override: Option<PeerOverride>,
    /// Own node id, sent in `Hello`.
    pub(super) node_id: String,
    /// Expected peer node id.
    pub(super) peer_id: String,
    /// Poll period; the base of the reconnect backoff.
    pub(super) poll_ms: u64,
    /// Largest accepted peer clock difference.
    pub(super) max_skew_ms: i64,
    /// Local clock.
    pub(super) clock: Arc<dyn Clock>,
    /// Receiver of the leader's alarm state; `None` turns replication off.
    pub(super) replica: Option<ReplicaReceiver>,
}

/// Persistent mutually authenticated link to the peer's pair port.
pub(super) struct MtlsLink {
    target: MtlsTarget,
    conn: Option<Conn>,
    failures: u32,
    retry_at: Option<(Instant, PeerFault)>,
}

impl MtlsLink {
    /// Link with no connection yet; the first fetch connects.
    pub(super) const fn new(target: MtlsTarget) -> Self {
        Self {
            target,
            conn: None,
            failures: 0,
            retry_at: None,
        }
    }

    /// Open the link; a peer that refuses a `Hello` listing capabilities (an older
    /// release) is greeted again without them.
    fn connect(&self, timeout: Duration) -> Result<Conn, PeerFault> {
        let until = deadline(timeout);
        let caps = self.target.replica.is_some();
        let mut conn = self.open(until, timeout)?;
        if let Some(replicating) = self.hello(&mut conn, until, caps)? {
            conn.replicating = replicating;
            return Ok(conn);
        }
        let mut conn = self.open(until, timeout)?;
        match self.hello(&mut conn, until, false)? {
            Some(_) => Ok(conn),
            None => Err(PeerFault::Unreachable("peer closed the link".to_owned())),
        }
    }

    fn open(&self, until: Instant, timeout: Duration) -> Result<Conn, PeerFault> {
        let addr = peer_address(&self.target.addr, self.target.addr_override.as_ref());
        let target = resolve_within(&addr, until.saturating_duration_since(Instant::now()))
            .map_err(|e| PeerFault::Unreachable(e.to_string()))?
            .into_iter()
            .next()
            .ok_or_else(|| PeerFault::Unreachable(format!("'{addr}' has no address")))?;
        let left = until
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        let sock = TcpStream::connect_timeout(&target, left).map_err(|e| io_fault(&e))?;
        let setup = |s: &TcpStream| -> io::Result<()> {
            s.set_nodelay(true)?;
            s.set_read_timeout(Some(READ_SLICE))?;
            s.set_write_timeout(Some(timeout))
        };
        setup(&sock).map_err(|e| io_fault(&e))?;
        let conn = ClientConnection::new(
            Arc::clone(&self.target.tls.client),
            self.target.tls.peer_name.clone(),
        )
        .map_err(|e| PeerFault::AuthFailed(e.to_string()))?;
        let mut conn = Conn {
            tls: TlsStream::new(conn, sock),
            reader: FrameReader::default(),
            replicating: false,
        };
        conn.tls.handshake(until, None).map_err(|e| io_fault(&e))?;
        Ok(conn)
    }

    /// Exchange `Hello`s; `Some(replicating)` on success, `None` when the peer closed the
    /// link at a `Hello` that listed capabilities.
    fn hello(
        &self,
        conn: &mut Conn,
        until: Instant,
        caps: bool,
    ) -> Result<Option<bool>, PeerFault> {
        let hello = PairMessage::Hello {
            node_id: self.target.node_id.clone(),
            wire_version: PAIR_WIRE_VERSION,
            caps: if caps {
                vec![ALARM_STATE_CAP.to_owned()]
            } else {
                Vec::new()
            },
        };
        send(&mut conn.tls, &hello).map_err(frame_fault)?;
        match conn.reader.read(&mut conn.tls, until, None) {
            Ok(PairMessage::Hello {
                node_id,
                wire_version,
                caps: peer_caps,
            }) => {
                if wire_version != PAIR_WIRE_VERSION {
                    return Err(PeerFault::Version(wire_version));
                }
                if node_id != self.target.peer_id {
                    return Err(PeerFault::WrongPeer {
                        expected: self.target.peer_id.clone(),
                        found: node_id,
                    });
                }
                let replicating = caps && peer_caps.iter().any(|c| c == ALARM_STATE_CAP);
                if replicating {
                    send(&mut conn.tls, &PairMessage::AlarmSyncRequest).map_err(frame_fault)?;
                }
                Ok(Some(replicating))
            }
            Ok(PairMessage::Bye) | Err(FrameError::Closed) if caps => Ok(None),
            Ok(other) => Err(unexpected(&other)),
            Err(e) => Err(frame_fault(e)),
        }
    }

    fn exchange(&mut self, conn: &mut Conn, timeout: Duration) -> Result<PeerView, PeerFault> {
        let until = deadline(timeout);
        let nonce = nonce()?;
        let request = PairMessage::LeaseRequest {
            nonce: nonce.clone(),
        };
        send(&mut conn.tls, &request).map_err(frame_fault)?;
        loop {
            match conn.reader.read(&mut conn.tls, until, None) {
                Ok(PairMessage::Lease(lease)) => {
                    return check_lease(
                        lease,
                        &Expect {
                            secret: &[],
                            peer_id: &self.target.peer_id,
                            nonce: &nonce,
                            local_now_ms: now_ms(self.target.clock.as_ref()),
                            max_skew_ms: self.target.max_skew_ms,
                        },
                    );
                }
                Ok(other) => {
                    if let Some(other) = self.replicated(conn, other)? {
                        return Err(unexpected(&other));
                    }
                }
                Err(e) => return Err(frame_fault(e)),
            }
        }
    }

    /// Take a replication message on a replicating link; any other message is handed
    /// back. Asks for a new snapshot when a change could not reach the engine.
    fn replicated(
        &mut self,
        conn: &mut Conn,
        msg: PairMessage,
    ) -> Result<Option<PairMessage>, PeerFault> {
        let Some(receiver) = self.target.replica.as_mut().filter(|_| conn.replicating) else {
            return Ok(Some(msg));
        };
        let back = receiver.accept(msg);
        if receiver.take_resync() {
            send(&mut conn.tls, &PairMessage::AlarmSyncRequest).map_err(frame_fault)?;
        }
        Ok(back)
    }

    fn failed(&mut self, fault: PeerFault) -> PeerFault {
        self.conn = None;
        self.failures = self.failures.saturating_add(1);
        let wait = backoff_delay_ms(self.target.poll_ms, self.failures).min(MAX_RECONNECT_MS);
        let at = Instant::now()
            .checked_add(Duration::from_millis(wait))
            .unwrap_or_else(Instant::now);
        self.retry_at = Some((at, fault.clone()));
        fault
    }
}

fn unexpected(msg: &PairMessage) -> PeerFault {
    match msg {
        PairMessage::Bye => PeerFault::Unreachable("peer closed the link".to_owned()),
        _ => PeerFault::Malformed("unexpected message".to_owned()),
    }
}

impl PeerLink for MtlsLink {
    fn fetch(&mut self, timeout: Duration) -> Result<PeerView, PeerFault> {
        if let Some(mut conn) = self.conn.take() {
            match self.exchange(&mut conn, timeout) {
                Ok(view) => {
                    self.conn = Some(conn);
                    self.failures = 0;
                    return Ok(view);
                }
                // A link the peer dropped since the last poll is reopened at once below.
                Err(PeerFault::Unreachable(_)) => {}
                Err(fault) => return Err(self.failed(fault)),
            }
        } else if let Some((at, fault)) = &self.retry_at
            && Instant::now() < *at
        {
            return Err(fault.clone());
        }
        if let Some(receiver) = self.target.replica.as_mut() {
            receiver.reset();
        }
        let result = self
            .connect(timeout)
            .and_then(|mut conn| self.exchange(&mut conn, timeout).map(|v| (conn, v)));
        match result {
            Ok((conn, view)) => {
                self.conn = Some(conn);
                self.failures = 0;
                self.retry_at = None;
                Ok(view)
            }
            Err(fault) => Err(self.failed(fault)),
        }
    }

    fn pump(&mut self, until: Instant, stop: &AtomicBool) {
        let Some(mut conn) = self.conn.take().filter(|c| c.replicating) else {
            return sleep_until(until, stop);
        };
        loop {
            match conn.reader.read(&mut conn.tls, until, Some(stop)) {
                Ok(msg) => match self.replicated(&mut conn, msg) {
                    Ok(None) => {}
                    // The next fetch reconnects.
                    Ok(Some(_)) | Err(_) => return,
                },
                Err(FrameError::Timeout | FrameError::Stopped) => break,
                Err(_) => return,
            }
        }
        self.conn = Some(conn);
    }

    fn close(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            let _ = send(&mut conn.tls, &PairMessage::Bye);
            conn.tls.close();
        }
    }
}
