//! Server side of the `mtls` pair link: the pair port listener and one thread per peer
//! connection, at most [`MAX_PAIR_CONNS`] at a time.

use std::mem;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection};

use super::error::HostError;
use super::ha_allow::PeerFilter;
use super::ha_frame::{
    ALARM_STATE_CAP, FrameError, FrameReader, PAIR_WIRE_VERSION, PairMessage, send,
};
use super::ha_link::{AuthAlarm, now_ms};
use super::ha_mtls::READ_SLICE;
use super::ha_push::Pusher;
use super::ha_tls::{TlsStream, tls_cause};
use super::ha_wire::{LEASE_WIRE_VERSION, LeaseMessage};
use super::health::HealthState;
use super::shutdown::spawn;
use scadar_drivers::Clock;

/// Most peer connections served at once; a reconnecting peer may overlap its stale link.
pub(super) const MAX_PAIR_CONNS: usize = 2;
/// Longest pre-authentication time: TLS handshake plus `Hello` exchange.
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
/// Shortest idle time before a silent peer connection is closed.
const MIN_IDLE: Duration = Duration::from_secs(2);
/// Longest idle time before a silent peer connection is closed.
const MAX_IDLE: Duration = Duration::from_secs(60);
/// Accept loop sleep between stop checks.
const ACCEPT_SLICE: Duration = Duration::from_millis(20);
/// Longest wait for a request before queued alarm state changes are sent.
const PUSH_SLICE: Duration = Duration::from_millis(50);
/// Write timeout of one reply.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// What every pair connection thread shares.
pub(super) struct ListenParts {
    /// Server TLS configuration requiring the peer certificate.
    pub(super) tls: Arc<ServerConfig>,
    /// Own node id, sent in `Hello`.
    pub(super) node_id: String,
    /// Expected peer node id in the peer's `Hello`.
    pub(super) peer_id: String,
    /// Source of the lease view served to the peer.
    pub(super) state: Arc<HealthState>,
    /// Lease timestamps.
    pub(super) clock: Arc<dyn Clock>,
    /// Set when the host stops; connections close within one read slice.
    pub(super) stop: Arc<AtomicBool>,
    /// Failed handshakes are reported here.
    pub(super) alarm: Arc<AuthAlarm>,
    /// Sources allowed to connect.
    pub(super) filter: PeerFilter,
    /// Peer poll period; a connection silent for four periods is closed.
    pub(super) poll_ms: u64,
}

/// Running pair port listener.
#[derive(Debug)]
pub(super) struct PairListener {
    /// Bound address.
    pub(super) addr: SocketAddr,
    /// Accept loop thread.
    pub(super) handle: JoinHandle<()>,
}

/// Bind `bind` and start the accept loop.
pub(super) fn listen(bind: &str, parts: ListenParts) -> Result<PairListener, HostError> {
    let io = |source| HostError::Io {
        path: format!("ha.pair_bind {bind}"),
        source,
    };
    let listener = TcpListener::bind(bind).map_err(io)?;
    listener.set_nonblocking(true).map_err(io)?;
    let addr = listener.local_addr().map_err(io)?;
    let parts = Arc::new(parts);
    let handle = spawn("scadar-ha-pair", move || accept_loop(&listener, &parts))?;
    Ok(PairListener { addr, handle })
}

/// Decrements the live connection count when a connection thread ends.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(listener: &TcpListener, parts: &Arc<ListenParts>) {
    let live = Arc::new(AtomicUsize::new(0));
    let mut conns: Vec<JoinHandle<()>> = Vec::new();
    while !parts.stop.load(Ordering::Acquire) {
        let Ok((sock, peer)) = listener.accept() else {
            thread::sleep(ACCEPT_SLICE);
            continue;
        };
        if !parts.filter.allows(peer.ip()) {
            // Dropped before any TLS work so a stranger cannot hold a slot.
            parts.state.pair_rejected.fetch_add(1, Ordering::AcqRel);
            parts.alarm.report(
                &peer.ip().to_string(),
                "pair connection from a disallowed source",
            );
            continue;
        }
        if live.fetch_add(1, Ordering::AcqRel) >= MAX_PAIR_CONNS {
            live.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        reap(&mut conns);
        let slot = Slot(Arc::clone(&live));
        let parts = Arc::clone(parts);
        // A thread that cannot start drops its socket and slot; the peer retries.
        if let Ok(handle) = spawn("scadar-ha-conn", move || {
            let _slot = slot;
            serve(sock, peer, &parts);
        }) {
            conns.push(handle);
        }
    }
    // Every connection thread closes within one read slice of the stop flag.
    for handle in conns {
        let _ = handle.join();
    }
}

/// Join the connection threads that have ended, so finished handles do not pile up.
fn reap(conns: &mut Vec<JoinHandle<()>>) {
    let (done, running): (Vec<_>, Vec<_>) = mem::take(conns)
        .into_iter()
        .partition(JoinHandle::is_finished);
    *conns = running;
    for handle in done {
        let _ = handle.join();
    }
}

fn idle(poll_ms: u64) -> Duration {
    Duration::from_millis(poll_ms.saturating_mul(4)).clamp(MIN_IDLE, MAX_IDLE)
}

fn after(span: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(span).unwrap_or(now)
}

fn serve(sock: TcpStream, peer: SocketAddr, parts: &ListenParts) {
    let setup = sock
        .set_nonblocking(false)
        .and_then(|()| sock.set_nodelay(true))
        .and_then(|()| sock.set_read_timeout(Some(READ_SLICE)))
        .and_then(|()| sock.set_write_timeout(Some(WRITE_TIMEOUT)));
    if setup.is_err() {
        return;
    }
    let Ok(conn) = ServerConnection::new(Arc::clone(&parts.tls)) else {
        return;
    };
    let mut tls = TlsStream::new(conn, sock);
    let peer_label = peer.to_string();
    let until = after(PRE_AUTH_TIMEOUT);
    if let Err(e) = tls.handshake(until, Some(&parts.stop)) {
        if let Some(reason) = tls_cause(&e) {
            parts.alarm.report(&peer_label, &reason);
        }
        return;
    }
    let mut reader = FrameReader::default();
    let caps = match reader.read(&mut tls, until, Some(&parts.stop)) {
        Ok(PairMessage::Hello {
            node_id,
            wire_version,
            caps,
        }) if node_id == parts.peer_id && wire_version == PAIR_WIRE_VERSION => caps,
        Ok(PairMessage::Hello {
            node_id,
            wire_version,
            ..
        }) if node_id == parts.peer_id => {
            parts.alarm.report(
                &peer_label,
                &format!(
                    "hello speaks pair wire version {wire_version} where {PAIR_WIRE_VERSION} is required"
                ),
            );
            return bye(&mut tls);
        }
        Ok(PairMessage::Hello { node_id, .. }) => {
            parts.alarm.report(
                &peer_label,
                &format!(
                    "hello from '{node_id}' where '{}' was expected",
                    parts.peer_id
                ),
            );
            return bye(&mut tls);
        }
        Ok(_) => return bye(&mut tls),
        Err(e) => return failed(&mut tls, &e, &peer_label, parts),
    };
    let replicate = caps.iter().any(|c| c == ALARM_STATE_CAP);
    let hello = PairMessage::Hello {
        node_id: parts.node_id.clone(),
        wire_version: PAIR_WIRE_VERSION,
        caps: if replicate {
            vec![ALARM_STATE_CAP.to_owned()]
        } else {
            Vec::new()
        },
    };
    if send(&mut tls, &hello).is_err() {
        return;
    }
    session(&mut tls, &mut reader, &peer_label, parts, replicate);
}

/// Answer lease requests until the peer leaves, stays silent too long, or the host stops;
/// with `replicate`, also push alarm state between reads.
fn session(
    tls: &mut TlsStream,
    reader: &mut FrameReader,
    peer_label: &str,
    parts: &ListenParts,
    replicate: bool,
) {
    let idle = idle(parts.poll_ms);
    let mut pusher = replicate.then(|| Pusher::new(&parts.state.replica));
    let mut silent_until = after(idle);
    loop {
        let until = if pusher.is_some() {
            after(PUSH_SLICE).min(silent_until)
        } else {
            silent_until
        };
        match reader.read(tls, until, Some(&parts.stop)) {
            Ok(PairMessage::LeaseRequest { nonce }) => {
                silent_until = after(idle);
                let lease = PairMessage::Lease(LeaseMessage {
                    version: LEASE_WIRE_VERSION,
                    nonce,
                    now_ms: now_ms(parts.clock.as_ref()),
                    view: parts.state.ha.view(),
                });
                if send(tls, &lease).is_err() {
                    return;
                }
            }
            Ok(PairMessage::AlarmSyncRequest) if pusher.is_some() => {
                silent_until = after(idle);
                if let Some(p) = pusher.as_mut() {
                    p.request();
                }
            }
            Ok(PairMessage::Bye) => return tls.close(),
            Ok(_) => return bye(tls),
            Err(FrameError::Timeout) if Instant::now() < silent_until => {}
            Err(e) => return failed(tls, &e, peer_label, parts),
        }
        if let Some(p) = pusher.as_mut() {
            let view = parts.state.ha.view();
            if p.pump(tls, &view, now_ms(parts.clock.as_ref())).is_err() {
                return tls.close();
            }
        }
    }
}

/// Close after a read failure: a stop or idle timeout says goodbye, a TLS failure is
/// reported, anything else (oversized, unknown, or malformed frame) closes at once.
fn failed(tls: &mut TlsStream, e: &FrameError, peer: &str, parts: &ListenParts) {
    match e {
        FrameError::Stopped | FrameError::Timeout => bye(tls),
        FrameError::Io(io) => {
            if let Some(reason) = tls_cause(io) {
                parts.alarm.report(peer, &reason);
            }
        }
        FrameError::Closed => tls.close(),
        FrameError::TooLarge { .. } | FrameError::Version(_) | FrameError::Malformed(_) => {
            bye(tls);
        }
    }
}

fn bye(tls: &mut TlsStream) {
    let _ = send(tls, &PairMessage::Bye);
    tls.close();
}
