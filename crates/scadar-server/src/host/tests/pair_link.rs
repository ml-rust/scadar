//! The `mtls` pair link on loopback: lease fetch, refused certificates and names, frame
//! limits, and the certificate helper.

use std::error::Error;
use std::io::{Cursor, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use scadar_core::HaRole;

use super::support::{TempDir, TestResult};
use crate::engine::{EngineInput, PeerView};
use crate::host::ha_allow::PeerFilter;
use crate::host::ha_frame::{
    FrameError, FrameReader, MAX_FRAME, PAIR_WIRE_VERSION, PairMessage, decode, encode, send,
};
use crate::host::ha_link::{AuthAlarm, PeerLink};
use crate::host::ha_listen::{ListenParts, PairListener, listen};
use crate::host::ha_mtls::{MtlsLink, MtlsTarget};
use crate::host::ha_state::HaCell;
use crate::host::ha_tls::{PairTls, TlsPaths, TlsStream, load};
use crate::host::ha_wire::{LEASE_WIRE_VERSION, LeaseMessage, PeerFault};
use crate::host::health::HealthState;
use crate::host::{LinkState, PairCertFiles, generate_pair_certs};
use scadar_drivers::SystemClock;

pub(super) type Res<T> = Result<T, Box<dyn Error>>;

pub(super) fn certs(dir: &TempDir, sub: &str, nodes: &[&str]) -> Res<PairCertFiles> {
    let nodes: Vec<String> = nodes.iter().map(|n| (*n).to_owned()).collect();
    Ok(generate_pair_certs(&dir.0.join(sub), &nodes)?)
}

/// TLS of `node` from `own`, trusting the CA of `trust`, expecting a peer named `peer`.
pub(super) fn tls(
    own: &PairCertFiles,
    node: &str,
    trust: &PairCertFiles,
    peer: &str,
) -> Res<PairTls> {
    let (_, cert, key) = own
        .nodes
        .iter()
        .find(|(n, _, _)| n == node)
        .ok_or("node not generated")?;
    Ok(load(
        &TlsPaths {
            cert: cert.clone(),
            key: key.clone(),
            peer_ca: trust.ca_cert.clone(),
        },
        peer,
    )?)
}

pub(super) struct Server {
    pub(super) state: Arc<HealthState>,
    listener: Option<PairListener>,
    stop: Arc<AtomicBool>,
    alarms: Receiver<EngineInput>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(l) = self.listener.take() {
            let _ = l.handle.join();
        }
    }
}

impl Server {
    pub(super) fn addr(&self) -> Res<SocketAddr> {
        Ok(self.listener.as_ref().ok_or("stopped")?.addr)
    }

    fn alarmed(&self) -> bool {
        matches!(
            self.alarms.recv_timeout(Duration::from_secs(3)),
            Ok(EngineInput::PeerAuthFailure { .. })
        )
    }
}

/// Pair port of `node-b`, expecting `node-a`.
pub(super) fn serve(tls: &PairTls) -> Res<Server> {
    serve_allowing(tls, Ipv4Addr::LOCALHOST.into())
}

/// Like [`serve`], but only `allowed` may connect.
fn serve_allowing(tls: &PairTls, allowed: IpAddr) -> Res<Server> {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, alarms) = sync_channel(4);
    let state = Arc::new(HealthState::new(
        std::iter::empty(),
        0,
        HaCell::new("node-b", 0, Some("node-a")),
    ));
    let filter = PeerFilter::new("127.0.0.1:1".to_owned(), None, vec![allowed]);
    let listener = listen(
        "127.0.0.1:0",
        ListenParts {
            tls: Arc::clone(&tls.server),
            node_id: "node-b".to_owned(),
            peer_id: "node-a".to_owned(),
            state: Arc::clone(&state),
            clock: Arc::new(SystemClock),
            stop: Arc::clone(&stop),
            alarm: Arc::new(AuthAlarm::new(tx)),
            filter,
            poll_ms: 100,
        },
    )?;
    Ok(Server {
        state,
        listener: Some(listener),
        stop,
        alarms,
    })
}

fn link(tls: PairTls, server: &Server) -> Res<MtlsLink> {
    Ok(MtlsLink::new(MtlsTarget {
        tls,
        addr: server.addr()?.to_string(),
        addr_override: None,
        node_id: "node-a".to_owned(),
        peer_id: "node-b".to_owned(),
        poll_ms: 100,
        max_skew_ms: 1_000,
        clock: Arc::new(SystemClock),
        replica: None,
    }))
}

pub(super) const TIMEOUT: Duration = Duration::from_secs(2);

pub(super) fn soon(span: Duration) -> Res<Instant> {
    Ok(Instant::now().checked_add(span).ok_or("instant overflow")?)
}

#[test]
fn mtls_link_fetches_the_peer_lease_over_one_connection() -> TestResult {
    let dir = TempDir::new("mtls-ok")?;
    let set = certs(&dir, "pki", &["node-a", "node-b"])?;
    let server = serve(&tls(&set, "node-b", &set, "node-a")?)?;
    let mut client = link(tls(&set, "node-a", &set, "node-b")?, &server)?;
    for _ in 0..3 {
        let view = client.fetch(TIMEOUT)?;
        assert_eq!(view.node_id, "node-b");
        assert_eq!(view.role, HaRole::Standby);
    }
    client.close();
    assert!(!server.alarmed());
    Ok(())
}

#[test]
fn connection_from_a_disallowed_source_is_dropped_before_tls() -> TestResult {
    let dir = TempDir::new("mtls-allow")?;
    let set = certs(&dir, "pki", &["node-a", "node-b"])?;
    // Loopback is not the allowed source, so the listener must close the socket unread.
    let server = serve_allowing(
        &tls(&set, "node-b", &set, "node-a")?,
        Ipv4Addr::new(192, 0, 2, 1).into(),
    )?;
    let mut client = link(tls(&set, "node-a", &set, "node-b")?, &server)?;
    let fault = client.fetch(TIMEOUT);
    assert!(matches!(fault, Err(PeerFault::Unreachable(_))), "{fault:?}");
    assert!(server.alarmed(), "no security event for the dropped source");
    assert_eq!(server.state.pair_rejected.load(Ordering::Acquire), 1);
    Ok(())
}

#[test]
fn peer_with_a_certificate_from_another_ca_is_refused() -> TestResult {
    let dir = TempDir::new("mtls-ca")?;
    let site = certs(&dir, "site", &["node-a", "node-b"])?;
    let rogue = certs(&dir, "rogue", &["node-a"])?;
    let server = serve(&tls(&site, "node-b", &site, "node-a")?)?;
    // The rogue client trusts the site CA, but the site refuses its certificate.
    let mut client = link(tls(&rogue, "node-a", &site, "node-b")?, &server)?;
    let fault = client.fetch(TIMEOUT);
    assert!(matches!(fault, Err(PeerFault::AuthFailed(_))), "{fault:?}");
    assert!(
        server.alarmed(),
        "no security event for the refused handshake"
    );
    // A client that trusts only the rogue CA refuses the site's server certificate.
    let mut client = link(tls(&site, "node-a", &rogue, "node-b")?, &server)?;
    let fault = client.fetch(TIMEOUT);
    assert!(matches!(fault, Err(PeerFault::AuthFailed(_))), "{fault:?}");
    // Health reports the failure as auth_failed, not as an unreachable peer.
    let cell = HaCell::new("node-a", 0, Some("node-b"));
    let fault = fault.err().ok_or("expected a fault")?;
    cell.record_poll(Err(&fault));
    let link = cell.health(Default::default()).peer.ok_or("no peer")?.link;
    assert_eq!(link, LinkState::AuthFailed);
    Ok(())
}

#[test]
fn wrong_peer_name_is_refused_both_ways() -> TestResult {
    let dir = TempDir::new("mtls-name")?;
    let set = certs(&dir, "pki", &["node-a", "node-b", "node-c"])?;
    let server = serve(&tls(&set, "node-b", &set, "node-a")?)?;
    // Same CA, but the client certificate names node-c where node-a is expected.
    let mut client = link(tls(&set, "node-c", &set, "node-b")?, &server)?;
    let fault = client.fetch(TIMEOUT);
    assert!(matches!(fault, Err(PeerFault::AuthFailed(_))), "{fault:?}");
    assert!(server.alarmed());
    // The client expects node-x; the server certificate names node-b.
    let mut client = link(tls(&set, "node-a", &set, "node-x")?, &server)?;
    let fault = client.fetch(TIMEOUT);
    assert!(matches!(fault, Err(PeerFault::AuthFailed(_))), "{fault:?}");
    Ok(())
}

#[test]
fn oversized_frame_closes_the_link() -> TestResult {
    let dir = TempDir::new("mtls-big")?;
    let set = certs(&dir, "pki", &["node-a", "node-b"])?;
    let server = serve(&tls(&set, "node-b", &set, "node-a")?)?;
    let client_tls = tls(&set, "node-a", &set, "node-b")?;
    let sock = TcpStream::connect(server.addr()?)?;
    sock.set_read_timeout(Some(Duration::from_millis(20)))?;
    let conn = ClientConnection::new(Arc::clone(&client_tls.client), client_tls.peer_name)?;
    let mut stream = TlsStream::new(conn, sock);
    let until = soon(TIMEOUT)?;
    stream.handshake(until, None)?;
    let hello = PairMessage::Hello {
        node_id: "node-a".to_owned(),
        wire_version: PAIR_WIRE_VERSION,
        caps: Vec::new(),
    };
    send(&mut stream, &hello)?;
    let mut reader = FrameReader::default();
    assert!(matches!(
        reader.read(&mut stream, until, None)?,
        PairMessage::Hello { .. }
    ));
    let len = u32::try_from(MAX_FRAME + 1)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(&[b'x'; 512])?;
    stream.flush()?;
    match reader.read(&mut stream, until, None) {
        Ok(PairMessage::Bye) | Err(FrameError::Closed | FrameError::Io(_)) => Ok(()),
        other => Err(format!("link stayed open: {other:?}").into()),
    }
}

#[test]
fn frames_refuse_oversize_unknown_types_and_other_versions() -> TestResult {
    let lease = PairMessage::Lease(LeaseMessage {
        version: LEASE_WIRE_VERSION,
        nonce: "00".to_owned(),
        now_ms: 1,
        view: PeerView {
            node_id: "node-b".to_owned(),
            role: HaRole::Active,
            term: 4,
            lease_expires_at_ms: Some(9),
            eligible: true,
            priority: 2,
        },
    });
    let bytes = encode(&lease)?;
    let mut reader = FrameReader::default();
    let far = soon(TIMEOUT)?;
    assert_eq!(reader.read(&mut Cursor::new(bytes), far, None)?, lease);

    let big = u32::try_from(MAX_FRAME + 1)?.to_be_bytes().to_vec();
    let refused = FrameReader::default().read(&mut Cursor::new(big), far, None);
    assert!(matches!(refused, Err(FrameError::TooLarge { .. })));
    let huge = PairMessage::Hello {
        node_id: "n".repeat(MAX_FRAME),
        wire_version: 1,
        caps: Vec::new(),
    };
    assert!(matches!(encode(&huge), Err(FrameError::TooLarge { .. })));

    let unknown = br#"{"v":1,"msg":{"type":"replicate","rows":[]}}"#;
    assert!(matches!(decode(unknown), Err(FrameError::Malformed(_))));
    let future = br#"{"v":2,"msg":{"type":"bye"}}"#;
    assert!(matches!(decode(future), Err(FrameError::Version(2))));
    let extra = br#"{"v":1,"msg":{"type":"lease_request","nonce":"a","x":1}}"#;
    assert!(matches!(decode(extra), Err(FrameError::Malformed(_))));
    assert_eq!(
        decode(br#"{"v":1,"msg":{"type":"bye"}}"#)?,
        PairMessage::Bye
    );
    Ok(())
}

#[test]
fn pair_certs_refuse_overwrite_and_lock_down_keys() -> TestResult {
    let dir = TempDir::new("mtls-certs")?;
    let set = certs(&dir, "pki", &["node-a", "node-b"])?;
    assert_eq!(set.nodes.len(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&set.ca_key, &set.nodes.first().ok_or("no node")?.2] {
            let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", path.display());
        }
    }
    assert!(certs(&dir, "pki", &["node-a", "node-b"]).is_err());
    assert!(certs(&dir, "bad", &["not a name"]).is_err());
    assert!(certs(&dir, "dup", &["node-a", "node-a"]).is_err());
    Ok(())
}
