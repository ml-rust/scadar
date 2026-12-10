//! Alarm state replication over the `mtls` pair link: capability negotiation, snapshot
//! and changes, chunking, and the resync after a full change queue.

use std::io::Cursor;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use scadar_core::HaRole;

use super::pair_link::{Res, Server, TIMEOUT, certs, serve, soon, tls};
use super::support::{TempDir, TestResult};
use crate::engine::{AlarmStateDelta, AlarmStateRecord, AlarmStateSync, EngineInput, PeerView};
use crate::host::ha_frame::{
    FrameError, FrameReader, MAX_FRAME, PAIR_WIRE_VERSION, PairMessage, send,
};
use crate::host::ha_link::PeerLink;
use crate::host::ha_mtls::{MtlsLink, MtlsTarget};
use crate::host::ha_push::Pusher;
use crate::host::ha_receive::ReplicaReceiver;
use crate::host::ha_replica::ReplicaHub;
use crate::host::ha_tls::{PairTls, TlsStream};
use scadar_drivers::SystemClock;

fn delta(seq: u64, tag: &str, reason_len: usize) -> AlarmStateDelta {
    let mut record = AlarmStateRecord::normal(tag.to_owned());
    record.acked = seq.is_multiple_of(2);
    record.ack_by = Some("r".repeat(reason_len));
    AlarmStateDelta {
        seq,
        at_ms: 1,
        record,
    }
}

fn view(role: HaRole) -> PeerView {
    PeerView {
        node_id: "node-b".to_owned(),
        role,
        term: 3,
        lease_expires_at_ms: Some(i64::MAX),
        eligible: true,
        priority: 0,
    }
}

/// Every message in `bytes`, checking each frame stays within the limit.
fn frames(bytes: &[u8]) -> Res<Vec<PairMessage>> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some(head) = rest.get(..4) {
        let len = usize::try_from(u32::from_be_bytes(head.try_into()?))?;
        assert!(len <= MAX_FRAME);
        let end = len.saturating_add(4);
        let frame = rest.get(..end).ok_or("short frame")?;
        let mut reader = FrameReader::default();
        out.push(reader.read(&mut Cursor::new(frame), soon(TIMEOUT)?, None)?);
        rest = rest.get(end..).ok_or("short frame")?;
    }
    Ok(out)
}

#[test]
fn full_queue_turns_into_a_chunked_snapshot() -> TestResult {
    let hub = ReplicaHub::with_capacity(2);
    let mut pusher = Pusher::new(&hub);
    let mut wire = Vec::new();
    // Not asked yet: nothing is sent.
    pusher.pump(&mut wire, &view(HaRole::Active), 5)?;
    assert!(wire.is_empty());
    pusher.request();
    pusher.pump(&mut wire, &view(HaRole::Active), 5)?;
    assert!(matches!(
        frames(&wire)?.as_slice(),
        [PairMessage::AlarmSnapshot {
            seq: 0,
            part: 0,
            last: true,
            ..
        }]
    ));
    wire.clear();

    hub.publish(vec![delta(1, "T1", 1)], true);
    pusher.pump(&mut wire, &view(HaRole::Active), 6)?;
    assert!(matches!(
        frames(&wire)?.as_slice(),
        [PairMessage::AlarmDeltas { term: 3, deltas }] if deltas.len() == 1
    ));
    wire.clear();

    // 100 records of about 1 KiB overflow the 2-change queue and a 64 KiB frame.
    let many: Vec<_> = (2..102)
        .map(|i| delta(i, &format!("T{i}"), 1_000))
        .collect();
    hub.publish(many, true);
    pusher.pump(&mut wire, &view(HaRole::Active), 7)?;
    let sent = frames(&wire)?;
    assert!(sent.len() >= 2, "{} frames", sent.len());
    let mut records = 0;
    for (index, msg) in sent.iter().enumerate() {
        let PairMessage::AlarmSnapshot {
            seq,
            part,
            last,
            records: r,
            ..
        } = msg
        else {
            return Err("resync sent changes instead of a snapshot".into());
        };
        assert_eq!(*seq, 101);
        assert_eq!(usize::try_from(*part)?, index);
        assert_eq!(*last, index + 1 == sent.len());
        records += r.len();
    }
    assert_eq!(records, 101);
    assert_eq!(hub.health().resyncs, 1);

    // A standby leader sends nothing.
    wire.clear();
    hub.publish(vec![delta(102, "T1", 1)], false);
    pusher.pump(&mut wire, &view(HaRole::Standby), 8)?;
    assert!(wire.is_empty());
    Ok(())
}

fn leading_server(set: &crate::host::PairCertFiles) -> Res<Server> {
    let server = serve(&tls(set, "node-b", set, "node-a")?)?;
    server.state.ha.publish(view(HaRole::Active));
    server
        .state
        .replica
        .publish(vec![delta(1, "FLOW", 4)], true);
    Ok(server)
}

fn replicating_link(tls: PairTls, server: &Server) -> Res<(MtlsLink, Receiver<EngineInput>)> {
    let (tx, rx) = sync_channel(16);
    let link = MtlsLink::new(MtlsTarget {
        tls,
        addr: server.addr()?.to_string(),
        addr_override: None,
        node_id: "node-a".to_owned(),
        peer_id: "node-b".to_owned(),
        poll_ms: 100,
        max_skew_ms: 1_000,
        clock: Arc::new(SystemClock),
        replica: Some(ReplicaReceiver::new(
            tx,
            Arc::clone(&server.state),
            Arc::new(SystemClock),
        )),
    });
    Ok((link, rx))
}

fn next_sync(link: &mut MtlsLink, rx: &Receiver<EngineInput>) -> Res<AlarmStateSync> {
    let stop = AtomicBool::new(false);
    let until = soon(TIMEOUT)?;
    while Instant::now() < until {
        if let Ok(EngineInput::AlarmState(sync)) = rx.try_recv() {
            return Ok(sync);
        }
        link.pump(soon(Duration::from_millis(50))?, &stop);
    }
    Err("no replicated state".into())
}

#[test]
fn standby_link_gets_snapshot_then_changes() -> TestResult {
    let dir = TempDir::new("repl-link")?;
    let set = certs(&dir, "pki", &["node-a", "node-b"])?;
    let server = leading_server(&set)?;
    let (mut link, rx) = replicating_link(tls(&set, "node-a", &set, "node-b")?, &server)?;
    assert_eq!(link.fetch(TIMEOUT)?.role, HaRole::Active);
    match next_sync(&mut link, &rx)? {
        AlarmStateSync::Snapshot { term, seq, records } => {
            assert_eq!((term, seq), (3, 1));
            assert_eq!(records.first().map(|r| r.tag.as_str()), Some("FLOW"));
        }
        other => return Err(format!("expected a snapshot, got {other:?}").into()),
    }
    server
        .state
        .replica
        .publish(vec![delta(2, "FLOW", 4)], true);
    match next_sync(&mut link, &rx)? {
        AlarmStateSync::Deltas { term: 3, deltas } => {
            assert_eq!(deltas.iter().map(|d| d.seq).collect::<Vec<_>>(), vec![2]);
        }
        other => return Err(format!("expected changes, got {other:?}").into()),
    }
    // The lease poll still works with replication on the same link.
    assert_eq!(link.fetch(TIMEOUT)?.term, 3);
    link.close();
    Ok(())
}

#[test]
fn peer_without_the_capability_gets_no_replication_frames() -> TestResult {
    let dir = TempDir::new("repl-nocap")?;
    let set = certs(&dir, "pki", &["node-a", "node-b"])?;
    let server = leading_server(&set)?;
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
    match reader.read(&mut stream, until, None)? {
        PairMessage::Hello { caps, .. } => assert!(caps.is_empty()),
        other => return Err(format!("expected hello, got {other:?}").into()),
    }
    // Asking anyway is refused: the link closes.
    send(&mut stream, &PairMessage::AlarmSyncRequest)?;
    match reader.read(&mut stream, until, None) {
        Ok(PairMessage::Bye) | Err(FrameError::Closed | FrameError::Io(_)) => {}
        other => return Err(format!("sync request accepted: {other:?}").into()),
    }

    // While a replicating standby is attached and changes flow, a connection without the
    // capability still hears only lease replies.
    let (mut link, rx) = replicating_link(tls(&set, "node-a", &set, "node-b")?, &server)?;
    link.fetch(TIMEOUT)?;
    drop(rx);
    let sock = TcpStream::connect(server.addr()?)?;
    sock.set_read_timeout(Some(Duration::from_millis(20)))?;
    let client_tls = tls(&set, "node-a", &set, "node-b")?;
    let conn = ClientConnection::new(Arc::clone(&client_tls.client), client_tls.peer_name)?;
    let mut stream = TlsStream::new(conn, sock);
    let until = soon(TIMEOUT)?;
    stream.handshake(until, None)?;
    send(&mut stream, &hello)?;
    let mut reader = FrameReader::default();
    assert!(matches!(
        reader.read(&mut stream, until, None)?,
        PairMessage::Hello { .. }
    ));
    server
        .state
        .replica
        .publish(vec![delta(9, "FLOW", 4)], true);
    send(
        &mut stream,
        &PairMessage::LeaseRequest {
            nonce: "00".to_owned(),
        },
    )?;
    assert!(matches!(
        reader.read(&mut stream, until, None)?,
        PairMessage::Lease(_)
    ));
    let quiet = soon(Duration::from_millis(300))?;
    assert!(matches!(
        reader.read(&mut stream, quiet, None),
        Err(FrameError::Timeout)
    ));
    link.close();
    Ok(())
}
