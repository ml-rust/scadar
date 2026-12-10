//! Hand-off of operator alarm state from the engine thread to the pair connection that
//! replicates it to the standby.
//!
//! The engine thread keeps a mirror of every record (snapshots are cut from it) and queues
//! each change on a bounded channel without waiting. A full channel sets "resync needed",
//! and the connection then sends a whole snapshot instead of the lost changes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Mutex, PoisonError};

use serde::Serialize;

use crate::engine::{AlarmStateDelta, AlarmStateRecord};

/// Changes queued for the pair connection before a resync is needed.
pub(super) const REPLICA_QUEUE_DEPTH: usize = 1_024;

/// Alarm state replication in the health report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ReplicationHealth {
    /// Replication sequence this node holds.
    pub seq: u64,
    /// Delay between a change on the leader and its arrival here, at the last arrival, in
    /// milliseconds; 0 on a node that has not received any.
    pub lag_ms: u64,
    /// Whole snapshots sent or asked for because changes were lost on the way.
    pub resyncs: u64,
}

#[derive(Debug, Default)]
struct Book {
    records: BTreeMap<String, AlarmStateRecord>,
    seq: u64,
}

/// Shared between the engine thread and the pair connection threads.
#[derive(Debug)]
pub(super) struct ReplicaHub {
    book: Mutex<Book>,
    tx: SyncSender<AlarmStateDelta>,
    rx: Mutex<Receiver<AlarmStateDelta>>,
    resync: AtomicBool,
    attached: AtomicBool,
    owner: AtomicU64,
    seq: AtomicU64,
    lag_ms: AtomicU64,
    resyncs: AtomicU64,
}

impl Default for ReplicaHub {
    fn default() -> Self {
        Self::with_capacity(REPLICA_QUEUE_DEPTH)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ReplicaHub {
    /// Hub whose change queue holds `depth` changes.
    pub(super) fn with_capacity(depth: usize) -> Self {
        let (tx, rx) = sync_channel(depth.max(1));
        Self {
            book: Mutex::new(Book::default()),
            tx,
            rx: Mutex::new(rx),
            resync: AtomicBool::new(false),
            attached: AtomicBool::new(false),
            owner: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            lag_ms: AtomicU64::new(0),
            resyncs: AtomicU64::new(0),
        }
    }

    /// Record one step's changes; a leader also queues them for an attached standby.
    /// Never waits: a full queue marks a resync instead.
    pub(super) fn publish(&self, deltas: Vec<AlarmStateDelta>, leader: bool) {
        if deltas.is_empty() {
            return;
        }
        {
            let mut book = lock(&self.book);
            for d in &deltas {
                book.records.insert(d.record.tag.clone(), d.record.clone());
                book.seq = d.seq;
            }
        }
        if !leader || !self.attached.load(Ordering::Acquire) || self.resync.load(Ordering::Acquire)
        {
            return;
        }
        for d in deltas {
            if self.tx.try_send(d).is_err() {
                self.resync.store(true, Ordering::Release);
                return;
            }
        }
    }

    /// Every record and the sequence they reflect.
    pub(super) fn snapshot(&self) -> (u64, Vec<AlarmStateRecord>) {
        let book = lock(&self.book);
        (book.seq, book.records.values().cloned().collect())
    }

    /// Make the calling connection the only consumer; returns its generation. Changes
    /// queued before are dropped: the new consumer starts from a snapshot.
    pub(super) fn claim(&self) -> u64 {
        let generation = self.owner.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        self.attached.store(true, Ordering::Release);
        self.resync.store(false, Ordering::Release);
        self.drain(usize::MAX);
        generation
    }

    /// True while `generation` is the current consumer.
    pub(super) fn owns(&self, generation: u64) -> bool {
        self.owner.load(Ordering::Acquire) == generation
    }

    /// The consumer `generation` stops; nothing is queued until the next claim.
    pub(super) fn release(&self, generation: u64) {
        if self.owns(generation) {
            self.attached.store(false, Ordering::Release);
        }
    }

    /// True once after the queue overflowed.
    pub(super) fn take_resync(&self) -> bool {
        self.resync.swap(false, Ordering::AcqRel)
    }

    /// Up to `max` queued changes, oldest first.
    pub(super) fn drain(&self, max: usize) -> Vec<AlarmStateDelta> {
        let rx = lock(&self.rx);
        rx.try_iter().take(max).collect()
    }

    /// Store the sequence the engine holds.
    pub(super) fn note_seq(&self, seq: u64) {
        self.seq.store(seq, Ordering::Release);
    }

    /// Store the delay of the last change received.
    pub(super) fn note_lag(&self, lag_ms: u64) {
        self.lag_ms.store(lag_ms, Ordering::Release);
    }

    /// Count one resync.
    pub(super) fn count_resync(&self) {
        self.resyncs.fetch_add(1, Ordering::AcqRel);
    }

    /// Replication section of the health report.
    pub(super) fn health(&self) -> ReplicationHealth {
        ReplicationHealth {
            seq: self.seq.load(Ordering::Acquire),
            lag_ms: self.lag_ms.load(Ordering::Acquire),
            resyncs: self.resyncs.load(Ordering::Acquire),
        }
    }
}
