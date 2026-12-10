//! Standby side of alarm state replication: reassembles snapshot chunks, hands snapshots
//! and changes to the engine, and notes when a resync is needed.

use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use super::ha_frame::PairMessage;
use super::ha_link::now_ms;
use super::health::HealthState;
use crate::engine::{AlarmStateRecord, AlarmStateSync, EngineInput};
use scadar_drivers::Clock;

/// Most records one snapshot may carry; a larger one is dropped.
const MAX_SNAPSHOT_RECORDS: usize = 200_000;
/// Longest wait for room in the engine queue before a change is given up and a resync
/// asked for.
const DELIVER_WAIT: Duration = Duration::from_secs(1);
/// Sleep between two tries to queue for the engine.
const DELIVER_RETRY: Duration = Duration::from_millis(5);

struct Partial {
    term: u64,
    seq: u64,
    at_ms: i64,
    next: u32,
    records: Vec<AlarmStateRecord>,
}

/// Replication receiver of one `mtls` link.
pub(super) struct ReplicaReceiver {
    inputs: SyncSender<EngineInput>,
    state: Arc<HealthState>,
    clock: Arc<dyn Clock>,
    partial: Option<Partial>,
    resync: bool,
}

impl ReplicaReceiver {
    /// Receiver feeding `inputs`, recording lag and resyncs in `state`.
    pub(super) fn new(
        inputs: SyncSender<EngineInput>,
        state: Arc<HealthState>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            inputs,
            state,
            clock,
            partial: None,
            resync: false,
        }
    }

    /// Forget a half-received snapshot; the next connection starts with a fresh one.
    pub(super) fn reset(&mut self) {
        self.partial = None;
        self.resync = false;
    }

    /// True once after a change was lost; the link then asks for a snapshot again.
    pub(super) fn take_resync(&mut self) -> bool {
        let due = self.resync;
        self.resync = false;
        if due {
            self.state.replica.count_resync();
        }
        due
    }

    /// Take a replication message; any other message is handed back.
    pub(super) fn accept(&mut self, msg: PairMessage) -> Option<PairMessage> {
        match msg {
            PairMessage::AlarmSnapshot {
                term,
                seq,
                at_ms,
                part,
                last,
                records,
            } => {
                self.chunk(term, seq, at_ms, part, records);
                if last && let Some(done) = self.partial.take() {
                    self.note_lag(done.at_ms);
                    self.deliver(AlarmStateSync::Snapshot {
                        term: done.term,
                        seq: done.seq,
                        records: done.records,
                    });
                }
                None
            }
            PairMessage::AlarmDeltas { term, deltas } => {
                if let Some(at) = deltas.iter().map(|d| d.at_ms).max() {
                    self.note_lag(at);
                    self.deliver(AlarmStateSync::Deltas { term, deltas });
                }
                None
            }
            other => Some(other),
        }
    }

    fn chunk(
        &mut self,
        term: u64,
        seq: u64,
        at_ms: i64,
        part: u32,
        records: Vec<AlarmStateRecord>,
    ) {
        if part == 0 {
            self.partial = Some(Partial {
                term,
                seq,
                at_ms,
                next: 0,
                records: Vec::new(),
            });
        }
        let fits = self.partial.as_ref().is_some_and(|p| {
            p.term == term
                && p.seq == seq
                && p.next == part
                && p.records.len().saturating_add(records.len()) <= MAX_SNAPSHOT_RECORDS
        });
        if !fits {
            // Out of order or oversized: drop it and wait for the next snapshot.
            self.partial = None;
            return;
        }
        if let Some(p) = self.partial.as_mut() {
            p.next = part.saturating_add(1);
            p.records.extend(records);
        }
    }

    fn note_lag(&self, at_ms: i64) {
        let lag = now_ms(self.clock.as_ref()).saturating_sub(at_ms).max(0);
        self.state.replica.note_lag(u64::try_from(lag).unwrap_or(0));
    }

    /// Queue `sync` for the engine, waiting at most [`DELIVER_WAIT`] for room.
    fn deliver(&mut self, sync: AlarmStateSync) {
        let until = Instant::now()
            .checked_add(DELIVER_WAIT)
            .unwrap_or_else(Instant::now);
        let mut input = EngineInput::AlarmState(sync);
        loop {
            match self.inputs.try_send(input) {
                Ok(()) | Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(back)) => {
                    if Instant::now() >= until {
                        self.resync = true;
                        return;
                    }
                    input = back;
                    thread::sleep(DELIVER_RETRY);
                }
            }
        }
    }
}
