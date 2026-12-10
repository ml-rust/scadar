//! Leader side of alarm state replication on one `mtls` pair connection.
//!
//! Once the standby has sent `AlarmSyncRequest` and while this node leads, the connection
//! sends a whole snapshot (chunked to stay well under the frame limit), then the queued
//! changes. Taking the lead, or a resync after a full change queue, starts over with a
//! snapshot. Changes already covered by the last snapshot are skipped.

use std::io::Write;

use scadar_core::HaRole;

use super::ha_frame::{FrameError, MAX_FRAME, PairMessage, send};
use super::ha_replica::ReplicaHub;
use crate::engine::{AlarmStateDelta, PeerView};

/// Payload bytes of records or changes per frame; the rest is envelope room.
const CHUNK_BUDGET: usize = MAX_FRAME - 4_096;
/// Most queued changes taken per pump.
const MAX_DRAIN: usize = 4_096;

/// Encoded size of `item`, with one byte for the separating comma.
fn size_of<T: serde::Serialize>(item: &T) -> usize {
    serde_json::to_vec(item)
        .map_or(CHUNK_BUDGET, |v| v.len())
        .saturating_add(1)
}

/// Split `items` into runs whose encoded size stays within [`CHUNK_BUDGET`]; an item too
/// large on its own forms its own run (and fails to encode).
fn chunks<T: serde::Serialize>(items: Vec<T>) -> Vec<Vec<T>> {
    let mut out: Vec<Vec<T>> = Vec::new();
    let mut current = Vec::new();
    let mut used = 0_usize;
    for item in items {
        let size = size_of(&item);
        if !current.is_empty() && used.saturating_add(size) > CHUNK_BUDGET {
            out.push(std::mem::take(&mut current));
            used = 0;
        }
        used = used.saturating_add(size);
        current.push(item);
    }
    if !current.is_empty() || out.is_empty() {
        out.push(current);
    }
    out
}

/// Replication state of one connection.
pub(super) struct Pusher<'a> {
    hub: &'a ReplicaHub,
    generation: Option<u64>,
    leading: bool,
    snapshot_due: bool,
    sent_seq: u64,
}

impl<'a> Pusher<'a> {
    /// Idle until the standby asks.
    pub(super) const fn new(hub: &'a ReplicaHub) -> Self {
        Self {
            hub,
            generation: None,
            leading: false,
            snapshot_due: false,
            sent_seq: 0,
        }
    }

    /// The standby asked for the whole state.
    pub(super) fn request(&mut self) {
        if self.generation.is_none() {
            self.generation = Some(self.hub.claim());
        }
        self.snapshot_due = true;
    }

    /// Send what is due while `view` says this node leads.
    pub(super) fn pump<W: Write>(
        &mut self,
        w: &mut W,
        view: &PeerView,
        now_ms: i64,
    ) -> Result<(), FrameError> {
        let Some(generation) = self.generation else {
            return Ok(());
        };
        if view.role != HaRole::Active {
            self.leading = false;
            return Ok(());
        }
        if !self.hub.owns(generation) {
            return Ok(());
        }
        if !self.leading {
            self.leading = true;
            self.snapshot_due = true;
        }
        if self.hub.take_resync() {
            self.hub.count_resync();
            self.snapshot_due = true;
        }
        if self.snapshot_due {
            self.snapshot_due = false;
            return self.send_snapshot(w, view.term, now_ms);
        }
        let deltas: Vec<AlarmStateDelta> = self
            .hub
            .drain(MAX_DRAIN)
            .into_iter()
            .filter(|d| d.seq > self.sent_seq)
            .collect();
        if let Some(top) = deltas.last().map(|d| d.seq) {
            for deltas in chunks(deltas) {
                let msg = PairMessage::AlarmDeltas {
                    term: view.term,
                    deltas,
                };
                send(w, &msg)?;
            }
            self.sent_seq = top;
        }
        Ok(())
    }

    fn send_snapshot<W: Write>(
        &mut self,
        w: &mut W,
        term: u64,
        now_ms: i64,
    ) -> Result<(), FrameError> {
        // Drain first: anything queued after this is either newer than the snapshot or
        // skipped by its sequence.
        self.hub.drain(usize::MAX);
        let (seq, records) = self.hub.snapshot();
        let parts = chunks(records);
        let count = parts.len();
        for (index, records) in parts.into_iter().enumerate() {
            let msg = PairMessage::AlarmSnapshot {
                term,
                seq,
                at_ms: now_ms,
                part: u32::try_from(index).unwrap_or(u32::MAX),
                last: index.saturating_add(1) == count,
                records,
            };
            send(w, &msg)?;
        }
        self.sent_seq = seq;
        Ok(())
    }
}

impl Drop for Pusher<'_> {
    fn drop(&mut self) {
        if let Some(generation) = self.generation {
            self.hub.release(generation);
        }
    }
}
