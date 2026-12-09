//! Deterministic per-tick delta fan-out with lossless merge-on-coalesce.
//!
//! The caller owns the timer: call [`DeltaFanout::tick`] every `tick_ms` and
//! [`DeltaFanout::take`] whenever a client socket can accept a frame. No clock,
//! no threads. A client that has not taken its previous frame gets the new
//! changes merged into it (last writer wins per tag), so applying delivered
//! frames in order always reproduces the latest state restricted to its viewport.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use scadar_core::TagId;

use crate::delta::{BinaryDelta, encode_batch};
use crate::error::{HmiError, HmiResult};

/// Smallest accepted tick interval in milliseconds.
pub const MIN_TICK_MS: u32 = 250;
/// Largest accepted tick interval in milliseconds.
pub const MAX_TICK_MS: u32 = 500;

/// Opaque client identifier issued by [`DeltaFanout::register`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u64);

/// Encoded wire frame: a non-empty concatenation of 13-byte deltas in ascending tag order.
pub type Frame = Arc<[u8]>;

/// One frame handed to a client by [`DeltaFanout::take`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// Encoded frame (`len % 13 == 0`, never empty).
    pub frame: Frame,
    /// Tick sequence number at which this frame was last built or merged.
    pub seq: u64,
    /// Number of ticks merged into this frame while it waited untaken.
    pub coalesced: u64,
}

/// Counters describing one [`DeltaFanout::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TickReport {
    /// Sequence number of this tick (first tick is 1).
    pub seq: u64,
    /// Registered clients.
    pub clients: usize,
    /// Distinct viewports among registered clients.
    pub distinct_viewports: usize,
    /// Frames encoded this tick (shared frames count once).
    pub frames_encoded: u64,
    /// Mailboxes that received a new or merged frame this tick.
    pub frames_delivered: u64,
    /// Subset of delivered mailboxes whose previous frame was still untaken.
    pub frames_coalesced: u64,
}

/// Lifetime counters for one client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientStats {
    /// Frames taken by the client.
    pub total_delivered: u64,
    /// Ticks merged into an untaken frame.
    pub total_coalesced: u64,
    /// `seq` of the last taken frame (0 if none yet).
    pub last_taken_seq: u64,
}

#[derive(Debug)]
struct ClientState {
    viewport: BTreeSet<TagId>,
    /// All undelivered changes, including the contents of `frame`.
    pending: BTreeMap<TagId, BinaryDelta>,
    frame: Option<Frame>,
    frame_seq: u64,
    coalesced: u64,
    stats: ClientStats,
}

type Groups = BTreeMap<BTreeSet<TagId>, Vec<ClientId>>;

/// Deterministic delta fan-out engine.
#[derive(Debug)]
pub struct DeltaFanout {
    tick_ms: u32,
    next_id: u64,
    seq: u64,
    latest: BTreeMap<TagId, BinaryDelta>,
    clients: BTreeMap<ClientId, ClientState>,
    groups: Option<Groups>,
}

fn encode_map(map: &BTreeMap<TagId, BinaryDelta>) -> Frame {
    let deltas: Vec<BinaryDelta> = map.values().copied().collect();
    Arc::from(encode_batch(&deltas))
}

fn snapshot(
    latest: &BTreeMap<TagId, BinaryDelta>,
    viewport: &BTreeSet<TagId>,
) -> BTreeMap<TagId, BinaryDelta> {
    viewport
        .iter()
        .filter_map(|tag| latest.get(tag).map(|d| (*tag, *d)))
        .collect()
}

impl DeltaFanout {
    /// Create a fan-out with the given tick interval (`250..=500` ms).
    pub fn new(tick_ms: u32) -> HmiResult<Self> {
        if !(MIN_TICK_MS..=MAX_TICK_MS).contains(&tick_ms) {
            return Err(HmiError::InvalidTickInterval {
                tick_ms,
                min: MIN_TICK_MS,
                max: MAX_TICK_MS,
            });
        }
        Ok(Self {
            tick_ms,
            next_id: 1,
            seq: 0,
            latest: BTreeMap::new(),
            clients: BTreeMap::new(),
            groups: None,
        })
    }

    /// Configured tick interval in milliseconds (the caller drives the timer).
    #[must_use]
    pub const fn tick_ms(&self) -> u32 {
        self.tick_ms
    }

    /// Register a client. Its first delivery is a snapshot of `viewport` from the latest known state.
    pub fn register(&mut self, viewport: BTreeSet<TagId>) -> HmiResult<ClientId> {
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(HmiError::ClientIdOverflow)?;
        let id = ClientId(self.next_id);
        self.next_id = next;
        let pending = snapshot(&self.latest, &viewport);
        self.clients.insert(
            id,
            ClientState {
                viewport,
                pending,
                frame: None,
                frame_seq: 0,
                coalesced: 0,
                stats: ClientStats::default(),
            },
        );
        self.groups = None;
        Ok(id)
    }

    /// Replace a client's viewport. Any untaken frame is dropped and the next delivery is a full snapshot.
    pub fn set_viewport(&mut self, id: ClientId, viewport: BTreeSet<TagId>) -> HmiResult<()> {
        let client = self
            .clients
            .get_mut(&id)
            .ok_or(HmiError::UnknownClient { client_id: id.0 })?;
        client.pending = snapshot(&self.latest, &viewport);
        client.viewport = viewport;
        client.frame = None;
        client.coalesced = 0;
        self.groups = None;
        Ok(())
    }

    /// Remove a client and discard its mailbox.
    pub fn unregister(&mut self, id: ClientId) -> HmiResult<()> {
        self.clients
            .remove(&id)
            .ok_or(HmiError::UnknownClient { client_id: id.0 })?;
        self.groups = None;
        Ok(())
    }

    /// Number of registered clients.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Advance one tick with the full current sample set.
    ///
    /// Tags absent from `samples` keep their previous state. Non-finite values are skipped
    /// (they cannot be decoded). Changes are detected against the previous snapshot by
    /// `f64::to_bits` plus quality byte. The sequence number saturates at `u64::MAX`.
    pub fn tick(&mut self, samples: &BTreeMap<TagId, BinaryDelta>) -> TickReport {
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let changes = self.detect_changes(samples);
        let groups = match self.groups.take() {
            Some(groups) => groups,
            None => self.build_groups(),
        };
        let mut report = TickReport {
            seq,
            clients: self.clients.len(),
            distinct_viewports: groups.len(),
            ..TickReport::default()
        };
        for (viewport, ids) in &groups {
            let delta: BTreeMap<TagId, BinaryDelta> = changes
                .iter()
                .filter(|(tag, _)| viewport.contains(tag))
                .map(|(tag, d)| (*tag, *d))
                .collect();
            let mut shared: Option<Frame> = None;
            for id in ids {
                let Some(client) = self.clients.get_mut(id) else {
                    continue;
                };
                let fresh = client.pending.is_empty();
                let had_frame = client.frame.is_some();
                if delta.is_empty() && (had_frame || fresh) {
                    continue;
                }
                if fresh {
                    let frame = match &shared {
                        Some(frame) => Arc::clone(frame),
                        None => {
                            let frame = encode_map(&delta);
                            report.frames_encoded = report.frames_encoded.saturating_add(1);
                            shared = Some(Arc::clone(&frame));
                            frame
                        }
                    };
                    client.pending.clone_from(&delta);
                    client.frame = Some(frame);
                } else {
                    client.pending.extend(&delta);
                    client.frame = Some(encode_map(&client.pending));
                    report.frames_encoded = report.frames_encoded.saturating_add(1);
                    if had_frame {
                        client.coalesced = client.coalesced.saturating_add(1);
                        client.stats.total_coalesced =
                            client.stats.total_coalesced.saturating_add(1);
                        report.frames_coalesced = report.frames_coalesced.saturating_add(1);
                    }
                }
                client.frame_seq = seq;
                report.frames_delivered = report.frames_delivered.saturating_add(1);
            }
        }
        self.groups = Some(groups);
        report
    }

    /// Take the client's waiting frame, if any.
    pub fn take(&mut self, id: ClientId) -> HmiResult<Option<Delivery>> {
        let client = self
            .clients
            .get_mut(&id)
            .ok_or(HmiError::UnknownClient { client_id: id.0 })?;
        let Some(frame) = client.frame.take() else {
            return Ok(None);
        };
        let delivery = Delivery {
            frame,
            seq: client.frame_seq,
            coalesced: client.coalesced,
        };
        client.pending.clear();
        client.coalesced = 0;
        client.stats.total_delivered = client.stats.total_delivered.saturating_add(1);
        client.stats.last_taken_seq = delivery.seq;
        Ok(Some(delivery))
    }

    /// Lifetime counters for a client.
    pub fn stats(&self, id: ClientId) -> HmiResult<ClientStats> {
        self.clients
            .get(&id)
            .map(|client| client.stats)
            .ok_or(HmiError::UnknownClient { client_id: id.0 })
    }

    fn detect_changes(
        &mut self,
        samples: &BTreeMap<TagId, BinaryDelta>,
    ) -> BTreeMap<TagId, BinaryDelta> {
        let mut changes = BTreeMap::new();
        for (tag, sample) in samples {
            if !sample.value.is_finite() {
                continue;
            }
            let norm = BinaryDelta::new(tag.0, sample.value, sample.quality);
            let same = self.latest.get(tag).is_some_and(|prev| {
                prev.value.to_bits() == norm.value.to_bits()
                    && prev.quality.to_u8() == norm.quality.to_u8()
            });
            if !same {
                self.latest.insert(*tag, norm);
                changes.insert(*tag, norm);
            }
        }
        changes
    }

    fn build_groups(&self) -> Groups {
        let mut groups = Groups::new();
        for (id, client) in &self.clients {
            groups.entry(client.viewport.clone()).or_default().push(*id);
        }
        groups
    }
}

#[cfg(test)]
mod tests;
