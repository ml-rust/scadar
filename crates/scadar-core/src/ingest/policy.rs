use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use super::claim::ClaimRound;
use super::degraded::{DegradedMonitor, SystemCondition};
use super::spill::{CriticalSpill, NoSpill};
use super::tier::IngestTier;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Outcome returned when enqueuing an item into [`TwoTierIngestPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestAction {
    /// Item was enqueued in memory without eviction.
    Enqueued,
    /// Telemetry replaced the pending value of the same tag.
    Coalesced,
    /// Oldest pending telemetry tag was evicted to admit a new tag.
    EvictedOldest,
    /// Critical item went to the spill to preserve FIFO order.
    Spilled,
}

/// Critical item refused by the policy, returned intact together with the cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalRejected<T> {
    /// Why the item could not be stored.
    pub error: CoreError,
    /// The refused item, unchanged.
    pub item: T,
}

impl<T> CriticalRejected<T> {
    /// Split into the cause and the refused item.
    #[must_use]
    pub fn into_parts(self) -> (CoreError, T) {
        (self.error, self.item)
    }
}

impl<T> std::fmt::Display for CriticalRejected<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "critical item refused: {}", self.error)
    }
}

impl<T: std::fmt::Debug> std::error::Error for CriticalRejected<T> {}

/// Runtime counters for [`TwoTierIngestPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestStats {
    /// Current pending telemetry tags.
    pub telemetry_len: usize,
    /// Current critical items held in memory.
    pub critical_len: usize,
    /// Current critical items held in the spill.
    pub spill_len: usize,
    /// Cumulative telemetry values replaced by a newer value of the same tag.
    pub telemetry_coalesced: u64,
    /// Cumulative telemetry tags evicted under saturation.
    pub telemetry_evicted: u64,
    /// Cumulative critical items appended to the spill.
    pub critical_spilled: u64,
    /// Cumulative spill operations that failed.
    pub critical_spill_failed: u64,
    /// True while the storage-degraded condition is active.
    pub degraded: bool,
}

/// Two-tier bounded ingest policy: lossless critical FIFO with spill, latest-value telemetry.
///
/// Critical items keep global FIFO order across memory and spill: once the spill holds items,
/// every new critical item is appended to it. [`Self::pop_next`] serves critical before telemetry.
#[derive(Debug, Clone)]
pub struct TwoTierIngestPolicy<T, S: CriticalSpill<T> = NoSpill> {
    pub(super) telemetry_cap: usize,
    pub(super) critical_cap: usize,
    pub(super) telemetry: BTreeMap<TagId, T>,
    pub(super) telemetry_order: VecDeque<TagId>,
    pub(super) critical: VecDeque<T>,
    pub(super) spill: S,
    pub(super) monitor: DegradedMonitor,
    reported_degraded: bool,
    pub(super) telemetry_coalesced: u64,
    pub(super) telemetry_evicted: u64,
    pub(super) critical_spilled: u64,
    critical_spill_failed: u64,
    pub(super) claims: ClaimRound,
}

impl<T> TwoTierIngestPolicy<T, NoSpill> {
    /// Create a policy without a spill; critical overflow is refused with an error.
    pub fn new(telemetry_cap: usize, critical_cap: usize) -> CoreResult<Self> {
        Self::with_spill(telemetry_cap, critical_cap, NoSpill)
    }
}

impl<T, S: CriticalSpill<T>> TwoTierIngestPolicy<T, S> {
    /// Create a policy that overflows critical items into `spill`.
    pub fn with_spill(telemetry_cap: usize, critical_cap: usize, spill: S) -> CoreResult<Self> {
        if telemetry_cap == 0 || critical_cap == 0 {
            return Err(CoreError::ZeroCapacity);
        }
        Ok(Self {
            telemetry_cap,
            critical_cap,
            telemetry: BTreeMap::new(),
            telemetry_order: VecDeque::new(),
            critical: VecDeque::new(),
            spill,
            monitor: DegradedMonitor::default(),
            reported_degraded: false,
            telemetry_coalesced: 0,
            telemetry_evicted: 0,
            critical_spilled: 0,
            critical_spill_failed: 0,
            claims: ClaimRound::default(),
        })
    }

    /// Replace the degraded monitor thresholds.
    #[must_use]
    pub fn with_monitor(mut self, monitor: DegradedMonitor) -> Self {
        self.monitor = monitor;
        self
    }

    /// Enqueue a critical item. On spill failure the item is not stored but handed back in
    /// [`CriticalRejected`], so the caller can retry or escalate; the degraded condition is raised.
    pub fn push_critical(&mut self, item: T) -> Result<IngestAction, Box<CriticalRejected<T>>> {
        let result = if self.spill.is_empty() && self.critical.len() < self.critical_cap {
            self.critical.push_back(item);
            Ok(IngestAction::Enqueued)
        } else {
            match self.spill.append(&item) {
                Ok(()) => {
                    self.critical_spilled = self.critical_spilled.saturating_add(1);
                    self.monitor.record_spill_success();
                    Ok(IngestAction::Spilled)
                }
                Err(error) => {
                    self.note_spill_failure();
                    Err(Box::new(CriticalRejected { error, item }))
                }
            }
        };
        self.evaluate();
        result
    }

    /// Enqueue telemetry; a pending value of the same tag is replaced in place.
    pub fn push_telemetry(&mut self, tag_id: TagId, item: T) -> IngestAction {
        let action = if let Some(slot) = self.telemetry.get_mut(&tag_id) {
            *slot = item;
            self.telemetry_coalesced = self.telemetry_coalesced.saturating_add(1);
            IngestAction::Coalesced
        } else {
            let mut action = IngestAction::Enqueued;
            if self.telemetry.len() >= self.telemetry_cap {
                if let Some(oldest) = self.telemetry_order.pop_front() {
                    self.telemetry.remove(&oldest);
                }
                self.telemetry_evicted = self.telemetry_evicted.saturating_add(1);
                action = IngestAction::EvictedOldest;
            }
            self.telemetry.insert(tag_id, item);
            self.telemetry_order.push_back(tag_id);
            action
        };
        self.evaluate();
        action
    }

    /// Pop the next item: critical (memory, then spill order) before telemetry.
    ///
    /// Spilled items are acknowledged as they move into memory, so a crash loses them;
    /// use [`Self::claim_next`] for at-least-once delivery. Refused while a claim is open.
    pub fn pop_next(&mut self) -> CoreResult<Option<(IngestTier, T)>> {
        if self.claims.is_open() {
            return Err(CoreError::IngestClaimOpen);
        }
        if self.critical.is_empty()
            && let Err(err) = self.refill()
        {
            self.evaluate();
            return Err(err);
        }
        if let Some(item) = self.critical.pop_front() {
            // A refill failure is counted and degrades; the popped item must still be served.
            let _ = self.refill();
            self.evaluate();
            return Ok(Some((IngestTier::Critical, item)));
        }
        let next = self.telemetry_order.pop_front().and_then(|tag| {
            self.telemetry
                .remove(&tag)
                .map(|item| (IngestTier::Telemetry, item))
        });
        self.evaluate();
        Ok(next)
    }

    /// Move every critical item held in memory into the spill, ahead of the spilled items.
    ///
    /// Memory items are always older than spilled items: an item enters memory directly only
    /// while the spill is empty, and otherwise only from the spill front. Storing them in
    /// front of the spill therefore keeps global FIFO order, and a restart replays them
    /// before the items spilled earlier. Call it at shutdown when memory items could not be
    /// delivered. Telemetry stays in memory. Returns the number of items moved.
    ///
    /// # Errors
    ///
    /// [`CoreError::IngestClaimOpen`] while a claim is unsettled, or the spill error from
    /// [`CriticalSpill::prepend_batch`]; on error every item stays in memory.
    pub fn spill_memory(&mut self) -> CoreResult<usize> {
        if self.claims.is_open() {
            return Err(CoreError::IngestClaimOpen);
        }
        let moved = self.critical.len();
        if moved == 0 {
            return Ok(0);
        }
        let result = self.spill.prepend_batch(self.critical.make_contiguous());
        if let Err(err) = result {
            self.note_spill_failure();
            self.evaluate();
            return Err(err);
        }
        self.critical.clear();
        self.critical_spilled = self
            .critical_spilled
            .saturating_add(u64::try_from(moved).unwrap_or(u64::MAX));
        self.monitor.record_spill_success();
        self.evaluate();
        Ok(moved)
    }

    /// Return the edge-triggered degraded condition change since the last call.
    pub fn take_condition_change(&mut self) -> Option<SystemCondition> {
        let active = self.monitor.is_active();
        if active == self.reported_degraded {
            return None;
        }
        self.reported_degraded = active;
        Some(self.monitor.condition())
    }

    /// Return current queue lengths, counters, and degraded state.
    #[must_use]
    pub fn stats(&self) -> IngestStats {
        IngestStats {
            telemetry_len: self.telemetry.len(),
            critical_len: self.critical.len(),
            spill_len: self.spill.len(),
            telemetry_coalesced: self.telemetry_coalesced,
            telemetry_evicted: self.telemetry_evicted,
            critical_spilled: self.critical_spilled,
            critical_spill_failed: self.critical_spill_failed,
            degraded: self.monitor.is_active(),
        }
    }

    pub(super) fn note_spill_failure(&mut self) {
        self.critical_spill_failed = self.critical_spill_failed.saturating_add(1);
        self.monitor.record_spill_failure();
    }

    pub(super) fn evaluate(&mut self) {
        let backlog = self.critical.len().saturating_add(self.spill.len());
        self.monitor.evaluate(backlog, self.critical_cap);
    }

    /// Move spill items into memory in order, up to the critical capacity.
    fn refill(&mut self) -> CoreResult<()> {
        while self.critical.len() < self.critical_cap {
            let front = match self.spill.peek_front() {
                Ok(front) => front,
                Err(err) => {
                    self.note_spill_failure();
                    return Err(err);
                }
            };
            let Some(item) = front else {
                return Ok(());
            };
            self.critical.push_back(item);
            if let Err(err) = self.spill.ack_front() {
                // Keep the item only in the spill so it is never delivered twice.
                self.critical.pop_back();
                self.note_spill_failure();
                return Err(err);
            }
        }
        Ok(())
    }
}
