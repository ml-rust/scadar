use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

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

/// Where a claimed item is held until it is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimSource {
    Memory,
    Spill,
    Telemetry,
}

/// Item handed out by [`TwoTierIngestPolicy::claim_next`], not yet settled.
///
/// Settle it with [`TwoTierIngestPolicy::commit_claim`] after delivery or
/// [`TwoTierIngestPolicy::requeue_claim`] after a failed delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "settle the claim with commit_claim or requeue_claim"]
pub struct Claim<T> {
    /// Tier the item was queued in.
    pub tier: IngestTier,
    /// The claimed item.
    pub item: T,
    source: ClaimSource,
}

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
    telemetry_cap: usize,
    critical_cap: usize,
    telemetry: BTreeMap<TagId, T>,
    telemetry_order: VecDeque<TagId>,
    critical: VecDeque<T>,
    spill: S,
    monitor: DegradedMonitor,
    reported_degraded: bool,
    telemetry_coalesced: u64,
    telemetry_evicted: u64,
    critical_spilled: u64,
    critical_spill_failed: u64,
    claim_open: bool,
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
            claim_open: false,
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
        if self.claim_open {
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

    /// Claim the next item in [`Self::pop_next`] order without acknowledging the spill.
    ///
    /// A spilled item stays in the spill until [`Self::commit_claim`], so a crash before the
    /// commit replays it. Memory is not refilled from the spill: once memory drains, critical
    /// items are served from the spill front. One critical claim may be open at a time;
    /// claiming again before settling it returns [`CoreError::IngestClaimOpen`].
    pub fn claim_next(&mut self) -> CoreResult<Option<Claim<T>>> {
        if self.claim_open {
            return Err(CoreError::IngestClaimOpen);
        }
        if let Some(item) = self.critical.pop_front() {
            self.claim_open = true;
            self.evaluate();
            return Ok(Some(Claim {
                tier: IngestTier::Critical,
                item,
                source: ClaimSource::Memory,
            }));
        }
        match self.spill.peek_front() {
            Ok(Some(item)) => {
                self.claim_open = true;
                return Ok(Some(Claim {
                    tier: IngestTier::Critical,
                    item,
                    source: ClaimSource::Spill,
                }));
            }
            Ok(None) => {}
            Err(err) => {
                self.note_spill_failure();
                self.evaluate();
                return Err(err);
            }
        }
        let next = self.telemetry_order.pop_front().and_then(|tag| {
            self.telemetry.remove(&tag).map(|item| Claim {
                tier: IngestTier::Telemetry,
                item,
                source: ClaimSource::Telemetry,
            })
        });
        self.evaluate();
        Ok(next)
    }

    /// Settle a delivered claim; a spilled item is acknowledged in the spill.
    ///
    /// On an acknowledge failure the claim is closed but the item stays at the spill front
    /// and is claimed again, so delivery is at-least-once.
    pub fn commit_claim(&mut self, claim: Claim<T>) -> CoreResult<()> {
        let result = match claim.source {
            ClaimSource::Spill => self.spill.ack_front(),
            ClaimSource::Memory | ClaimSource::Telemetry => Ok(()),
        };
        if claim.source != ClaimSource::Telemetry {
            self.claim_open = false;
        }
        if result.is_err() {
            self.note_spill_failure();
        }
        self.evaluate();
        result
    }

    /// Return an undelivered claim to the front of its queue.
    ///
    /// A memory item goes back to the memory front, which may exceed the critical capacity
    /// by at most one. A spilled item never left the spill. Telemetry is dropped.
    pub fn requeue_claim(&mut self, claim: Claim<T>) {
        match claim.source {
            ClaimSource::Memory => {
                self.critical.push_front(claim.item);
                self.claim_open = false;
            }
            ClaimSource::Spill => self.claim_open = false,
            ClaimSource::Telemetry => {}
        }
        self.evaluate();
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

    fn note_spill_failure(&mut self) {
        self.critical_spill_failed = self.critical_spill_failed.saturating_add(1);
        self.monitor.record_spill_failure();
    }

    fn evaluate(&mut self) {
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
