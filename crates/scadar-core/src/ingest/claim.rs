use super::policy::TwoTierIngestPolicy;
use super::spill::CriticalSpill;
use super::tier::IngestTier;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Largest number of items one [`TwoTierIngestPolicy::claim_batch`] call claims.
///
/// Bounds the work of one batch, including the requeue insertion of memory claims.
pub const MAX_CLAIM_BATCH: usize = 1024;

/// Where a claimed item is held until it is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimSource {
    Memory,
    Spill,
    Telemetry,
}

/// Item handed out by [`TwoTierIngestPolicy::claim_next`] or
/// [`TwoTierIngestPolicy::claim_batch`], not yet settled.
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
    round: u64,
    index: usize,
    tag: Option<TagId>,
}

/// Bookkeeping for the critical claims handed out by one claim call.
#[derive(Debug, Clone)]
pub(super) struct ClaimRound {
    round: u64,
    open_memory: usize,
    open_spill: usize,
    spill_committed: usize,
    spill_floor: usize,
    memory_requeued: Vec<usize>,
}

impl Default for ClaimRound {
    fn default() -> Self {
        Self {
            round: 0,
            open_memory: 0,
            open_spill: 0,
            spill_committed: 0,
            spill_floor: usize::MAX,
            memory_requeued: Vec::new(),
        }
    }
}

impl ClaimRound {
    /// True while any critical claim of the current round is unsettled.
    pub(super) const fn is_open(&self) -> bool {
        self.open_memory > 0 || self.open_spill > 0
    }

    /// Start a new round; settled state of the previous round is discarded.
    fn begin(&mut self) -> u64 {
        // Wrapping, not saturating: a saturated counter would let stale claims match.
        let round = self.round.wrapping_add(1);
        *self = Self {
            round,
            ..Self::default()
        };
        round
    }

    fn current(&self, round: u64) -> bool {
        self.round == round
    }

    /// Bar every spill claim at or after `index` from committing in this round.
    fn block_spill_from(&mut self, index: usize) {
        self.spill_floor = self.spill_floor.min(index);
    }
}

impl<T, S: CriticalSpill<T>> TwoTierIngestPolicy<T, S> {
    /// Claim the next item in [`Self::pop_next`] order without acknowledging the spill.
    ///
    /// Same as [`Self::claim_batch`] with `max = 1`.
    pub fn claim_next(&mut self) -> CoreResult<Option<Claim<T>>> {
        Ok(self.claim_batch(1)?.pop())
    }

    /// Claim up to `max` items, at most [`MAX_CLAIM_BATCH`], in delivery order without
    /// acknowledging the spill.
    ///
    /// Order is critical memory items, then spilled items from the spill front, then
    /// telemetry; telemetry is claimed only when no critical item is left unclaimed. Spilled
    /// items stay in the spill until [`Self::commit_claim`], so a crash before the commit
    /// replays them. Memory is not refilled from the spill. One claim round may be open at
    /// a time: claiming again before every critical claim is settled returns
    /// [`CoreError::IngestClaimOpen`]. New items may be pushed while a round is open.
    ///
    /// Settle a delivered prefix with [`Self::commit_batch`] first, then the rest with
    /// [`Self::requeue_batch`]; global critical FIFO order is then preserved.
    pub fn claim_batch(&mut self, max: usize) -> CoreResult<Vec<Claim<T>>> {
        if self.claims.is_open() {
            return Err(CoreError::IngestClaimOpen);
        }
        let max = max.min(MAX_CLAIM_BATCH);
        let round = self.claims.begin();
        let mut out = Vec::new();
        while out.len() < max {
            let Some(item) = self.critical.pop_front() else {
                break;
            };
            out.push(Claim {
                tier: IngestTier::Critical,
                item,
                source: ClaimSource::Memory,
                round,
                index: self.claims.open_memory,
                tag: None,
            });
            self.claims.open_memory = self.claims.open_memory.saturating_add(1);
        }
        let room = max.saturating_sub(out.len());
        let mut critical_left = !self.critical.is_empty();
        if room > 0 && !critical_left {
            match self.spill.peek_front_n(room) {
                Ok(items) => {
                    for item in items.into_iter().take(room) {
                        out.push(Claim {
                            tier: IngestTier::Critical,
                            item,
                            source: ClaimSource::Spill,
                            round,
                            index: self.claims.open_spill,
                            tag: None,
                        });
                        self.claims.open_spill = self.claims.open_spill.saturating_add(1);
                    }
                    critical_left = self.claims.open_spill < self.spill.len();
                }
                Err(err) => {
                    self.note_spill_failure();
                    if out.is_empty() {
                        self.evaluate();
                        return Err(err);
                    }
                    critical_left = true;
                }
            }
        }
        if !critical_left {
            self.claim_telemetry(round, max, &mut out);
        }
        self.evaluate();
        Ok(out)
    }

    /// Settle a delivered claim; a spilled item is acknowledged in the spill.
    ///
    /// Spilled claims must be committed in claim order and before any later spilled claim
    /// of the round is requeued; otherwise [`CoreError::IngestClaimOutOfOrder`] is returned
    /// and the item stays in the spill. On an acknowledge failure the item also stays at the
    /// spill front and is claimed again, so delivery is at-least-once.
    pub fn commit_claim(&mut self, claim: Claim<T>) -> CoreResult<()> {
        let result = self.commit_one(claim);
        self.evaluate();
        result
    }

    /// Commit `claims` in order; returns the first error.
    ///
    /// After a spill acknowledge failure, later spilled claims are released unacknowledged
    /// and replayed by the next claim.
    pub fn commit_batch(&mut self, claims: Vec<Claim<T>>) -> CoreResult<()> {
        let mut first_err = None;
        for claim in claims {
            if first_err.is_some() && claim.source == ClaimSource::Spill {
                self.requeue_one(claim);
                continue;
            }
            if let Err(err) = self.commit_one(claim) {
                first_err.get_or_insert(err);
            }
        }
        self.evaluate();
        first_err.map_or(Ok(()), Err)
    }

    /// Return an undelivered claim to its queue.
    ///
    /// A memory item goes back to the memory front at its original position among requeued
    /// items, which may exceed the critical capacity by up to the batch size. A spilled item
    /// never left the spill. Telemetry goes back to the front unless a newer value of its tag
    /// is pending or the telemetry tier is full; it is then counted as coalesced or evicted.
    pub fn requeue_claim(&mut self, claim: Claim<T>) {
        self.requeue_one(claim);
        self.evaluate();
    }

    /// Requeue `claims`, keeping their original order at the queue fronts.
    pub fn requeue_batch(&mut self, claims: Vec<Claim<T>>) {
        for claim in claims.into_iter().rev() {
            self.requeue_one(claim);
        }
        self.evaluate();
    }

    fn claim_telemetry(&mut self, round: u64, max: usize, out: &mut Vec<Claim<T>>) {
        while out.len() < max {
            let Some(tag) = self.telemetry_order.pop_front() else {
                return;
            };
            if let Some(item) = self.telemetry.remove(&tag) {
                out.push(Claim {
                    tier: IngestTier::Telemetry,
                    item,
                    source: ClaimSource::Telemetry,
                    round,
                    index: 0,
                    tag: Some(tag),
                });
            }
        }
    }

    fn commit_one(&mut self, claim: Claim<T>) -> CoreResult<()> {
        let current = self.claims.current(claim.round);
        match claim.source {
            ClaimSource::Telemetry => Ok(()),
            ClaimSource::Memory => {
                if current {
                    self.claims.open_memory = self.claims.open_memory.saturating_sub(1);
                }
                Ok(())
            }
            ClaimSource::Spill => self.commit_spill(current, claim.index),
        }
    }

    fn commit_spill(&mut self, current: bool, index: usize) -> CoreResult<()> {
        if !current {
            return Err(CoreError::IngestClaimOutOfOrder);
        }
        self.claims.open_spill = self.claims.open_spill.saturating_sub(1);
        if index != self.claims.spill_committed || index >= self.claims.spill_floor {
            self.claims.block_spill_from(index);
            return Err(CoreError::IngestClaimOutOfOrder);
        }
        if let Err(err) = self.spill.ack_front() {
            self.claims.block_spill_from(index);
            self.note_spill_failure();
            return Err(err);
        }
        self.claims.spill_committed = self.claims.spill_committed.saturating_add(1);
        Ok(())
    }

    fn requeue_one(&mut self, claim: Claim<T>) {
        let current = self.claims.current(claim.round);
        match claim.source {
            ClaimSource::Memory if current && self.claims.open_memory > 0 => {
                self.claims.open_memory = self.claims.open_memory.saturating_sub(1);
                let requeued = &mut self.claims.memory_requeued;
                let pos = requeued.iter().filter(|&&i| i < claim.index).count();
                requeued.push(claim.index);
                let at = pos.min(self.critical.len());
                self.critical.insert(at, claim.item);
            }
            ClaimSource::Memory => self.critical.push_front(claim.item),
            ClaimSource::Spill => {
                if current {
                    self.claims.open_spill = self.claims.open_spill.saturating_sub(1);
                    self.claims.block_spill_from(claim.index);
                }
            }
            ClaimSource::Telemetry => self.requeue_telemetry(claim.tag, claim.item),
        }
    }

    fn requeue_telemetry(&mut self, tag: Option<TagId>, item: T) {
        let Some(tag) = tag else {
            return;
        };
        if self.telemetry.contains_key(&tag) {
            self.telemetry_coalesced = self.telemetry_coalesced.saturating_add(1);
        } else if self.telemetry.len() >= self.telemetry_cap {
            self.telemetry_evicted = self.telemetry_evicted.saturating_add(1);
        } else {
            self.telemetry.insert(tag, item);
            self.telemetry_order.push_front(tag);
        }
    }
}
