use scadar_core::{
    Claim, CoreError, CriticalRejected, CriticalSpill, IngestAction, IngestStats, IngestTier,
    SystemCondition, TwoTierIngestPolicy,
};

use super::ingest::IngestItem;
use crate::error::StoreResult;
use crate::traits::HistorianSample;

/// Claimed items handed out by [`IngestQueue::claim_batch`], in delivery order.
///
/// Settle every batch: acknowledge the delivered prefix with [`IngestQueue::ack_batch`]
/// first, then return the rest with [`IngestQueue::requeue_batch`].
#[derive(Debug, Default)]
#[must_use = "settle the batch with ack_batch or requeue_batch"]
pub struct Batch {
    claims: Vec<Claim<IngestItem>>,
}

impl Batch {
    /// Number of claimed items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.claims.len()
    }

    /// True when no item was claimed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    /// Iterate the claimed items with their tiers, in delivery order.
    pub fn iter(&self) -> impl Iterator<Item = (IngestTier, &IngestItem)> {
        self.claims.iter().map(|c| (c.tier, &c.item))
    }

    /// Split off the items from position `at` on; `at` past the end yields an empty batch.
    pub fn split_off(&mut self, at: usize) -> Self {
        let at = at.min(self.claims.len());
        Self {
            claims: self.claims.split_off(at),
        }
    }
}

/// Fast, spill-durable ingest queue: the producer side of the ingest path.
///
/// Wraps [`TwoTierIngestPolicy`]; no call performs historian or audit storage I/O, so a
/// storage stall never blocks producers. Only a spill append or acknowledge touches disk.
/// To share it between a producer thread and a storage thread, wrap it in
/// `Arc<Mutex<IngestQueue<S>>>` and hold the lock only for a single call: never across
/// [`super::IngestSink::deliver`], and never together with another lock.
///
/// Critical items keep global FIFO order across memory and spill, including items
/// submitted while a batch is claimed. A spilled item stays in the spill until its claim is
/// acknowledged, so a crash replays it (at-least-once).
#[derive(Debug)]
pub struct IngestQueue<S: CriticalSpill<IngestItem>> {
    policy: TwoTierIngestPolicy<IngestItem, S>,
}

impl<S: CriticalSpill<IngestItem>> IngestQueue<S> {
    /// Wrap an ingest policy.
    #[must_use]
    pub fn new(policy: TwoTierIngestPolicy<IngestItem, S>) -> Self {
        Self { policy }
    }

    /// Enqueue a critical item; a sample with a non-finite value is refused.
    pub fn submit_critical(
        &mut self,
        item: IngestItem,
    ) -> Result<IngestAction, Box<CriticalRejected<IngestItem>>> {
        if let IngestItem::Sample(sample) = &item
            && !sample.value.is_finite()
        {
            let tag_id = sample.tag_id.0;
            return Err(Box::new(CriticalRejected {
                error: CoreError::NonFiniteValue { tag_id },
                item,
            }));
        }
        self.policy.push_critical(item)
    }

    /// Enqueue a telemetry sample; a pending sample of the same tag is replaced.
    pub fn submit_telemetry(&mut self, sample: HistorianSample) -> IngestAction {
        self.policy
            .push_telemetry(sample.tag_id, IngestItem::Sample(sample))
    }

    /// Claim up to `max` items in delivery order: critical memory, spill, then telemetry.
    ///
    /// Refused with [`CoreError::IngestClaimOpen`] while an earlier batch holds unsettled
    /// critical items.
    pub fn claim_batch(&mut self, max: usize) -> StoreResult<Batch> {
        let claims = self.policy.claim_batch(max)?;
        Ok(Batch { claims })
    }

    /// Acknowledge delivered items; spilled items are removed from the spill.
    ///
    /// Acknowledge a delivered prefix before requeuing the rest of the same batch. On an
    /// acknowledge failure the affected spilled items stay in the spill and are replayed.
    pub fn ack_batch(&mut self, batch: Batch) -> StoreResult<()> {
        self.policy.commit_batch(batch.claims)?;
        Ok(())
    }

    /// Return undelivered items to the queue front in their original order.
    pub fn requeue_batch(&mut self, batch: Batch) {
        self.policy.requeue_batch(batch.claims);
    }

    /// Move every critical item held in memory into the spill, ahead of the spilled items.
    ///
    /// Call at shutdown when memory items could not be delivered, after every claimed
    /// batch is settled: the items then survive the restart and replay first, in their
    /// original order. With [`crate::FileSpill`] the spill file is rewritten atomically.
    /// Returns the number of items moved.
    ///
    /// # Errors
    ///
    /// [`CoreError::IngestClaimOpen`] while a batch is unsettled, or the spill failure; on
    /// error every item stays in memory.
    pub fn spill_memory(&mut self) -> StoreResult<usize> {
        Ok(self.policy.spill_memory()?)
    }

    /// Current policy queue lengths and counters.
    #[must_use]
    pub fn stats(&self) -> IngestStats {
        self.policy.stats()
    }

    /// Edge-triggered storage-degraded condition change since the last call.
    pub fn take_condition_change(&mut self) -> Option<SystemCondition> {
        self.policy.take_condition_change()
    }
}
