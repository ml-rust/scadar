use scadar_core::{
    CoreError, CriticalRejected, CriticalSpill, IngestAction, IngestStats, IngestTier,
    SystemCondition, TwoTierIngestPolicy,
};
use scadar_worm::WormRecord;
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};
use crate::route::HistorianWriter;
use crate::traits::{AuditStore, HistorianSample, HistorianStore};

/// Item carried through [`IngestPipeline`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IngestItem {
    /// Historian sample.
    Sample(HistorianSample),
    /// Sealed WORM audit record.
    Audit(WormRecord),
}

/// Outcome of one [`IngestPipeline::pump`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PumpReport {
    /// Critical items delivered and acknowledged.
    pub delivered_critical: usize,
    /// Telemetry items delivered.
    pub delivered_telemetry: usize,
    /// Telemetry items dropped after a sink failure.
    pub telemetry_dropped: usize,
    /// Degraded condition change observed at the end of the call.
    pub condition_change: Option<SystemCondition>,
}

/// Ingest path from the two-tier policy into historian and audit stores.
///
/// Critical items are delivered at least once: a claimed item is acknowledged only after its
/// sink write succeeds, and is requeued at the front on failure. Spilled items survive a
/// crash; items still in the memory tier do not. Replay is idempotent: historian rows are
/// keyed by `(tag_id, timestamp_ms)`, and an audit record already stored with the same
/// sequence counts as delivered only when its `record_hash` matches. Critical samples are
/// stored raw; telemetry samples go through [`HistorianWriter`]. A failed telemetry write is
/// counted and dropped and never blocks critical items.
#[derive(Debug)]
pub struct IngestPipeline<H, A, S: CriticalSpill<IngestItem>> {
    policy: TwoTierIngestPolicy<IngestItem, S>,
    writer: HistorianWriter,
    historian: H,
    audit: A,
    telemetry_sink_failures: u64,
}

impl<H, A, S> IngestPipeline<H, A, S>
where
    H: HistorianStore,
    A: AuditStore,
    S: CriticalSpill<IngestItem>,
{
    /// Assemble a pipeline from its policy, write path, and stores.
    #[must_use]
    pub fn new(
        policy: TwoTierIngestPolicy<IngestItem, S>,
        writer: HistorianWriter,
        historian: H,
        audit: A,
    ) -> Self {
        Self {
            policy,
            writer,
            historian,
            audit,
            telemetry_sink_failures: 0,
        }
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

    /// Deliver up to `max` items, critical first.
    ///
    /// A critical sink failure requeues the item and returns the error; nothing after it is
    /// delivered in this call.
    pub fn pump(&mut self, max: usize) -> StoreResult<PumpReport> {
        let mut report = PumpReport::default();
        for _ in 0..max {
            let Some(claim) = self.policy.claim_next()? else {
                break;
            };
            let delivered = self.deliver(claim.tier, &claim.item);
            match (claim.tier, delivered) {
                (IngestTier::Critical, Ok(())) => {
                    self.policy.commit_claim(claim)?;
                    report.delivered_critical = report.delivered_critical.saturating_add(1);
                }
                (IngestTier::Critical, Err(err)) => {
                    self.policy.requeue_claim(claim);
                    return Err(err);
                }
                (IngestTier::Telemetry, result) => {
                    self.policy.commit_claim(claim)?;
                    if result.is_ok() {
                        report.delivered_telemetry = report.delivered_telemetry.saturating_add(1);
                    } else {
                        report.telemetry_dropped = report.telemetry_dropped.saturating_add(1);
                        self.telemetry_sink_failures =
                            self.telemetry_sink_failures.saturating_add(1);
                    }
                }
            }
        }
        report.condition_change = self.policy.take_condition_change();
        Ok(report)
    }

    /// Write the buffered final SDT point of every compressor; returns rows written.
    pub fn flush_sdt(&mut self) -> StoreResult<usize> {
        let tail = self.writer.flush()?;
        if tail.is_empty() {
            return Ok(0);
        }
        self.historian.write_samples(&tail)
    }

    /// Current policy queue lengths and counters.
    #[must_use]
    pub fn ingest_stats(&self) -> IngestStats {
        self.policy.stats()
    }

    /// Cumulative telemetry items dropped after a sink failure.
    #[must_use]
    pub const fn telemetry_sink_failures(&self) -> u64 {
        self.telemetry_sink_failures
    }

    /// Borrow the historian store.
    #[must_use]
    pub const fn historian(&self) -> &H {
        &self.historian
    }

    /// Borrow the audit store.
    #[must_use]
    pub const fn audit(&self) -> &A {
        &self.audit
    }

    /// Drop the policy and writer and return the stores.
    pub fn into_stores(self) -> (H, A) {
        (self.historian, self.audit)
    }

    fn deliver(&mut self, tier: IngestTier, item: &IngestItem) -> StoreResult<()> {
        match item {
            IngestItem::Sample(sample) => {
                let out = match tier {
                    IngestTier::Critical => Some(*sample),
                    IngestTier::Telemetry => self.writer.process(*sample)?,
                };
                if let Some(out) = out {
                    self.historian.write_samples(&[out])?;
                }
                Ok(())
            }
            IngestItem::Audit(record) => self.deliver_audit(record),
        }
    }

    fn deliver_audit(&mut self, record: &WormRecord) -> StoreResult<()> {
        let Err(err) = self.audit.append_audit(record) else {
            return Ok(());
        };
        match self.audit.audit_by_sequence(record.sequence)? {
            Some(stored) if stored.record_hash == record.record_hash => Ok(()),
            Some(_) => Err(StoreError::AuditConflict {
                sequence: record.sequence,
            }),
            None => Err(err),
        }
    }
}
