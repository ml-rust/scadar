use scadar_core::{
    CriticalRejected, CriticalSpill, IngestAction, IngestStats, SystemCondition,
    TwoTierIngestPolicy,
};
use scadar_worm::WormRecord;
use serde::{Deserialize, Serialize};

use super::queue::IngestQueue;
use super::sink::IngestSink;
use crate::error::StoreResult;
use crate::route::HistorianWriter;
use crate::traits::{AuditStore, HistorianSample, HistorianStore};

/// Item carried through [`IngestQueue`] and [`IngestSink`].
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

/// Single-threaded ingest path: an [`IngestQueue`] drained inline into an [`IngestSink`].
///
/// Critical items are delivered at least once: a claimed item is acknowledged only after its
/// sink write succeeds, and is requeued at the front on failure. Spilled items survive a
/// crash; items still in the memory tier do not. See [`IngestSink`] for idempotent replay.
/// To keep storage stalls off the producer thread, use [`Self::into_parts`] and run the
/// sink on its own thread.
#[derive(Debug)]
pub struct IngestPipeline<H, A, S: CriticalSpill<IngestItem>> {
    queue: IngestQueue<S>,
    sink: IngestSink<H, A>,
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
        Self::from_parts(
            IngestQueue::new(policy),
            IngestSink::new(writer, historian, audit),
        )
    }

    /// Compose a pipeline from a queue and a sink.
    #[must_use]
    pub const fn from_parts(queue: IngestQueue<S>, sink: IngestSink<H, A>) -> Self {
        Self { queue, sink }
    }

    /// Split into the queue and the sink.
    pub fn into_parts(self) -> (IngestQueue<S>, IngestSink<H, A>) {
        (self.queue, self.sink)
    }

    /// Enqueue a critical item; a sample with a non-finite value is refused.
    pub fn submit_critical(
        &mut self,
        item: IngestItem,
    ) -> Result<IngestAction, Box<CriticalRejected<IngestItem>>> {
        self.queue.submit_critical(item)
    }

    /// Enqueue a telemetry sample; a pending sample of the same tag is replaced.
    pub fn submit_telemetry(&mut self, sample: HistorianSample) -> IngestAction {
        self.queue.submit_telemetry(sample)
    }

    /// Deliver up to `max` items, critical first.
    ///
    /// A critical sink failure acknowledges the delivered prefix, requeues the failed item
    /// and everything after it in order, and returns the error.
    pub fn pump(&mut self, max: usize) -> StoreResult<PumpReport> {
        let mut batch = self.queue.claim_batch(max)?;
        let delivery = self.sink.deliver(&batch);
        let rest = batch.split_off(delivery.settled);
        let acked = self.queue.ack_batch(batch);
        self.queue.requeue_batch(rest);
        if let Some(flush) = self.queue.take_flush()
            && flush.run().is_err()
        {
            self.queue.record_flush_failure();
        }
        if let Some(err) = delivery.failure {
            return Err(err);
        }
        acked?;
        Ok(PumpReport {
            delivered_critical: delivery.delivered_critical,
            delivered_telemetry: delivery.delivered_telemetry,
            telemetry_dropped: delivery.telemetry_dropped,
            condition_change: self.queue.take_condition_change(),
        })
    }

    /// Write the buffered final SDT point of every compressor; returns rows written.
    pub fn flush_sdt(&mut self) -> StoreResult<usize> {
        self.sink.flush_sdt()
    }

    /// Current policy queue lengths and counters.
    #[must_use]
    pub fn ingest_stats(&self) -> IngestStats {
        self.queue.stats()
    }

    /// Cumulative telemetry items dropped after a sink failure.
    #[must_use]
    pub const fn telemetry_sink_failures(&self) -> u64 {
        self.sink.telemetry_sink_failures()
    }

    /// Borrow the historian store.
    #[must_use]
    pub const fn historian(&self) -> &H {
        self.sink.historian()
    }

    /// Borrow the audit store.
    #[must_use]
    pub const fn audit(&self) -> &A {
        self.sink.audit()
    }

    /// Drop the policy and writer and return the stores.
    pub fn into_stores(self) -> (H, A) {
        self.sink.into_stores()
    }
}
