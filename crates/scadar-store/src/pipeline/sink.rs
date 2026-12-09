use scadar_core::IngestTier;
use scadar_worm::WormRecord;

use super::ingest::IngestItem;
use super::queue::Batch;
use crate::error::{StoreError, StoreResult};
use crate::route::HistorianWriter;
use crate::traits::{AuditStore, HistorianSample, HistorianStore};

/// Per-batch outcome of [`IngestSink::deliver`].
#[derive(Debug, Default)]
pub struct DeliveryReport {
    /// Leading batch items that are settled: delivered, or telemetry dropped after a sink
    /// failure. Acknowledge this prefix and requeue the rest.
    pub settled: usize,
    /// Critical items delivered.
    pub delivered_critical: usize,
    /// Telemetry items delivered.
    pub delivered_telemetry: usize,
    /// Telemetry items dropped after a sink failure.
    pub telemetry_dropped: usize,
    /// Critical sink failure that stopped delivery at item `settled`, if any.
    pub failure: Option<StoreError>,
}

/// Slow side of the ingest path: writes claimed items into historian and audit stores.
///
/// Critical samples are stored raw; telemetry samples go through [`HistorianWriter`]. A
/// telemetry write failure is counted and the item dropped. Delivery stops at the first
/// critical failure. Audit replay is idempotent: a record already stored with the same
/// sequence counts as delivered only when its `record_hash` matches, otherwise
/// [`StoreError::AuditConflict`] is reported. Historian rows are keyed by
/// `(tag_id, timestamp_ms)`, so a replayed sample is harmless.
#[derive(Debug)]
pub struct IngestSink<H, A> {
    writer: HistorianWriter,
    historian: H,
    audit: A,
    telemetry_sink_failures: u64,
}

impl<H: HistorianStore, A: AuditStore> IngestSink<H, A> {
    /// Assemble a sink from its write path and stores.
    #[must_use]
    pub fn new(writer: HistorianWriter, historian: H, audit: A) -> Self {
        Self {
            writer,
            historian,
            audit,
            telemetry_sink_failures: 0,
        }
    }

    /// Deliver `batch` in order, stopping at the first critical failure.
    ///
    /// Consecutive critical samples are written in one `write_samples` call, so a store
    /// that commits per call (SQLite) pays one durable commit per run, not one per item. A
    /// failed run is retried item by item to find the first failing sample; a sample the
    /// store kept from the failed call is rewritten, which the historian key makes harmless.
    ///
    /// The returned report never loses the outcome of items already written: settle the
    /// first [`DeliveryReport::settled`] items with `ack_batch` and requeue the rest.
    pub fn deliver(&mut self, batch: &Batch) -> DeliveryReport {
        let mut report = DeliveryReport::default();
        let mut run: Vec<HistorianSample> = Vec::new();
        for (tier, item) in batch.iter() {
            if let (IngestTier::Critical, IngestItem::Sample(sample)) = (tier, item) {
                run.push(*sample);
                continue;
            }
            if !self.write_run(&mut run, &mut report) {
                return report;
            }
            match (tier, self.deliver_one(tier, item)) {
                (IngestTier::Critical, Ok(())) => {
                    report.delivered_critical = report.delivered_critical.saturating_add(1);
                }
                (IngestTier::Critical, Err(err)) => {
                    report.failure = Some(err);
                    return report;
                }
                (IngestTier::Telemetry, Ok(())) => {
                    report.delivered_telemetry = report.delivered_telemetry.saturating_add(1);
                }
                (IngestTier::Telemetry, Err(_)) => {
                    report.telemetry_dropped = report.telemetry_dropped.saturating_add(1);
                    self.telemetry_sink_failures = self.telemetry_sink_failures.saturating_add(1);
                }
            }
            report.settled = report.settled.saturating_add(1);
        }
        self.write_run(&mut run, &mut report);
        report
    }

    /// Write a pending run of critical samples; `false` after a failure.
    ///
    /// When the run fails as a whole, its samples are retried one by one so the report
    /// settles exactly the samples written before the failing one.
    fn write_run(&mut self, run: &mut Vec<HistorianSample>, report: &mut DeliveryReport) -> bool {
        if run.is_empty() {
            return true;
        }
        let written = if self.historian.write_samples(run).is_ok() {
            Ok(run.len())
        } else {
            self.write_each(run)
        };
        let (count, ok) = match written {
            Ok(count) => (count, true),
            Err((count, err)) => {
                report.failure = Some(err);
                (count, false)
            }
        };
        report.delivered_critical = report.delivered_critical.saturating_add(count);
        report.settled = report.settled.saturating_add(count);
        run.clear();
        ok
    }

    /// Write `samples` singly; on failure, the count written before it and the error.
    fn write_each(&mut self, samples: &[HistorianSample]) -> Result<usize, (usize, StoreError)> {
        for (done, sample) in samples.iter().enumerate() {
            self.historian
                .write_samples(std::slice::from_ref(sample))
                .map_err(|err| (done, err))?;
        }
        Ok(samples.len())
    }

    /// Write the buffered final SDT point of every compressor; returns rows written.
    pub fn flush_sdt(&mut self) -> StoreResult<usize> {
        let tail = self.writer.flush()?;
        if tail.is_empty() {
            return Ok(0);
        }
        self.historian.write_samples(&tail)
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

    /// Drop the writer and return the stores.
    pub fn into_stores(self) -> (H, A) {
        (self.historian, self.audit)
    }

    fn deliver_one(&mut self, tier: IngestTier, item: &IngestItem) -> StoreResult<()> {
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

/// Audit chain head `(sequence, record_hash)` across the store and undelivered spill items.
///
/// Call at startup before appending audit records, passing every item still in the
/// critical spill (for example from `CriticalSpill::peek_front_n(spill.len())`), so a
/// crash with spilled audit records never forks the chain. Returns `None` when neither
/// holds an audit record. A spilled record with the head sequence but a different
/// `record_hash` returns [`StoreError::AuditConflict`].
pub fn recover_audit_head<'a>(
    store: &impl AuditStore,
    spill_items: impl IntoIterator<Item = &'a IngestItem>,
) -> StoreResult<Option<(u64, String)>> {
    let mut head = store
        .latest_audit()?
        .map(|record| (record.sequence, record.record_hash));
    for item in spill_items {
        let IngestItem::Audit(record) = item else {
            continue;
        };
        match &head {
            Some((sequence, hash)) if record.sequence == *sequence => {
                if record.record_hash != *hash {
                    return Err(StoreError::AuditConflict {
                        sequence: record.sequence,
                    });
                }
            }
            Some((sequence, _)) if record.sequence < *sequence => {}
            _ => head = Some((record.sequence, record.record_hash.clone())),
        }
    }
    Ok(head)
}
