use std::cell::Cell;
use std::rc::Rc;

use scadar_core::{CriticalSpill, IngestTier, Quality, TagId, TwoTierIngestPolicy};
use scadar_worm::{HashChain, WormRecord};

use super::{Batch, IngestItem, IngestQueue, IngestSink, recover_audit_head};
use crate::error::{StoreError, StoreResult};
use crate::route::HistorianWriter;
use crate::spill::{FileSpill, SpillConfig};
use crate::sqlite::SqliteStore;
use crate::test_support::{TempPath, accepted, chain_with_seed, historian_sample};
use crate::traits::{AuditStore, HistorianSample, HistorianStore, HistoryQuery};

type Queue = IngestQueue<FileSpill<IngestItem>>;

/// In-memory store that records write order and fails on an injected key.
#[derive(Debug, Default)]
struct Recorder {
    samples: Vec<HistorianSample>,
    sample_writes: usize,
    records: Vec<WormRecord>,
    fail_ts: Rc<Cell<Option<i64>>>,
    fail_seq: Rc<Cell<Option<u64>>>,
}

fn injected() -> StoreError {
    StoreError::SpillIo("injected sink failure".to_owned())
}

impl HistorianStore for Recorder {
    fn write_samples(&mut self, samples: &[HistorianSample]) -> StoreResult<usize> {
        self.sample_writes = self.sample_writes.saturating_add(1);
        if samples
            .iter()
            .any(|s| Some(s.timestamp_ms) == self.fail_ts.get())
        {
            return Err(injected());
        }
        self.samples.extend_from_slice(samples);
        Ok(samples.len())
    }

    fn query_range(&self, query: HistoryQuery) -> StoreResult<Vec<HistorianSample>> {
        Ok(self
            .samples
            .iter()
            .filter(|s| s.tag_id == query.tag_id)
            .copied()
            .collect())
    }
}

impl AuditStore for Recorder {
    fn append_audit(&mut self, record: &WormRecord) -> StoreResult<()> {
        if Some(record.sequence) == self.fail_seq.get() {
            return Err(injected());
        }
        if self.records.iter().any(|r| r.sequence == record.sequence) {
            return Err(StoreError::Serialization("duplicate sequence".to_owned()));
        }
        self.records.push(record.clone());
        Ok(())
    }

    fn load_all_audit(&self) -> StoreResult<Vec<WormRecord>> {
        Ok(self.records.clone())
    }

    fn latest_audit(&self) -> StoreResult<Option<WormRecord>> {
        Ok(self.records.last().cloned())
    }

    fn audit_by_sequence(&self, sequence: u64) -> StoreResult<Option<WormRecord>> {
        Ok(self
            .records
            .iter()
            .find(|r| r.sequence == sequence)
            .cloned())
    }
}

fn queue(spill: &TempPath, critical_cap: usize) -> StoreResult<Queue> {
    let spill = FileSpill::open(SpillConfig::new(spill.path(), 1 << 24))?;
    Ok(IngestQueue::new(TwoTierIngestPolicy::with_spill(
        8,
        critical_cap,
        spill,
    )?))
}

fn sample(ts: i64) -> IngestItem {
    IngestItem::Sample(historian_sample(1, ts, 1.0))
}

/// Ordering key of an item: audit sequence or sample timestamp.
fn keys(batch: &Batch) -> Vec<i64> {
    batch
        .iter()
        .map(|(_, item)| match item {
            IngestItem::Audit(r) => i64::try_from(r.sequence).unwrap_or(i64::MAX),
            IngestItem::Sample(s) => s.timestamp_ms,
        })
        .collect()
}

/// Claim, deliver, ack the settled prefix, and requeue the rest.
///
/// Returns `false` when nothing was claimed and the sink failure, if any.
fn pump(q: &mut Queue, sink: &mut IngestSink<Recorder, Recorder>) -> StoreResult<bool> {
    let mut batch = q.claim_batch(4)?;
    if batch.is_empty() {
        return Ok(false);
    }
    let report = sink.deliver(&batch);
    let rest = batch.split_off(report.settled);
    q.ack_batch(batch)?;
    q.requeue_batch(rest);
    report.failure.map_or(Ok(true), Err)
}

#[test]
fn batch_claims_memory_then_spill_in_order() -> StoreResult<()> {
    let spill = TempPath::new("batch-order");
    let records = chain_with_seed(5, 6, "{}")?;
    let mut q = queue(&spill, 2)?;
    for rec in &records {
        accepted(q.submit_critical(IngestItem::Audit(rec.clone())))?;
    }
    let batch = q.claim_batch(4)?;
    assert_eq!(keys(&batch), vec![0, 1, 2, 3]);
    assert!(batch.iter().all(|(tier, _)| tier == IngestTier::Critical));
    q.ack_batch(batch)?;
    assert_eq!(q.stats().spill_len, 2);
    let rest = q.claim_batch(9)?;
    assert_eq!(keys(&rest), vec![4, 5]);
    q.ack_batch(rest)?;
    assert_eq!(q.stats().spill_len, 0);
    Ok(())
}

#[test]
fn mid_batch_failure_acks_prefix_and_requeues_rest() -> StoreResult<()> {
    let spill = TempPath::new("batch-fail");
    let records = chain_with_seed(5, 6, "{}")?;
    let mut q = queue(&spill, 2)?;
    for rec in &records {
        accepted(q.submit_critical(IngestItem::Audit(rec.clone())))?;
    }
    let audit = Recorder::default();
    let fail_seq = Rc::clone(&audit.fail_seq);
    let mut sink = IngestSink::new(HistorianWriter::default(), Recorder::default(), audit);
    fail_seq.set(Some(3));

    assert!(matches!(
        pump(&mut q, &mut sink),
        Err(StoreError::SpillIo(_))
    ));
    assert_eq!(sink.audit().load_all_audit()?.len(), 3);
    let stats = q.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (0, 3));

    fail_seq.set(None);
    while pump(&mut q, &mut sink)? {}
    let stored = sink.audit().load_all_audit()?;
    HashChain::verify_slice(&stored)?;
    assert_eq!(stored, records);
    Ok(())
}

#[test]
fn submit_during_open_batch_keeps_critical_fifo() -> StoreResult<()> {
    let spill = TempPath::new("batch-concurrent");
    let mut q = queue(&spill, 2)?;
    for ts in 1..=2 {
        accepted(q.submit_critical(sample(ts)))?;
    }
    let historian = Recorder::default();
    let fail_ts = Rc::clone(&historian.fail_ts);
    let mut sink = IngestSink::new(HistorianWriter::default(), historian, Recorder::default());

    let mut batch = q.claim_batch(4)?;
    assert_eq!(keys(&batch), vec![1, 2]);
    for ts in 3..=5 {
        accepted(q.submit_critical(sample(ts)))?;
    }
    fail_ts.set(Some(2));
    let report = sink.deliver(&batch);
    assert_eq!(report.settled, 1);
    let rest = batch.split_off(report.settled);
    q.ack_batch(batch)?;
    q.requeue_batch(rest);
    accepted(q.submit_critical(sample(6)))?;

    fail_ts.set(None);
    while pump(&mut q, &mut sink)? {}
    let order: Vec<i64> = sink
        .historian()
        .samples
        .iter()
        .map(|s| s.timestamp_ms)
        .collect();
    assert_eq!(order, (1..=6).collect::<Vec<i64>>());
    Ok(())
}

#[test]
fn telemetry_failure_is_dropped_and_settled() -> StoreResult<()> {
    let spill = TempPath::new("batch-telemetry");
    let mut q = queue(&spill, 2)?;
    let historian = Recorder::default();
    historian.fail_ts.set(Some(7));
    let mut sink = IngestSink::new(HistorianWriter::default(), historian, Recorder::default());
    for tag in [7_u32, 8] {
        q.submit_telemetry(HistorianSample {
            tag_id: TagId(tag),
            timestamp_ms: i64::from(tag),
            value: 1.0,
            quality: Quality::Good,
        });
    }
    let batch = q.claim_batch(4)?;
    let report = sink.deliver(&batch);
    assert_eq!(report.settled, 2);
    assert_eq!(
        (report.delivered_telemetry, report.telemetry_dropped),
        (1, 1)
    );
    assert!(report.failure.is_none());
    q.ack_batch(batch)?;
    assert_eq!(sink.telemetry_sink_failures(), 1);
    Ok(())
}

fn spilled(records: &[WormRecord]) -> StoreResult<(TempPath, Vec<IngestItem>)> {
    let tmp = TempPath::new("head-spill");
    let mut spill = FileSpill::<IngestItem>::open(SpillConfig::new(tmp.path(), 1 << 24))?;
    spill.append(&sample(1))?;
    for rec in records {
        spill.append(&IngestItem::Audit(rec.clone()))?;
    }
    let items = spill.peek_front_n(spill.len())?;
    Ok((tmp, items))
}

fn head(records: &[WormRecord], index: usize) -> Option<(u64, String)> {
    records
        .get(index)
        .map(|r| (r.sequence, r.record_hash.clone()))
}

#[test]
fn recover_audit_head_from_store_spill_or_both() -> StoreResult<()> {
    let records = chain_with_seed(5, 6, "{}")?;
    let Some((stored, pending)) = records.split_at_checked(3) else {
        return Err(StoreError::Serialization("short chain".to_owned()));
    };

    let empty = SqliteStore::open_in_memory()?;
    assert_eq!(recover_audit_head(&empty, [].iter())?, None);

    let mut store = SqliteStore::open_in_memory()?;
    for rec in stored {
        store.append_audit(rec)?;
    }
    assert_eq!(recover_audit_head(&store, [].iter())?, head(&records, 2));

    let (_spill, only_spill) = spilled(&records)?;
    assert_eq!(recover_audit_head(&empty, &only_spill)?, head(&records, 5));

    let overlap = records.get(2..).unwrap_or(pending);
    let (_spill, both) = spilled(overlap)?;
    assert_eq!(recover_audit_head(&store, &both)?, head(&records, 5));

    let (_spill, older) = spilled(stored.get(..2).unwrap_or(stored))?;
    assert_eq!(recover_audit_head(&store, &older)?, head(&records, 2));
    Ok(())
}

#[test]
fn recover_audit_head_refuses_forked_head() -> StoreResult<()> {
    let records = chain_with_seed(5, 3, "{}")?;
    let forged = chain_with_seed(5, 3, r#"{"x":1}"#)?;
    let mut store = SqliteStore::open_in_memory()?;
    for rec in &records {
        store.append_audit(rec)?;
    }
    let (_spill, items) = spilled(forged.get(2..).unwrap_or(&forged))?;
    assert!(matches!(
        recover_audit_head(&store, &items),
        Err(StoreError::AuditConflict { sequence: 2 })
    ));
    Ok(())
}

#[test]
fn consecutive_critical_samples_are_written_in_one_call() -> StoreResult<()> {
    let spill = TempPath::new("batch-run");
    let mut q = queue(&spill, 8)?;
    for ts in 1..=5 {
        accepted(q.submit_critical(sample(ts)))?;
    }
    let mut sink = IngestSink::new(
        HistorianWriter::default(),
        Recorder::default(),
        Recorder::default(),
    );
    let batch = q.claim_batch(8)?;
    let report = sink.deliver(&batch);
    assert!(report.failure.is_none());
    assert_eq!((report.settled, report.delivered_critical), (5, 5));
    assert_eq!(sink.historian().sample_writes, 1);
    q.ack_batch(batch)?;
    Ok(())
}
