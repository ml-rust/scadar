//! Critical samples are committed in runs, one store write per run, so storage keeps up
//! with fast compliance polling on a disk with slow syncs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use scadar_core::{MAX_CLAIM_BATCH, Quality, TagClass, TagId, TwoTierIngestPolicy};
use scadar_store::{
    AuditStore, HistorianSample, HistorianStore, HistorianWriter, HistoryQuery, IngestItem,
    IngestQueue, IngestSink, SqliteStore, StoreResult,
};
use scadar_worm::{Ed25519SoftwareSigner, HashChain, WormRecord};

use super::support::{FlakyStore, TempDir, TestResult};

/// Counts historian write calls on top of a [`FlakyStore`].
struct Counting {
    inner: FlakyStore,
    writes: Arc<AtomicU64>,
}

impl HistorianStore for Counting {
    fn write_samples(&mut self, samples: &[HistorianSample]) -> StoreResult<usize> {
        self.writes.fetch_add(1, Ordering::AcqRel);
        self.inner.write_samples(samples)
    }

    fn query_range(&self, query: HistoryQuery) -> StoreResult<Vec<HistorianSample>> {
        self.inner.query_range(query)
    }
}

fn sample(i: i64) -> HistorianSample {
    HistorianSample {
        tag_id: TagId(2),
        timestamp_ms: 1_000 + i,
        value: 7.0,
        quality: Quality::Good,
    }
}

fn audit(n: usize) -> Result<Vec<WormRecord>, Box<dyn std::error::Error>> {
    let signer = Ed25519SoftwareSigner::from_seed("k", [7; 32]);
    let mut chain = HashChain::with_epoch(1);
    (0..n)
        .map(|i| {
            Ok(chain
                .append(&signer, 1_000, "soak.test", format!("{{\"i\":{i}}}"))?
                .clone())
        })
        .collect()
}

#[test]
fn sink_batch_commits_runs_of_critical_samples_once() -> TestResult {
    let dir = TempDir::new("sink-batch")?;
    std::fs::create_dir_all(dir.0.join("data"))?;
    let fail = Arc::new(AtomicBool::new(false));
    let writes = Arc::new(AtomicU64::new(0));
    let store = |fail: &Arc<AtomicBool>| -> Result<FlakyStore, Box<dyn std::error::Error>> {
        Ok(FlakyStore {
            inner: SqliteStore::open(dir.db())?,
            fail: Arc::clone(fail),
        })
    };
    let historian = Counting {
        inner: store(&fail)?,
        writes: Arc::clone(&writes),
    };
    let writer = HistorianWriter::new(BTreeMap::from([(TagId(2), TagClass::Compliance)]));
    let mut sink = IngestSink::new(writer, historian, store(&fail)?);
    let mut queue = IngestQueue::new(TwoTierIngestPolicy::new(1_024, 1_024)?);
    let records = audit(2)?;
    let mut items: Vec<IngestItem> = (0..100).map(|i| IngestItem::Sample(sample(i))).collect();
    items.insert(
        50,
        IngestItem::Audit(records.first().cloned().ok_or("no record")?),
    );
    items.push(IngestItem::Audit(
        records.get(1).cloned().ok_or("no record")?,
    ));
    for item in items {
        queue
            .submit_critical(item)
            .map_err(|_| "critical item refused")?;
    }
    fail.store(true, Ordering::Release);
    let batch = queue.claim_batch(MAX_CLAIM_BATCH)?;
    let report = sink.deliver(&batch);
    assert!(report.failure.is_some());
    assert_eq!((report.settled, report.delivered_critical), (0, 0));
    queue.requeue_batch(batch);
    fail.store(false, Ordering::Release);
    writes.store(0, Ordering::Release);
    let mut batch = queue.claim_batch(MAX_CLAIM_BATCH)?;
    let report = sink.deliver(&batch);
    assert!(report.failure.is_none(), "{:?}", report.failure);
    assert_eq!((report.settled, report.delivered_critical), (102, 102));
    // Two runs of 50 samples split by an audit record: two historian writes, not 100.
    assert_eq!(writes.load(Ordering::Acquire), 2);
    let rest = batch.split_off(report.settled);
    queue.ack_batch(batch)?;
    queue.requeue_batch(rest);
    assert_eq!(queue.stats().critical_len, 0);
    let rows = sink.historian().query_range(HistoryQuery {
        tag_id: TagId(2),
        start_ms: 0,
        end_ms: i64::MAX,
        limit: None,
    })?;
    assert_eq!(rows.len(), 100);
    assert_eq!(sink.audit().load_all_audit()?.len(), 2);
    Ok(())
}
