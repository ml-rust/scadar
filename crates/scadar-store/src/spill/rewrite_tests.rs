use scadar_core::{CriticalSpill, IngestTier, TwoTierIngestPolicy};

use super::{FileSpill, SpillConfig};
use crate::error::{StoreError, StoreResult};
use crate::pipeline::{IngestItem, IngestQueue};
use crate::test_support::{TempPath, accepted, historian_sample};

fn open(tmp: &TempPath, budget: u64) -> StoreResult<FileSpill<u64>> {
    FileSpill::open(SpillConfig::new(tmp.path(), budget))
}

fn drain(spill: &mut FileSpill<u64>) -> StoreResult<Vec<u64>> {
    let mut out = Vec::new();
    while let Some(item) = spill.peek_front()? {
        out.push(item);
        spill.ack_front()?;
    }
    Ok(out)
}

#[test]
fn prepend_survives_reopen_in_order() -> StoreResult<()> {
    let tmp = TempPath::new("prepend");
    let mut spill = open(&tmp, 1 << 20)?;
    for item in 3..=5u64 {
        spill.append(&item)?;
    }
    spill.ack_front()?;
    spill.prepend_batch(&[1, 2])?;
    assert_eq!(spill.len(), 4);
    spill.append(&6)?;
    drop(spill);
    let mut spill = open(&tmp, 1 << 20)?;
    assert_eq!(drain(&mut spill)?, vec![1, 2, 4, 5, 6]);
    Ok(())
}

#[test]
fn prepend_into_empty_spill() -> StoreResult<()> {
    let tmp = TempPath::new("prepend-empty");
    let mut spill = open(&tmp, 1 << 20)?;
    spill.prepend_batch(&[7, 8])?;
    drop(spill);
    let mut spill = open(&tmp, 1 << 20)?;
    assert_eq!(drain(&mut spill)?, vec![7, 8]);
    Ok(())
}

#[test]
fn prepend_over_budget_leaves_spill_unchanged() -> StoreResult<()> {
    let tmp = TempPath::new("prepend-full");
    let mut spill = open(&tmp, 64)?;
    spill.append(&3)?;
    let before = spill.stats().bytes;
    assert!(spill.prepend_batch(&[1, 2]).is_err());
    assert_eq!(spill.stats().bytes, before);
    drop(spill);
    let mut spill = open(&tmp, 64)?;
    assert_eq!(drain(&mut spill)?, vec![3]);
    Ok(())
}

fn timestamp(item: &IngestItem) -> Option<i64> {
    match item {
        IngestItem::Sample(sample) => Some(sample.timestamp_ms),
        IngestItem::Audit(_) => None,
    }
}

fn queue(tmp: &TempPath) -> StoreResult<IngestQueue<FileSpill<IngestItem>>> {
    let spill = FileSpill::open(SpillConfig::new(tmp.path(), 1 << 20))?;
    Ok(IngestQueue::new(TwoTierIngestPolicy::with_spill(
        4, 2, spill,
    )?))
}

#[test]
fn queue_spill_memory_replays_everything_in_order_after_restart() -> StoreResult<()> {
    let tmp = TempPath::new("queue-spill-memory");
    let mut q = queue(&tmp)?;
    for ts in 1..=5_i64 {
        accepted(q.submit_critical(IngestItem::Sample(historian_sample(1, ts, 1.0))))?;
    }
    assert_eq!((q.stats().critical_len, q.stats().spill_len), (2, 3));
    assert_eq!(q.spill_memory()?, 2);
    assert_eq!((q.stats().critical_len, q.stats().spill_len), (0, 5));
    drop(q);
    let mut q = queue(&tmp)?;
    let batch = q.claim_batch(16)?;
    let order: Vec<Option<i64>> = batch
        .iter()
        .map(|(tier, item)| {
            assert_eq!(tier, IngestTier::Critical);
            timestamp(item)
        })
        .collect();
    assert_eq!(order, (1..=5).map(Some).collect::<Vec<_>>());
    q.ack_batch(batch)?;
    assert_eq!(q.stats().spill_len, 0);
    Ok(())
}

#[test]
fn queue_spill_memory_refused_while_claimed() -> StoreResult<()> {
    let tmp = TempPath::new("queue-spill-claimed");
    let mut q = queue(&tmp)?;
    accepted(q.submit_critical(IngestItem::Sample(historian_sample(1, 1, 1.0))))?;
    let batch = q.claim_batch(1)?;
    assert!(matches!(q.spill_memory(), Err(StoreError::Core(_))));
    q.requeue_batch(batch);
    assert_eq!(q.spill_memory()?, 1);
    Ok(())
}
