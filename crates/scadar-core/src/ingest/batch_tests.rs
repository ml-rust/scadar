use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::tests::{VecSpill, drain, push};
use super::*;
use crate::error::{CoreError, CoreResult};

/// [`VecSpill`] that owes one counted flush per non-empty batch append.
struct FlushSpill {
    inner: VecSpill,
    owed: bool,
    batches: usize,
    flushes: Arc<AtomicUsize>,
}

impl CriticalSpill<u32> for FlushSpill {
    fn append(&mut self, item: &u32) -> CoreResult<()> {
        self.inner.append(item)
    }

    fn append_batch(&mut self, items: &[u32]) -> Vec<(usize, CoreError)> {
        self.batches = self.batches.saturating_add(1);
        let refused: Vec<_> = items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| self.inner.append(item).err().map(|e| (i, e)))
            .collect();
        self.owed |= refused.len() < items.len();
        refused
    }

    fn take_flush(&mut self) -> Option<SpillFlush> {
        if !std::mem::take(&mut self.owed) {
            return None;
        }
        let flushes = Arc::clone(&self.flushes);
        Some(SpillFlush::new(move || {
            flushes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }))
    }

    fn peek_front(&mut self) -> CoreResult<Option<u32>> {
        self.inner.peek_front()
    }

    fn ack_front(&mut self) -> CoreResult<()> {
        self.inner.ack_front()
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

fn flush_spill(limit: usize) -> (FlushSpill, Arc<AtomicUsize>) {
    let flushes = Arc::new(AtomicUsize::new(0));
    let spill = FlushSpill {
        inner: VecSpill::new(limit).0,
        owed: false,
        batches: 0,
        flushes: Arc::clone(&flushes),
    };
    (spill, flushes)
}

#[test]
fn batch_fills_memory_then_spills_the_rest_with_one_append_and_one_flush() -> CoreResult<()> {
    let (spill, flushes) = flush_spill(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    let mut batch = policy.push_critical_batch((1..=6).collect());
    assert_eq!(batch.accepted, 6);
    assert!(batch.rejected.is_empty());
    batch.flush.take().ok_or(CoreError::ZeroCapacity)?.run()?;
    assert_eq!(flushes.load(Ordering::Relaxed), 1);
    assert_eq!(policy.spill.batches, 1);
    let stats = policy.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (2, 4));
    assert_eq!(stats.critical_spilled, 4);
    Ok(())
}

#[test]
fn batch_into_memory_only_owes_no_flush() -> CoreResult<()> {
    let (spill, flushes) = flush_spill(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 4, spill)?;
    let batch = policy.push_critical_batch(vec![1, 2, 3]);
    assert!(batch.flush.is_none());
    assert_eq!(policy.spill.batches, 0);
    assert_eq!(flushes.load(Ordering::Relaxed), 0);
    Ok(())
}

#[test]
fn batches_keep_global_fifo_across_memory_and_spill() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    push(&mut policy, 1)?;
    let first = policy.push_critical_batch(vec![2, 3, 4]);
    assert!(first.rejected.is_empty());
    assert_eq!(policy.pop_next()?.map(|(_, v)| v), Some(1));
    // The pop refilled memory from the spill front; the spill still holds 4, so the
    // batch goes behind it.
    let second = policy.push_critical_batch(vec![5, 6]);
    assert!(second.rejected.is_empty());
    let stats = policy.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (2, 3));
    assert_eq!(drain(&mut policy)?, vec![2, 3, 4, 5, 6]);
    Ok(())
}

#[test]
fn refused_spill_items_come_back_in_order_and_degrade() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(1);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 1, spill)?;
    let batch = policy.push_critical_batch(vec![1, 2, 3, 4]);
    assert_eq!(batch.accepted, 2);
    let refused: Vec<u32> = batch.rejected.iter().map(|r| r.item).collect();
    assert_eq!(refused, vec![3, 4]);
    let stats = policy.stats();
    assert_eq!(stats.critical_spill_failed, 2);
    assert!(stats.degraded);
    assert_eq!(drain(&mut policy)?, vec![1, 2]);
    Ok(())
}

#[test]
fn flush_failure_degrades_until_the_backlog_clears() -> CoreResult<()> {
    let (spill, _) = flush_spill(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 100, spill)?;
    let _ = policy.push_critical_batch(vec![1]);
    assert!(policy.take_flush().is_none());
    policy.record_flush_failure();
    assert!(policy.stats().degraded);
    assert_eq!(policy.stats().critical_spill_failed, 1);
    Ok(())
}
