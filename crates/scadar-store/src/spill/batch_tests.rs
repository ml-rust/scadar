use std::num::NonZeroU32;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use scadar_core::{CriticalSpill, SpillFlush, TwoTierIngestPolicy};

use super::{FileSpill, MAX_FRAME_PAYLOAD, SpillConfig, SyncPolicy};
use crate::error::{StoreError, StoreResult};
use crate::pipeline::{IngestItem, IngestQueue};
use crate::test_support::{TempPath, historian_sample, io};

type Queue = IngestQueue<FileSpill<IngestItem>>;

fn open(tmp: &TempPath, sync: SyncPolicy) -> StoreResult<FileSpill<String>> {
    let mut config = SpillConfig::new(tmp.path(), 1 << 24);
    config.sync = sync;
    FileSpill::open(config)
}

fn run(flush: Option<SpillFlush>) -> StoreResult<()> {
    flush
        .ok_or_else(|| io("expected an owed sync"))?
        .run()
        .map_err(StoreError::from)
}

fn words(range: std::ops::RangeInclusive<u32>) -> Vec<String> {
    range.map(|n| n.to_string()).collect()
}

#[test]
fn batch_append_owes_one_sync_for_the_whole_batch() -> StoreResult<()> {
    let tmp = TempPath::new("batch-one-sync");
    let mut spill = open(&tmp, SyncPolicy::EveryAppend)?;
    assert!(spill.append_batch(&words(1..=10)).is_empty());
    assert_eq!(spill.stats().data_syncs, 0, "a batch never syncs inline");
    run(spill.take_flush())?;
    assert!(spill.take_flush().is_none());
    assert_eq!(spill.stats().data_syncs, 1);
    assert!(spill.append_batch(&words(11..=20)).is_empty());
    run(spill.take_flush())?;
    assert_eq!(spill.stats().data_syncs, 2);
    drop(spill);
    let mut spill = open(&tmp, SyncPolicy::EveryAppend)?;
    assert_eq!(spill.peek_front_n(100)?, words(1..=20));
    Ok(())
}

#[test]
fn every_n_owes_a_sync_once_n_items_are_written() -> StoreResult<()> {
    let tmp = TempPath::new("batch-every-n");
    let n = NonZeroU32::new(4).ok_or_else(|| io("zero"))?;
    let mut spill = open(&tmp, SyncPolicy::EveryN(n))?;
    assert!(spill.append_batch(&words(1..=3)).is_empty());
    assert!(spill.take_flush().is_none());
    assert!(spill.append_batch(&words(4..=5)).is_empty());
    run(spill.take_flush())?;
    assert_eq!(spill.stats().data_syncs, 1);
    Ok(())
}

#[test]
fn oversized_item_is_refused_alone_and_the_rest_keep_order() -> StoreResult<()> {
    let tmp = TempPath::new("batch-oversized");
    let mut spill = open(&tmp, SyncPolicy::EveryAppend)?;
    let huge = "x".repeat(usize::try_from(MAX_FRAME_PAYLOAD).map_err(io)?);
    let items = vec!["a".to_owned(), huge, "b".to_owned()];
    let refused: Vec<usize> = spill
        .append_batch(&items)
        .into_iter()
        .map(|r| r.0)
        .collect();
    assert_eq!(refused, vec![1]);
    run(spill.take_flush())?;
    assert_eq!(
        spill.peek_front_n(10)?,
        vec!["a".to_owned(), "b".to_owned()]
    );
    Ok(())
}

#[test]
fn acks_owe_their_sync_instead_of_syncing_inline() -> StoreResult<()> {
    let tmp = TempPath::new("batch-acks");
    let mut spill = open(&tmp, SyncPolicy::EveryAppend)?;
    assert!(spill.append_batch(&words(1..=70)).is_empty());
    run(spill.take_flush())?;
    for _ in 0..63 {
        spill.ack_front()?;
    }
    assert!(spill.take_flush().is_none());
    spill.ack_front()?;
    run(spill.take_flush())?;
    for _ in 0..6 {
        spill.ack_front()?;
    }
    assert!(spill.is_empty());
    run(spill.take_flush())?;
    assert_eq!(spill.stats().data_syncs, 3);
    Ok(())
}

fn shared_queue(tmp: &TempPath) -> StoreResult<Arc<Mutex<Queue>>> {
    let spill = FileSpill::open(SpillConfig::new(tmp.path(), 1 << 24))?;
    Ok(Arc::new(Mutex::new(IngestQueue::new(
        TwoTierIngestPolicy::with_spill(4, 2, spill)?,
    ))))
}

fn lock(queue: &Mutex<Queue>) -> std::sync::MutexGuard<'_, Queue> {
    queue.lock().unwrap_or_else(PoisonError::into_inner)
}

fn timestamps(batch: &crate::pipeline::Batch) -> Vec<i64> {
    batch
        .iter()
        .filter_map(|(_, item)| match item {
            IngestItem::Sample(s) => Some(s.timestamp_ms),
            IngestItem::Audit(_) => None,
        })
        .collect()
}

#[test]
fn queue_drains_while_a_batch_flush_is_pending() -> StoreResult<()> {
    let tmp = TempPath::new("batch-queue-pending");
    let queue = shared_queue(&tmp)?;
    let items = (1..=5).map(|ts| IngestItem::Sample(historian_sample(1, ts, 1.0)));
    let batch = lock(&queue).submit_critical_batch(items.collect());
    assert!(batch.rejected.is_empty());
    let flush = batch.flush;
    // The sync is detached from the lock: the consumer claims and settles meanwhile.
    let claimed = lock(&queue).claim_batch(16)?;
    assert_eq!(timestamps(&claimed), vec![1, 2, 3, 4, 5]);
    lock(&queue).ack_batch(claimed)?;
    run(flush)?;
    let owed = lock(&queue).take_flush();
    run(owed)?;
    assert_eq!(lock(&queue).stats().spill_len, 0);
    Ok(())
}

#[test]
fn concurrent_batches_and_drain_keep_order_with_slow_syncs() -> StoreResult<()> {
    let tmp = TempPath::new("batch-queue-order");
    let queue = shared_queue(&tmp)?;
    let producer_queue = Arc::clone(&queue);
    let (done_tx, done_rx) = sync_channel::<()>(1);
    let producer = thread::Builder::new()
        .name("test-producer".to_owned())
        .spawn(move || -> StoreResult<()> {
            for step in 0..20_i64 {
                let items = (0..5_i64)
                    .map(|k| IngestItem::Sample(historian_sample(1, step * 5 + k + 1, 1.0)));
                let batch = lock(&producer_queue).submit_critical_batch(items.collect());
                if !batch.rejected.is_empty() {
                    return Err(io("item refused"));
                }
                if let Some(flush) = batch.flush {
                    thread::sleep(Duration::from_millis(5));
                    flush.run()?;
                }
            }
            let _ = done_tx.send(());
            Ok(())
        })
        .map_err(io)?;
    let mut seen = Vec::new();
    let mut finished = false;
    while seen.len() < 100 {
        let claimed = lock(&queue).claim_batch(7)?;
        seen.extend(timestamps(&claimed));
        let empty = claimed.is_empty();
        lock(&queue).ack_batch(claimed)?;
        if empty {
            if finished {
                break;
            }
            finished = done_rx.recv_timeout(Duration::from_millis(2)).is_ok();
        }
    }
    producer.join().map_err(|_| io("producer panicked"))??;
    assert_eq!(seen, (1..=100).collect::<Vec<i64>>());
    Ok(())
}
