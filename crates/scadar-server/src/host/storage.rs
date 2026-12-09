use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use scadar_core::{MAX_CLAIM_BATCH, SpillFlush};
use scadar_store::{AuditStore, FileSpill, HistorianStore, IngestItem, IngestQueue, IngestSink};

use super::health::{AliveGuard, HealthState, add, add_usize};
use super::options::StorageSummary;

/// Ingest queue shared by the engine (producer) and storage (consumer) threads.
pub(super) type SharedQueue = Arc<Mutex<IngestQueue<FileSpill<IngestItem>>>>;

/// Longest idle wait between empty claims when no wake arrives.
const IDLE_WAIT: Duration = Duration::from_millis(100);
/// First retry delay after a failed delivery.
const MIN_BACKOFF: Duration = Duration::from_millis(50);
/// Longest retry delay after repeated failures.
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Lock the queue for one call; a poisoned lock is recovered, never propagated.
pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Pump {
    Idle,
    Delivered,
    Failed,
}

/// Sole owner of the [`IngestSink`]: claims batches, writes them, and settles them.
pub(super) struct StorageWorker<H, A> {
    pub(super) sink: IngestSink<H, A>,
    pub(super) queue: SharedQueue,
    pub(super) state: Arc<HealthState>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) wake: Receiver<()>,
    pub(super) drain_timeout: Duration,
}

impl<H: HistorianStore, A: AuditStore> StorageWorker<H, A> {
    /// Deliver until stopped, then drain the queue (bounded by `drain_timeout`) and flush SDT.
    ///
    /// Critical items still in memory after the drain are moved into the spill ahead of the
    /// spilled items, so the next start delivers them first and in order.
    ///
    /// The queue lock is held only for one claim or one settle, never across a store write
    /// or a spill sync.
    pub(super) fn run(mut self) -> StorageSummary {
        let state = Arc::clone(&self.state);
        let _alive = AliveGuard::new(&state.storage_alive);
        let mut summary = StorageSummary::default();
        let mut backoff = MIN_BACKOFF;
        let mut deadline: Option<Instant> = None;
        loop {
            if deadline.is_none() && self.stop.load(Ordering::Acquire) {
                let now = Instant::now();
                deadline = Some(now.checked_add(self.drain_timeout).unwrap_or(now));
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            match self.pump(&mut summary) {
                Pump::Idle if deadline.is_some() => break,
                Pump::Idle => match self.wake.recv_timeout(IDLE_WAIT) {
                    Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => thread::sleep(IDLE_WAIT),
                },
                Pump::Delivered => backoff = MIN_BACKOFF,
                Pump::Failed => {
                    let wait = deadline.map_or(backoff, |d| {
                        backoff.min(d.saturating_duration_since(Instant::now()))
                    });
                    thread::sleep(wait);
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                }
            }
        }
        match self.sink.flush_sdt() {
            Ok(rows) => summary.sdt_flushed = rows,
            Err(e) => summary.last_error = Some(e.to_string()),
        }
        let flush = {
            let mut queue = lock(&self.queue);
            // Every claimed batch is settled here, so the move cannot meet an open claim.
            if queue.stats().critical_len > 0 {
                match queue.spill_memory() {
                    Ok(moved) => summary.spilled_at_stop = moved,
                    Err(e) => summary.last_error = Some(e.to_string()),
                }
            }
            queue.take_flush()
        };
        self.run_flush(flush);
        let stats = lock(&self.queue).stats();
        state.record_stats(&stats);
        summary.undelivered_memory = stats.critical_len;
        summary.undelivered_spill = stats.spill_len;
        summary
    }

    /// Run an owed spill sync outside the queue lock; a failure is counted and degrades.
    fn run_flush(&self, flush: Option<SpillFlush>) {
        if let Some(flush) = flush
            && flush.run().is_err()
        {
            let mut queue = lock(&self.queue);
            queue.record_flush_failure();
            self.state.record_stats(&queue.stats());
        }
    }

    fn fail(&self, summary: &mut StorageSummary, error: String) -> Pump {
        self.state.store_ok.store(false, Ordering::Release);
        add(&self.state.store_failures, 1);
        summary.last_error = Some(error);
        Pump::Failed
    }

    fn pump(&mut self, summary: &mut StorageSummary) -> Pump {
        let claimed = lock(&self.queue).claim_batch(MAX_CLAIM_BATCH);
        let mut batch = match claimed {
            Ok(batch) => batch,
            Err(e) => return self.fail(summary, e.to_string()),
        };
        if batch.is_empty() {
            lock(&self.queue).requeue_batch(batch);
            return Pump::Idle;
        }
        let report = self.sink.deliver(&batch);
        let rest = batch.split_off(report.settled);
        let (acked, flush) = {
            let mut queue = lock(&self.queue);
            let acked = queue.ack_batch(batch);
            queue.requeue_batch(rest);
            self.state.record_stats(&queue.stats());
            (acked, queue.take_flush())
        };
        self.run_flush(flush);
        let s = &self.state;
        add_usize(&s.delivered_critical, report.delivered_critical);
        add_usize(&s.delivered_telemetry, report.delivered_telemetry);
        add_usize(&s.telemetry_dropped, report.telemetry_dropped);
        summary.delivered_critical = summary
            .delivered_critical
            .saturating_add(u64::try_from(report.delivered_critical).unwrap_or(u64::MAX));
        summary.delivered_telemetry = summary
            .delivered_telemetry
            .saturating_add(u64::try_from(report.delivered_telemetry).unwrap_or(u64::MAX));
        if let Err(e) = acked {
            return self.fail(summary, e.to_string());
        }
        if let Some(e) = report.failure {
            return self.fail(summary, e.to_string());
        }
        s.store_ok.store(true, Ordering::Release);
        summary.last_error = None;
        Pump::Delivered
    }
}
