use std::collections::BTreeMap;

use super::flush::SpillFlush;
use super::policy::{CriticalRejected, TwoTierIngestPolicy};
use super::spill::CriticalSpill;

/// Outcome of [`TwoTierIngestPolicy::push_critical_batch`].
#[derive(Debug)]
#[must_use = "run the flush, then handle the refused items"]
pub struct CriticalBatch<T> {
    /// Items accepted, in memory or written to the spill.
    pub accepted: usize,
    /// Items refused, in their original order, each with its cause.
    pub rejected: Vec<CriticalRejected<T>>,
    /// Sync owed for the spilled items under the spill's sync policy; run it outside any
    /// lock guarding the policy, then report a failure with
    /// [`TwoTierIngestPolicy::record_flush_failure`].
    pub flush: Option<SpillFlush>,
}

impl<T, S: CriticalSpill<T>> TwoTierIngestPolicy<T, S> {
    /// Enqueue critical `items` in order, writing every spilled item with one spill call.
    ///
    /// Items go to memory while the spill is empty and memory has room; from the first
    /// item that does not fit, the rest go to the spill through
    /// [`CriticalSpill::append_batch`], so global FIFO order holds. The spill sync is not
    /// run here: it is returned in [`CriticalBatch::flush`] together with any other sync
    /// the spill owes, so a caller sharing the policy behind a lock can sync after
    /// unlocking. Refused items are handed back and raise the degraded condition.
    pub fn push_critical_batch(&mut self, items: Vec<T>) -> CriticalBatch<T> {
        let mut items = items.into_iter();
        let mut accepted = 0_usize;
        let mut to_spill = Vec::new();
        for item in items.by_ref() {
            if self.spill.is_empty() && self.critical.len() < self.critical_cap {
                self.critical.push_back(item);
                accepted = accepted.saturating_add(1);
            } else {
                to_spill.push(item);
                break;
            }
        }
        to_spill.extend(items);
        let mut rejected = Vec::new();
        if !to_spill.is_empty() {
            let mut refused: BTreeMap<usize, _> =
                self.spill.append_batch(&to_spill).into_iter().collect();
            let spilled = to_spill.len().saturating_sub(refused.len());
            for (index, item) in to_spill.into_iter().enumerate() {
                if let Some(error) = refused.remove(&index) {
                    rejected.push(CriticalRejected { error, item });
                }
            }
            if spilled > 0 {
                accepted = accepted.saturating_add(spilled);
                self.critical_spilled = self
                    .critical_spilled
                    .saturating_add(u64::try_from(spilled).unwrap_or(u64::MAX));
                self.monitor.record_spill_success();
            }
            for _ in &rejected {
                self.note_spill_failure();
            }
        }
        let flush = self.spill.take_flush();
        self.evaluate();
        CriticalBatch {
            accepted,
            rejected,
            flush,
        }
    }

    /// Take the sync the spill owes for frames written since the last flush, if any.
    ///
    /// Acknowledgements written by [`Self::commit_batch`] are synced this way; run the
    /// flush after releasing any lock guarding the policy.
    pub fn take_flush(&mut self) -> Option<SpillFlush> {
        self.spill.take_flush()
    }

    /// Record that a flush from [`Self::take_flush`] or [`Self::push_critical_batch`]
    /// failed: counts a spill failure and raises the degraded condition.
    ///
    /// The written items stay in the spill and are still delivered, but a power loss may
    /// lose them.
    pub fn record_flush_failure(&mut self) {
        self.note_spill_failure();
        self.evaluate();
    }
}
