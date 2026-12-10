//! Ownership of a configuration swap's driver runners on the engine thread: the engine
//! loop installs or stops them on the engine's outcome, whether or not the HTTP caller
//! still waits for it.

use std::collections::BTreeMap;
use std::mem;
use std::sync::mpsc::SyncSender;

use super::bridge::ReloadSlot;
use super::reload_drivers::{SharedRunners, commands, lock_runners, replace};
use crate::engine::ReloadOutcome;
use scadar_drivers::{DriverRunner, WriteCommand};

/// Swaps queued to the engine, and runners stopping after a swap.
pub(super) struct SwapHandoff {
    runners: SharedRunners,
    pending: BTreeMap<u64, ReloadSlot>,
    retiring: Vec<DriverRunner>,
}

impl SwapHandoff {
    /// Hand-off over the host runner list `runners`.
    pub(super) fn new(runners: SharedRunners) -> Self {
        Self {
            runners,
            pending: BTreeMap::new(),
            retiring: Vec::new(),
        }
    }

    /// Hold `slot` until the engine answers swap `correlation_id`.
    pub(super) fn hold(&mut self, correlation_id: u64, slot: ReloadSlot) {
        if let Some(stale) = self.pending.insert(correlation_id, slot) {
            self.stop_fresh(stale);
        }
    }

    /// Act on `outcome`, then relay it to its caller.
    ///
    /// On success the new runners take the place of the old ones in the host list and in
    /// `commands`, and the old ones retire: their queued writes are answered with
    /// "driver reconfigured". On refusal or expiry the new runners stop and nothing else
    /// changes. Neither depends on the caller still waiting.
    pub(super) fn finish(
        &mut self,
        outcome: ReloadOutcome,
        commands_by_driver: &mut BTreeMap<String, SyncSender<WriteCommand>>,
    ) {
        let Some(slot) = self.pending.remove(&outcome.correlation_id) else {
            return;
        };
        let ReloadSlot { reply, runners } = slot;
        if outcome.result.is_ok() {
            commands_by_driver.extend(commands(&runners));
            let old = replace(&self.runners, runners);
            for r in &old {
                r.retire();
            }
            self.retiring.extend(old);
        } else {
            for r in &runners {
                r.stop();
            }
            self.retiring.extend(runners);
        }
        // The caller may have given up; the outcome stands all the same.
        let _ = reply.try_send(outcome);
    }

    /// Join the stopping runners whose threads have ended; returns how many still run.
    pub(super) fn reap(&mut self) -> usize {
        if self.retiring.is_empty() {
            return 0;
        }
        let (done, left): (Vec<_>, Vec<_>) = mem::take(&mut self.retiring)
            .into_iter()
            .partition(DriverRunner::is_finished);
        self.retiring = left;
        for r in done {
            // A runner that ended abnormally has stopped all the same.
            let _ = r.join();
        }
        self.retiring.len()
    }

    /// At engine exit: stop the runners of unanswered swaps and any runner still in the
    /// host list, then join every stopping runner.
    ///
    /// The host takes its runner list before it stops the engine, so a runner found in the
    /// list here was installed by a swap after that and would otherwise never stop.
    pub(super) fn close(mut self) {
        for (_, slot) in mem::take(&mut self.pending) {
            self.stop_fresh(slot);
        }
        let late = mem::take(&mut *lock_runners(&self.runners));
        for r in &late {
            r.stop();
        }
        self.retiring.extend(late);
        for r in self.retiring {
            let _ = r.join();
        }
    }

    fn stop_fresh(&mut self, slot: ReloadSlot) {
        for r in &slot.runners {
            r.stop();
        }
        self.retiring.extend(slot.runners);
    }
}
