//! Size of every growable piece of engine state, for long-run leak tests.

use std::collections::BTreeMap;

use super::state::Engine;

impl Engine {
    /// Entry counts of the engine's maps and the length of its full debug rendering.
    ///
    /// The debug rendering covers state held inside core types (alarm machines, flood
    /// window, SBO reservations, readback monitor, burst detector, certificate watcher)
    /// that expose no size of their own.
    pub(crate) fn footprint(&self) -> BTreeMap<&'static str, usize> {
        BTreeMap::from([
            ("cvt", self.cvt.len()),
            ("pending_writes", self.pending.len()),
            ("readback_mismatched", self.mismatched.len()),
            ("drivers", self.drivers.len()),
            ("write_targets", self.write_targets.len()),
            ("aggregator_keys", self.aggregator.tracked_keys()),
            ("debug_bytes", format!("{self:?}").len()),
        ])
    }
}
