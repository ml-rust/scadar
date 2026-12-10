//! Latest alarm list published by the engine thread for the operator screens.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};

use crate::engine::AlarmView;

/// Alarm rows needing attention, each stamped with the time it entered its state, and a
/// revision bumped whenever the rows change.
#[derive(Debug, Default)]
pub(super) struct AlarmBoard {
    rows: RwLock<Vec<AlarmView>>,
    rev: AtomicU64,
}

impl AlarmBoard {
    /// Replace the rows with `rows` built at step time `now`: a row keeps its previous
    /// `since_ms` while its state is unchanged, else it is stamped `now`. The revision
    /// moves only when the stamped rows differ from the previous ones.
    pub(super) fn refresh(&self, mut rows: Vec<AlarmView>, now: i64) {
        let mut board = self.rows.write().unwrap_or_else(PoisonError::into_inner);
        let previous: BTreeMap<&str, &AlarmView> =
            board.iter().map(|r| (r.tag.as_str(), r)).collect();
        for row in &mut rows {
            let kept = previous
                .get(row.tag.as_str())
                .filter(|p| p.state == row.state)
                .and_then(|p| p.since_ms);
            row.since_ms = Some(kept.unwrap_or(now));
        }
        if *board != rows {
            *board = rows;
            self.rev.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Current rows.
    pub(super) fn rows(&self) -> Vec<AlarmView> {
        self.rows
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Revision of the rows: starts at 0 and grows by one with each change.
    pub(super) fn rev(&self) -> u64 {
        self.rev.load(Ordering::Acquire)
    }
}
