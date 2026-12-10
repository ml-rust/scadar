//! Latest alarm list published by the engine thread for the operator screens.

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use crate::engine::AlarmView;

/// Alarm rows needing attention, each stamped with the time it entered its state.
#[derive(Debug, Default)]
pub(super) struct AlarmBoard(RwLock<Vec<AlarmView>>);

impl AlarmBoard {
    /// Replace the rows with `rows` built at step time `now`: a row keeps its previous
    /// `since_ms` while its state is unchanged, else it is stamped `now`.
    pub(super) fn refresh(&self, mut rows: Vec<AlarmView>, now: i64) {
        let mut board = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let previous: BTreeMap<&str, &AlarmView> =
            board.iter().map(|r| (r.tag.as_str(), r)).collect();
        for row in &mut rows {
            let kept = previous
                .get(row.tag.as_str())
                .filter(|p| p.state == row.state)
                .and_then(|p| p.since_ms);
            row.since_ms = Some(kept.unwrap_or(now));
        }
        *board = rows;
    }

    /// Current rows.
    pub(super) fn rows(&self) -> Vec<AlarmView> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
