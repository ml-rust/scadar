use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Labelled point-in-time copy of runtime counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    /// Caller label (for example, a shift or report period).
    pub label: String,
    /// Capture time in Unix milliseconds.
    pub at_ms: i64,
    /// Run-status tag.
    pub tag_id: TagId,
    /// Accumulated running time in milliseconds.
    pub total_run_ms: u64,
    /// Accumulated start count.
    pub start_count: u64,
    /// Accumulated excluded time in milliseconds.
    pub excluded_ms: u64,
}

/// Counter change between two [`RuntimeSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDelta {
    /// Run-status tag.
    pub tag_id: TagId,
    /// Label of the earlier snapshot.
    pub from_label: String,
    /// Label of the later snapshot.
    pub to_label: String,
    /// Wall span between captures in milliseconds.
    pub span_ms: u64,
    /// Running time added in milliseconds.
    pub run_ms: u64,
    /// Starts added.
    pub starts: u64,
    /// Excluded time added in milliseconds.
    pub excluded_ms: u64,
}

impl RuntimeSnapshot {
    /// Return the change since `earlier`.
    ///
    /// Rejects a different tag, a later-to-earlier capture time, or any counter that went down.
    pub fn delta_since(&self, earlier: &Self) -> CoreResult<RuntimeDelta> {
        if self.tag_id != earlier.tag_id {
            return Err(CoreError::RuntimeTagMismatch {
                expected: earlier.tag_id.0,
                found: self.tag_id.0,
            });
        }
        if self.at_ms < earlier.at_ms {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: earlier.at_ms,
                found_ms: self.at_ms,
            });
        }
        let span_ms =
            u64::try_from(i128::from(self.at_ms) - i128::from(earlier.at_ms)).unwrap_or(u64::MAX);
        Ok(RuntimeDelta {
            tag_id: self.tag_id,
            from_label: earlier.label.clone(),
            to_label: self.label.clone(),
            span_ms,
            run_ms: counter_delta("total_run_ms", earlier.total_run_ms, self.total_run_ms)?,
            starts: counter_delta("start_count", earlier.start_count, self.start_count)?,
            excluded_ms: counter_delta("excluded_ms", earlier.excluded_ms, self.excluded_ms)?,
        })
    }
}

fn counter_delta(counter: &'static str, earlier: u64, later: u64) -> CoreResult<u64> {
    later
        .checked_sub(earlier)
        .ok_or(CoreError::CounterRegression {
            counter,
            earlier,
            later,
        })
}
