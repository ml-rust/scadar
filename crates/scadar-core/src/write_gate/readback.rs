use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::vtq::{TagId, TagValue, VtqSample};

/// Result of a control readback check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadbackOutcome {
    /// A reading matched the commanded value within tolerance.
    Confirmed {
        /// Written tag.
        tag_id: TagId,
        /// Command correlation identifier.
        command_id: String,
        /// Value read back.
        value: TagValue,
        /// Check time in Unix milliseconds.
        at_ms: i64,
    },
    /// No matching reading arrived before the deadline.
    Mismatch {
        /// Written tag.
        tag_id: TagId,
        /// Command correlation identifier.
        command_id: String,
        /// Commanded value.
        expected: TagValue,
        /// Last evaluable value read before the deadline, if any.
        last_seen: Option<TagValue>,
        /// Check time in Unix milliseconds.
        at_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq)]
struct Pending {
    command_id: String,
    expected: TagValue,
    deadline_ms: i64,
    last_seen: Option<TagValue>,
}

/// Compares readings after a control write with the commanded value.
///
/// One expectation per tag; a new write replaces the previous one. Only samples whose quality
/// allows process evaluation count. Values match when `|read - commanded| <= tolerance`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadbackMonitor {
    tolerance: f64,
    pending: BTreeMap<TagId, Pending>,
}

impl ReadbackMonitor {
    /// Create a monitor; `tolerance` must be finite and at least zero.
    pub fn new(tolerance: f64) -> CoreResult<Self> {
        if !tolerance.is_finite() || tolerance < 0.0 {
            return Err(CoreError::InvalidReadbackTolerance);
        }
        Ok(Self {
            tolerance,
            pending: BTreeMap::new(),
        })
    }

    /// Expect `expected` on `tag_id` by `now_ms + timeout_ms`; `timeout_ms` must be positive.
    pub fn arm(
        &mut self,
        tag_id: TagId,
        command_id: impl Into<String>,
        expected: TagValue,
        now_ms: i64,
        timeout_ms: i64,
    ) -> CoreResult<()> {
        if timeout_ms <= 0 {
            return Err(CoreError::InvalidReadbackTimeout { timeout_ms });
        }
        if let TagValue::Float(v) = expected
            && !v.is_finite()
        {
            return Err(CoreError::NonFiniteValue { tag_id: tag_id.0 });
        }
        self.pending.insert(
            tag_id,
            Pending {
                command_id: command_id.into(),
                expected,
                deadline_ms: now_ms.saturating_add(timeout_ms),
                last_seen: None,
            },
        );
        Ok(())
    }

    /// Drop the expectation for `tag_id`; returns whether one existed.
    pub fn cancel(&mut self, tag_id: TagId) -> bool {
        self.pending.remove(&tag_id).is_some()
    }

    /// Number of open expectations.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Check one reading; returns `Confirmed` when it matches an open expectation.
    pub fn observe(&mut self, sample: &VtqSample, now_ms: i64) -> Option<ReadbackOutcome> {
        if !sample.quality.allows_process_evaluation() {
            return None;
        }
        let pending = self.pending.get_mut(&sample.tag_id)?;
        let diff = (sample.value.as_f64() - pending.expected.as_f64()).abs();
        if diff > self.tolerance {
            pending.last_seen = Some(sample.value.clone());
            return None;
        }
        let done = self.pending.remove(&sample.tag_id)?;
        Some(ReadbackOutcome::Confirmed {
            tag_id: sample.tag_id,
            command_id: done.command_id,
            value: sample.value.clone(),
            at_ms: now_ms,
        })
    }

    /// Report a `Mismatch` for every expectation whose deadline passed, in tag order.
    pub fn tick(&mut self, now_ms: i64) -> Vec<ReadbackOutcome> {
        let due: Vec<TagId> = self
            .pending
            .iter()
            .filter_map(|(tag, p)| (now_ms > p.deadline_ms).then_some(*tag))
            .collect();
        due.into_iter()
            .filter_map(|tag_id| {
                self.pending
                    .remove(&tag_id)
                    .map(|p| ReadbackOutcome::Mismatch {
                        tag_id,
                        command_id: p.command_id,
                        expected: p.expected,
                        last_seen: p.last_seen,
                        at_ms: now_ms,
                    })
            })
            .collect()
    }
}
