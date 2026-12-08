use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Priority tier for bounded SCADA ingest queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IngestTier {
    /// High-rate analog telemetry: drops oldest sample on saturation so live values stay fresh.
    Telemetry,
    /// Safety, alarm, and audit events: never silently dropped; returns backpressure error when full.
    Critical,
}

/// Outcome returned when enqueuing an item into [`TwoTierIngestPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestAction {
    /// Item was enqueued without eviction.
    Enqueued,
    /// Oldest telemetry item was evicted to make room for the newest sample.
    EnqueuedAfterEvictingOldest,
}

/// Runtime counters for [`TwoTierIngestPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestStats {
    /// Current queued telemetry items.
    pub telemetry_len: usize,
    /// Current queued critical items.
    pub critical_len: usize,
    /// Cumulative telemetry items evicted under saturation.
    pub telemetry_evicted: u64,
    /// Cumulative critical enqueue attempts rejected due to backpressure.
    pub critical_rejected: u64,
}

/// Two-tier bounded ingest policy separating lossy live telemetry from lossless critical events.
///
/// Dequeuing always drains [`IngestTier::Critical`] ahead of [`IngestTier::Telemetry`].
#[derive(Debug, Clone)]
pub struct TwoTierIngestPolicy<T> {
    telemetry_cap: usize,
    critical_cap: usize,
    telemetry: VecDeque<T>,
    critical: VecDeque<T>,
    telemetry_evicted: u64,
    critical_rejected: u64,
}

impl<T> TwoTierIngestPolicy<T> {
    /// Create a new bounded two-tier ingest policy.
    pub fn new(telemetry_cap: usize, critical_cap: usize) -> CoreResult<Self> {
        if telemetry_cap == 0 || critical_cap == 0 {
            return Err(CoreError::ZeroCapacity);
        }
        Ok(Self {
            telemetry_cap,
            critical_cap,
            telemetry: VecDeque::with_capacity(telemetry_cap),
            critical: VecDeque::with_capacity(critical_cap),
            telemetry_evicted: 0,
            critical_rejected: 0,
        })
    }

    /// Push an item into the requested [`IngestTier`].
    pub fn push(&mut self, tier: IngestTier, item: T) -> CoreResult<IngestAction> {
        match tier {
            IngestTier::Telemetry => {
                let evicted = if self.telemetry.len() == self.telemetry_cap {
                    self.telemetry.pop_front();
                    self.telemetry_evicted = self.telemetry_evicted.saturating_add(1);
                    true
                } else {
                    false
                };
                self.telemetry.push_back(item);
                Ok(if evicted {
                    IngestAction::EnqueuedAfterEvictingOldest
                } else {
                    IngestAction::Enqueued
                })
            }
            IngestTier::Critical => {
                if self.critical.len() == self.critical_cap {
                    self.critical_rejected = self.critical_rejected.saturating_add(1);
                    return Err(CoreError::CriticalQueueFull {
                        capacity: self.critical_cap,
                    });
                }
                self.critical.push_back(item);
                Ok(IngestAction::Enqueued)
            }
        }
    }

    /// Pop the next item, strictly prioritizing [`IngestTier::Critical`] over [`IngestTier::Telemetry`].
    pub fn pop_next(&mut self) -> Option<(IngestTier, T)> {
        if let Some(item) = self.critical.pop_front() {
            return Some((IngestTier::Critical, item));
        }
        self.telemetry
            .pop_front()
            .map(|item| (IngestTier::Telemetry, item))
    }

    /// Return current queue lengths and saturation counters.
    #[must_use]
    pub fn stats(&self) -> IngestStats {
        IngestStats {
            telemetry_len: self.telemetry.len(),
            critical_len: self.critical.len(),
            telemetry_evicted: self.telemetry_evicted,
            critical_rejected: self.critical_rejected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_tier_policy_evicts_oldest_telemetry_and_protects_critical() -> CoreResult<()> {
        let mut policy = TwoTierIngestPolicy::new(2, 2)?;

        assert_eq!(
            policy.push(IngestTier::Telemetry, "t1")?,
            IngestAction::Enqueued
        );
        assert_eq!(
            policy.push(IngestTier::Telemetry, "t2")?,
            IngestAction::Enqueued
        );
        assert_eq!(
            policy.push(IngestTier::Telemetry, "t3")?,
            IngestAction::EnqueuedAfterEvictingOldest
        );

        assert_eq!(
            policy.push(IngestTier::Critical, "c1")?,
            IngestAction::Enqueued
        );
        assert_eq!(
            policy.push(IngestTier::Critical, "c2")?,
            IngestAction::Enqueued
        );
        let full = policy.push(IngestTier::Critical, "c3");
        assert!(matches!(
            full,
            Err(CoreError::CriticalQueueFull { capacity: 2 })
        ));

        assert_eq!(policy.stats().telemetry_evicted, 1);
        assert_eq!(policy.stats().critical_rejected, 1);

        // Critical drains before telemetry; oldest telemetry ("t1") was dropped.
        assert_eq!(policy.pop_next(), Some((IngestTier::Critical, "c1")));
        assert_eq!(policy.pop_next(), Some((IngestTier::Critical, "c2")));
        assert_eq!(policy.pop_next(), Some((IngestTier::Telemetry, "t2")));
        assert_eq!(policy.pop_next(), Some((IngestTier::Telemetry, "t3")));
        assert_eq!(policy.pop_next(), None);
        Ok(())
    }
}
