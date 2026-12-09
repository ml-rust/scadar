use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::siem::SecurityEvent;

/// Rate-limit settings for [`SecurityAggregator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AggregatorConfig {
    /// Length of one aggregation window in milliseconds; must be positive.
    pub window_ms: i64,
    /// Events per key passed through per window; must be positive.
    pub max_per_window: u32,
    /// Maximum tracked keys; must be positive.
    pub max_keys: usize,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_per_window: 5,
            max_keys: 1024,
        }
    }
}

impl AggregatorConfig {
    /// Validate that every field is strictly positive.
    pub fn validate(&self) -> CoreResult<()> {
        if self.window_ms <= 0 {
            return Err(CoreError::InvalidSecurityConfig {
                reason: format!("window_ms ({}) must be greater than zero", self.window_ms),
            });
        }
        if self.max_per_window == 0 {
            return Err(CoreError::InvalidSecurityConfig {
                reason: "max_per_window must be greater than zero".to_owned(),
            });
        }
        if self.max_keys == 0 {
            return Err(CoreError::InvalidSecurityConfig {
                reason: "max_keys must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

/// Result of offering an event to a [`SecurityAggregator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateOutcome {
    /// Forward the event unchanged.
    Emit(SecurityEvent),
    /// Drop the event; it was counted toward the next summary.
    Suppressed,
    /// Forward the event, annotated with the number suppressed in the previous window.
    EmitSummary {
        /// The offered event with `details["suppressed"]` set to `suppressed`.
        event: SecurityEvent,
        /// Events suppressed since the previous window began.
        suppressed: u64,
    },
}

type Key = (&'static str, String, String);

#[derive(Debug, Clone)]
struct Slot {
    window_start: i64,
    count: u32,
    suppressed: u64,
    /// Most recent suppressed event; `None` until one is suppressed in this window.
    last: Option<SecurityEvent>,
}

/// Per-key rate limiter for security events with suppression summaries.
///
/// The key is (kind, actor, `details["peer"]` or else `details["subject"]`). The first
/// `max_per_window` events per window pass; later ones are counted. Kinds where
/// `SecurityEventKind::is_unsuppressible` holds always pass and are never tracked. When the key
/// table is full the key with the oldest window is evicted (its pending count is lost and
/// `overflow` increments). The event timestamp is the clock.
#[derive(Debug, Clone)]
pub struct SecurityAggregator {
    config: AggregatorConfig,
    slots: BTreeMap<Key, Slot>,
    overflow: u64,
}

fn key_of(ev: &SecurityEvent) -> Key {
    let peer = ev
        .details
        .get("peer")
        .or_else(|| ev.details.get("subject"))
        .cloned()
        .unwrap_or_default();
    (ev.kind.event_id(), ev.actor.clone(), peer)
}

impl SecurityAggregator {
    /// Create an aggregator after validating `config`.
    pub fn new(config: AggregatorConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            slots: BTreeMap::new(),
            overflow: 0,
        })
    }

    /// Offer an event and learn whether to forward it.
    pub fn offer(&mut self, ev: SecurityEvent) -> AggregateOutcome {
        if ev.kind.is_unsuppressible() {
            return AggregateOutcome::Emit(ev);
        }
        let key = key_of(&ev);
        let ts = ev.timestamp_ms;
        let window_ms = self.config.window_ms;
        let max = self.config.max_per_window;
        if let Some(slot) = self.slots.get_mut(&key) {
            if ts.saturating_sub(slot.window_start) >= window_ms {
                let suppressed = slot.suppressed;
                *slot = Slot {
                    window_start: ts,
                    count: 1,
                    suppressed: 0,
                    last: None,
                };
                if suppressed == 0 {
                    return AggregateOutcome::Emit(ev);
                }
                return AggregateOutcome::EmitSummary {
                    event: ev.with_detail("suppressed", suppressed.to_string()),
                    suppressed,
                };
            }
            if slot.count < max {
                slot.count = slot.count.saturating_add(1);
                return AggregateOutcome::Emit(ev);
            }
            slot.suppressed = slot.suppressed.saturating_add(1);
            slot.last = Some(ev);
            return AggregateOutcome::Suppressed;
        }
        if self.slots.len() >= self.config.max_keys {
            let oldest = self
                .slots
                .iter()
                .min_by_key(|(_, s)| s.window_start)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.slots.remove(&oldest);
                self.overflow = self.overflow.saturating_add(1);
            }
        }
        self.slots.insert(
            key,
            Slot {
                window_start: ts,
                count: 1,
                suppressed: 0,
                last: None,
            },
        );
        AggregateOutcome::Emit(ev)
    }

    /// Emit one summary per key with pending suppressed events, in key order, and reset the counts.
    ///
    /// Each summary is the most recent suppressed event restamped to `now_ms`, with
    /// `details["suppressed"]` set.
    pub fn flush(&mut self, now_ms: i64) -> Vec<SecurityEvent> {
        let mut out = Vec::new();
        for slot in self.slots.values_mut() {
            if let (true, Some(last)) = (slot.suppressed > 0, &slot.last) {
                let mut ev = last.clone();
                ev.timestamp_ms = now_ms;
                out.push(ev.with_detail("suppressed", slot.suppressed.to_string()));
                slot.suppressed = 0;
            }
        }
        out
    }

    /// Number of keys evicted because the key table was full.
    #[must_use]
    pub const fn overflow(&self) -> u64 {
        self.overflow
    }

    /// Number of keys currently tracked.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.slots.len()
    }
}
