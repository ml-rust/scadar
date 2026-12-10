//! Health of the Sparkplug B edge node.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::Serialize;

/// State of the Sparkplug B edge node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SparkplugHealth {
    /// A `sparkplug` section is configured and the node publishes.
    pub enabled: bool,
    /// True while the MQTT session to the broker is up and the birth certificate is sent.
    pub connected: bool,
    /// Birth/death sequence number of the current or last session.
    pub bd_seq: u64,
    /// Node birth certificates published, rebirths included.
    pub births: u64,
    /// Sparkplug messages published: births, data, and deaths.
    pub published: u64,
    /// Node commands ignored: anything but a rebirth request, or undecodable.
    pub commands_ignored: u64,
    /// Failed connection attempts and sessions lost.
    pub connect_failures: u64,
}

/// Counters the edge node thread updates.
#[derive(Debug, Default)]
pub(super) struct SparkplugCell {
    pub(super) enabled: AtomicBool,
    pub(super) connected: AtomicBool,
    pub(super) bd_seq: AtomicU64,
    pub(super) births: AtomicU64,
    pub(super) published: AtomicU64,
    pub(super) commands_ignored: AtomicU64,
    pub(super) connect_failures: AtomicU64,
}

impl SparkplugCell {
    /// Point-in-time copy.
    pub(super) fn health(&self) -> SparkplugHealth {
        let load = |a: &AtomicU64| a.load(Ordering::Acquire);
        SparkplugHealth {
            enabled: self.enabled.load(Ordering::Acquire),
            connected: self.connected.load(Ordering::Acquire),
            bd_seq: load(&self.bd_seq),
            births: load(&self.births),
            published: load(&self.published),
            commands_ignored: load(&self.commands_ignored),
            connect_failures: load(&self.connect_failures),
        }
    }
}
