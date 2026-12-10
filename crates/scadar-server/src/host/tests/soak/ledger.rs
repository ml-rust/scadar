//! Evidence gathered during a virtual soak: what the engine sealed and emitted, alarm
//! timing, recovery times, step durations, and hourly state sizes.

use std::collections::BTreeMap;

use scadar_core::{IngestStats, IngestTier};
use scadar_store::IngestItem;
use serde_json::Value;

use super::plant::FLOW;

/// One sealed audit record as emitted by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sealed {
    pub(super) sequence: u64,
    pub(super) record_hash: String,
}

/// Counters and samples of one run.
#[derive(Debug, Default)]
pub(super) struct Ledger {
    /// Every sealed audit record, in emission order.
    pub(super) sealed: Vec<Sealed>,
    /// Every compliance sample `(timestamp_ms, value bits)`, in emission order.
    pub(super) compliance: Vec<(i64, u64)>,
    /// Wall time of each engine step, in nanoseconds.
    pub(super) step_ns: Vec<u64>,
    /// Excursion start to `alarm.activate`, in virtual ms.
    pub(super) alarm_latency_ms: Vec<u64>,
    /// Excursions started.
    pub(super) excursions: u64,
    /// Excursion waiting for its activation.
    pub(super) pending_excursion: Option<u64>,
    /// Excursions that ended without an activation.
    pub(super) missed_alarms: u64,
    /// Activations with no excursion pending.
    pub(super) unexpected_alarms: u64,
    /// Storage outages started.
    pub(super) outages: u64,
    /// Comm losses started.
    pub(super) comm_losses: u64,
    /// End of the current outage, while the queue still holds critical items.
    pub(super) recovering_since: Option<u64>,
    /// Outage end to empty memory queue and spill, in virtual ms, per outage.
    pub(super) recovery_ms: Vec<u64>,
    /// Largest spill length seen.
    pub(super) peak_spill: usize,
    /// Largest CVT seen.
    pub(super) peak_cvt: usize,
    /// Failed critical deliveries.
    pub(super) store_failures: u64,
    /// Critical items the queue refused.
    pub(super) critical_rejected: u64,
    /// Driver writes dispatched.
    pub(super) writes: u64,
    /// Readback mismatches raised.
    pub(super) readback_mismatches: u64,
    /// Refused operator commands.
    pub(super) refused: Vec<String>,
    /// Engine faults and queue errors.
    pub(super) faults: Vec<String>,
    /// State sizes at the end of each virtual hour.
    pub(super) footprints: Vec<BTreeMap<&'static str, usize>>,
    /// Queue statistics after the final drain.
    pub(super) final_stats: Option<IngestStats>,
}

fn payload_tag(payload: &str) -> Option<String> {
    let value: Value = serde_json::from_str(payload).ok()?;
    value.get("tag")?.as_str().map(str::to_owned)
}

impl Ledger {
    /// Record one ingest item emitted at `now`; an activation schedules an acknowledgement.
    pub(super) fn note(
        &mut self,
        now: u64,
        tier: IngestTier,
        item: &IngestItem,
        ack_at: &mut Option<u64>,
        ack_delay_ms: u64,
    ) {
        match (tier, item) {
            (_, IngestItem::Audit(r)) => {
                self.sealed.push(Sealed {
                    sequence: r.sequence,
                    record_hash: r.record_hash.clone(),
                });
                if r.event_type == "alarm.activate"
                    && payload_tag(&r.payload).as_deref() == Some("LEVEL")
                {
                    match self.pending_excursion.take() {
                        Some(at) => self.alarm_latency_ms.push(now.saturating_sub(at)),
                        None => self.unexpected_alarms = self.unexpected_alarms.saturating_add(1),
                    }
                    *ack_at = Some(now.saturating_add(ack_delay_ms));
                }
            }
            (IngestTier::Critical, IngestItem::Sample(s)) if s.tag_id.0 == FLOW.0 => {
                self.compliance.push((s.timestamp_ms, s.value.to_bits()));
            }
            _ => {}
        }
    }

    /// Percentile `p` (0..=100) of `values`.
    pub(super) fn percentile(values: &[u64], p: usize) -> u64 {
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        let index = sorted.len().saturating_mul(p) / 100;
        sorted
            .get(index.min(sorted.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0)
    }
}
