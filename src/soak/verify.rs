//! End-of-run checks against the node's SQLite database after it stopped: the audit chain,
//! alarm latency from sealed timestamps, and every compliance value forced at the simulator.

use std::path::Path;

use scadar_core::{Quality, TagId};
use scadar_store::{AuditStore, HistorianStore, HistoryQuery, SqliteStore};
use scadar_worm::{Ed25519SoftwareSigner, HashChain};
use serde_json::Value;

use super::ledger::TssWrite;
use crate::fat::checks_audit::verify_record_signatures;
use crate::fat::config::{TAG_LEVEL, TAG_TSS};
use crate::fat::node_api::payload_field;

/// Slack after the next compliance write within which a stored row still counts.
const COMPLIANCE_SLACK_MS: i64 = 5_000;

/// What the stored database shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct StoreVerdict {
    /// Stored audit records.
    pub(super) audit_records: u64,
    /// Chain problem, if any: gap, broken link, bad hash, or bad signature.
    pub(super) chain_error: Option<String>,
    /// Event type of the last stored record.
    pub(super) last_event: Option<String>,
    /// Sealed `alarm.activate` time minus the excursion write time, per excursion.
    pub(super) latencies_ms: Vec<u64>,
    /// Excursions with no activation before the next one.
    pub(super) missing_alarms: usize,
    /// Compliance values forced at the simulator.
    pub(super) compliance_written: usize,
    /// Compliance values not stored, or never seen by the node.
    pub(super) compliance_lost: usize,
}

/// Latency of each excursion (Unix ms, ascending) to the first activation at or after it
/// and before the next excursion; `None` where there is none.
pub(super) fn match_alarms(excursions: &[i64], activations: &[i64]) -> Vec<Option<u64>> {
    excursions
        .iter()
        .enumerate()
        .map(|(i, &at)| {
            let until = excursions
                .get(i.saturating_add(1))
                .copied()
                .unwrap_or(i64::MAX);
            activations
                .iter()
                .find(|&&a| a >= at && a < until)
                .map(|&a| u64::try_from(a.saturating_sub(at)).unwrap_or(0))
        })
        .collect()
}

/// Writes with no good stored row of their value between the write and the next write.
pub(super) fn lost_compliance(writes: &[TssWrite], rows: &[(i64, f64, Quality)]) -> usize {
    writes
        .iter()
        .enumerate()
        .filter(|(i, w)| {
            let until = writes
                .get(i.saturating_add(1))
                .map_or(i64::MAX, |n| n.at_ms.saturating_add(COMPLIANCE_SLACK_MS));
            let want = f64::from(w.register) / 10.0;
            let stored = rows.iter().any(|(ts, v, q)| {
                *ts >= w.at_ms && *ts <= until && *q == Quality::Good && (v - want).abs() < 0.05
            });
            !(w.confirmed && stored)
        })
        .count()
}

fn level_activations(records: &[scadar_worm::WormRecord]) -> Vec<i64> {
    records
        .iter()
        .filter(|r| {
            r.event_type == "alarm.activate"
                && payload_field(r, &["tag"]).as_ref().and_then(Value::as_str) == Some(TAG_LEVEL.1)
        })
        .map(|r| r.timestamp_ms)
        .collect()
}

fn check_chain(
    records: &[scadar_worm::WormRecord],
    signer: &Ed25519SoftwareSigner,
) -> Option<String> {
    if let Some((i, r)) = (0_u64..).zip(records).find(|(i, r)| r.sequence != *i) {
        return Some(format!(
            "record #{} stored where #{i} was expected",
            r.sequence
        ));
    }
    if let Err(e) = HashChain::verify_slice(records) {
        return Some(format!("chain: {e}"));
    }
    verify_record_signatures(records, signer).err()
}

/// Read `db` and judge the run's evidence against it.
pub(super) fn verify_store(
    db: &Path,
    signer: &Ed25519SoftwareSigner,
    excursions: &[i64],
    writes: &[TssWrite],
) -> Result<StoreVerdict, String> {
    let store = SqliteStore::open(db).map_err(|e| format!("open {}: {e}", db.display()))?;
    let records = store
        .load_all_audit()
        .map_err(|e| format!("audit read: {e}"))?;
    let rows: Vec<(i64, f64, Quality)> = store
        .query_range(HistoryQuery {
            tag_id: TagId(TAG_TSS.0),
            start_ms: 0,
            end_ms: i64::MAX,
            limit: None,
        })
        .map_err(|e| format!("historian read: {e}"))?
        .into_iter()
        .map(|s| (s.timestamp_ms, s.value, s.quality))
        .collect();
    let matched = match_alarms(excursions, &level_activations(&records));
    Ok(StoreVerdict {
        audit_records: u64::try_from(records.len()).unwrap_or(u64::MAX),
        chain_error: check_chain(&records, signer),
        last_event: records.last().map(|r| r.event_type.clone()),
        latencies_ms: matched.iter().flatten().copied().collect(),
        missing_alarms: matched.iter().filter(|m| m.is_none()).count(),
        compliance_written: writes.len(),
        compliance_lost: lost_compliance(writes, &rows),
    })
}
