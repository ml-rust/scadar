//! Operator alarm state replication between the two nodes of a pair.
//!
//! The leader derives one [`AlarmStateRecord`] per alarm from its alarm manager and emits a
//! numbered [`AlarmStateDelta`] in [`Outputs::alarm_state`] whenever one changes. The standby
//! takes the leader's records into its own alarm manager without raising or clearing a
//! process condition and without sealing an audit record (the leader sealed the change),
//! and re-applies them after its own process transitions, so its state is always the
//! leader's operator state over its own measured conditions. Messages from a term older
//! than the newest leader term known are ignored. Process values and select-before-operate
//! selections are never replicated: a failover cancels pending selections.

use std::collections::{BTreeMap, BTreeSet};

use scadar_core::{
    AlarmMachine, AlarmState, BypassCategory, BypassEntry, BypassLimits, CoreError, HaRole, TagId,
};
use serde::Serialize;

use super::error::EngineError;
use super::io::Outputs;
use super::replica_types::{
    AlarmStateDelta, AlarmStateRecord, AlarmStateSync, HA_STATE_ADOPTED, OutOfServiceState,
    ShelveState,
};
use super::state::Engine;

/// Replicated alarm state of a pair node.
#[derive(Debug, Clone, Default)]
pub(super) struct Replica {
    /// Last record per alarm tag name: published as leader, adopted as standby.
    pub(super) book: BTreeMap<String, AlarmStateRecord>,
    /// Sequence of the newest record in `book`.
    pub(super) seq: u64,
    /// Newest leader term a replication message arrived under.
    pub(super) leader_term: u64,
    /// Operator and time of the last acknowledgement per alarm.
    pub(super) acks: BTreeMap<TagId, (String, i64)>,
    /// Messages ignored for an old term.
    pub(super) stale: u64,
}

impl Replica {
    /// Book holding the initial record of every alarm in `names`, at sequence 0.
    pub(super) fn new<'a>(names: impl IntoIterator<Item = &'a String>) -> Self {
        Self {
            book: names
                .into_iter()
                .map(|n| (n.clone(), AlarmStateRecord::normal(n.clone())))
                .collect(),
            ..Self::default()
        }
    }

    /// Keep the records of the alarms in `names` only, adding the initial record of each
    /// new one; used after a configuration reload.
    pub(super) fn track<'a>(&mut self, names: impl IntoIterator<Item = &'a String>) {
        let names: BTreeSet<&String> = names.into_iter().collect();
        self.book.retain(|tag, _| names.contains(tag));
        for name in names {
            if !self.book.contains_key(name) {
                self.book
                    .insert(name.clone(), AlarmStateRecord::normal(name.clone()));
            }
        }
    }
}

#[derive(Serialize)]
struct AdoptedPayload {
    seq: u64,
    term: u64,
    alarms: usize,
}

/// Fail unless each bypass in `record` ends within the limit the leader enforces (plus skew).
fn check_bypass(
    limits: &BypassLimits,
    skew_ms: i64,
    now: i64,
    record: &AlarmStateRecord,
) -> Result<(), CoreError> {
    let bounds = record
        .shelve
        .as_ref()
        .map(|s| (BypassCategory::Shelved, s.until_ms))
        .into_iter()
        .chain(
            record
                .out_of_service
                .as_ref()
                .map(|o| (BypassCategory::Oos(o.kind), o.until_ms)),
        );
    for (kind, until_ms) in bounds {
        let max_ms = limits.max_for(kind);
        let allowed = now.saturating_add(max_ms).saturating_add(skew_ms);
        if until_ms > allowed {
            return Err(CoreError::InvalidDuration {
                duration_ms: until_ms.saturating_sub(now),
                max_ms,
            });
        }
    }
    Ok(())
}

/// `record` without any bypass whose deadline is at or before `now`: such a bypass has
/// expired (or expires now) on this node, so adopting it again would repeat the expiry.
fn without_expired(now: i64, record: &AlarmStateRecord) -> AlarmStateRecord {
    let mut record = record.clone();
    if record.shelve.as_ref().is_some_and(|s| s.until_ms <= now) {
        record.shelve = None;
    }
    if record
        .out_of_service
        .as_ref()
        .is_some_and(|o| o.until_ms <= now)
    {
        record.out_of_service = None;
    }
    record
}

fn bypass_of(tag: TagId, record: &AlarmStateRecord) -> Option<BypassEntry> {
    if let Some(s) = &record.shelve {
        return Some(BypassEntry {
            tag_id: tag,
            kind: BypassCategory::Shelved,
            expires_at_ms: s.until_ms,
            reason: s.reason.clone(),
            by: s.by.clone(),
            work_order: None,
        });
    }
    record.out_of_service.as_ref().map(|o| BypassEntry {
        tag_id: tag,
        kind: BypassCategory::Oos(o.kind),
        expires_at_ms: o.until_ms,
        reason: o.reason.clone(),
        by: o.by.clone(),
        work_order: o.work_order.clone(),
    })
}

impl Engine {
    /// Replication sequence this node holds.
    #[must_use]
    pub const fn replication_seq(&self) -> u64 {
        self.replica.seq
    }

    /// Operator alarm state this node holds, by tag name.
    #[must_use]
    pub const fn alarm_states(&self) -> &BTreeMap<String, AlarmStateRecord> {
        &self.replica.book
    }

    /// Replication messages ignored because their term was older than the known leader's.
    #[must_use]
    pub const fn replication_stale(&self) -> u64 {
        self.replica.stale
    }

    /// Operator state of `tag` as its alarm machine holds it now.
    fn derive_record(&mut self, tag: TagId) -> Option<AlarmStateRecord> {
        let machine = self.alarms.machine(tag)?;
        let acked = !matches!(
            machine.state(),
            AlarmState::UnackActive | AlarmState::UnackCleared
        );
        let bypass = machine.bypass_entry().cloned();
        if !acked {
            self.replica.acks.remove(&tag);
        }
        let ack = self.replica.acks.get(&tag).cloned();
        let mut record = AlarmStateRecord::normal(self.tag_name(tag));
        record.acked = acked;
        record.ack_by = ack.as_ref().map(|(by, _)| by.clone());
        record.ack_at_ms = ack.map(|(_, at)| at);
        match bypass {
            Some(b) if b.kind == BypassCategory::Shelved => {
                record.shelve = Some(ShelveState {
                    until_ms: b.expires_at_ms,
                    by: b.by,
                    reason: b.reason,
                });
            }
            Some(b) => {
                if let BypassCategory::Oos(kind) = b.kind {
                    record.out_of_service = Some(OutOfServiceState {
                        kind,
                        until_ms: b.expires_at_ms,
                        by: b.by,
                        reason: b.reason,
                        work_order: b.work_order,
                    });
                }
            }
            None => {}
        }
        Some(record)
    }

    /// After alarm outcomes on `tags`: a pair leader publishes each changed record, a pair
    /// standby that has heard from a leader re-applies its records over its own transitions.
    pub(super) fn replicate_tags(&mut self, now: i64, tags: &BTreeSet<TagId>, out: &mut Outputs) {
        if self.pair.is_none() {
            return;
        }
        let leader = self.ha.role() == HaRole::Active;
        for tag in tags {
            if leader {
                self.publish_record(now, *tag, out);
            } else if self.replica.leader_term > 0 {
                self.reapply_record(now, *tag, out);
            }
        }
    }

    /// Standby: re-apply the book's record of `tag` over its own transitions.
    fn reapply_record(&mut self, now: i64, tag: TagId, out: &mut Outputs) {
        if let Some(held) = self.replica.book.get(&self.tag_name(tag)).cloned() {
            self.take_record(now, tag, held, out);
        }
    }

    /// Standby: adopt `record` for `tag` and store it in the book; returns what was stored.
    ///
    /// A bypass whose deadline has passed is never restored. When this node has already
    /// ended it, the book takes the local post-expiry state instead, so the expiry is
    /// sealed at most once per bypass.
    fn take_record(
        &mut self,
        now: i64,
        tag: TagId,
        record: AlarmStateRecord,
        out: &mut Outputs,
    ) -> AlarmStateRecord {
        let live = without_expired(now, &record);
        let local = if live == record {
            None
        } else {
            self.derive_record(tag)
                .filter(|l| l.shelve.is_none() && l.out_of_service.is_none())
        };
        let stored = if let Some(local) = local {
            local
        } else {
            self.adopt_record(tag, &live, out);
            live
        };
        self.replica.book.insert(stored.tag.clone(), stored.clone());
        stored
    }

    fn publish_record(&mut self, now: i64, tag: TagId, out: &mut Outputs) {
        let Some(record) = self.derive_record(tag) else {
            return;
        };
        if self.replica.book.get(&record.tag) == Some(&record) {
            return;
        }
        self.replica.seq = self.replica.seq.saturating_add(1);
        self.replica.book.insert(record.tag.clone(), record.clone());
        out.alarm_state.push(AlarmStateDelta {
            seq: self.replica.seq,
            at_ms: now,
            record,
        });
    }

    fn adopt_record(&mut self, tag: TagId, record: &AlarmStateRecord, out: &mut Outputs) {
        match (&record.ack_by, record.ack_at_ms, record.acked) {
            (Some(by), Some(at), true) => {
                self.replica.acks.insert(tag, (by.clone(), at));
            }
            _ => {
                self.replica.acks.remove(&tag);
            }
        }
        let bypass = bypass_of(tag, record);
        if let Err(e) = self.alarms.adopt_operator_state(tag, record.acked, bypass) {
            out.faults.push(e.into());
        }
    }

    /// Drop the replicated operator state of `tag`: no acknowledgement, shelve or
    /// out-of-service window is kept, and its own measured condition decides the state
    /// (an active condition is unacknowledged, an inactive one normal).
    fn reset_record(&mut self, seq: u64, now: i64, tag: TagId, out: &mut Outputs) {
        let active = self
            .alarms
            .machine(tag)
            .is_some_and(AlarmMachine::is_condition_active);
        let mut record = AlarmStateRecord::normal(self.tag_name(tag));
        record.acked = !active;
        self.adopt_record(tag, &record, out);
        self.replica.book.insert(record.tag.clone(), record.clone());
        out.alarm_state.push(AlarmStateDelta {
            seq,
            at_ms: now,
            record,
        });
    }

    /// Apply replicated state from the pair leader.
    ///
    /// Ignored unless this node is a standby; ignored and counted when `sync` carries a term
    /// older than the newest leader term known. Records of unknown alarms are skipped. A
    /// snapshot replaces the book: an alarm it omits loses its replicated operator state.
    /// A bypass whose deadline has already passed here is not adopted.
    pub(super) fn on_alarm_state(
        &mut self,
        now: i64,
        sync: AlarmStateSync,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if self.pair.is_none() {
            return Err(EngineError::NotPaired);
        }
        if self.ha.role() != HaRole::Standby {
            return Ok(());
        }
        let term = sync.term();
        let known = self.ha.term().max(self.replica.leader_term);
        if term < known {
            self.replica.stale = self.replica.stale.saturating_add(1);
            return Ok(());
        }
        let new_term = term > self.replica.leader_term;
        self.replica.leader_term = term;
        let ids: BTreeMap<String, TagId> = self
            .bindings
            .keys()
            .map(|t| (self.tag_name(*t), *t))
            .collect();
        let (seq, records) = match sync {
            AlarmStateSync::Snapshot { seq, records, .. } => {
                self.replica.seq = seq;
                let named: BTreeSet<&String> = records.iter().map(|r| &r.tag).collect();
                let absent: Vec<String> = self
                    .replica
                    .book
                    .keys()
                    .filter(|t| !named.contains(t))
                    .cloned()
                    .collect();
                for name in absent {
                    if let Some(tag) = ids.get(&name).copied() {
                        self.reset_record(seq, now, tag, out);
                    }
                }
                let records = records.into_iter().map(|r| (seq, now, r)).collect();
                (seq, records)
            }
            AlarmStateSync::Deltas { deltas, .. } => {
                let floor = if new_term { 0 } else { self.replica.seq };
                let records: Vec<_> = deltas
                    .into_iter()
                    .filter(|d| d.seq > floor)
                    .map(|d| (d.seq, d.at_ms, d.record))
                    .collect();
                let top = records.iter().map(|(s, _, _)| *s).max();
                (top.unwrap_or(self.replica.seq), records)
            }
        };
        for (record_seq, at_ms, record) in records {
            let Some(tag) = ids.get(&record.tag).copied() else {
                continue;
            };
            let skew_ms = self.ha.config().clock_skew_margin_ms;
            if let Err(e) = check_bypass(&self.alarms.policy().bypass, skew_ms, now, &record) {
                out.faults.push(e.into());
                continue;
            }
            let record = self.take_record(now, tag, record, out);
            out.alarm_state.push(AlarmStateDelta {
                seq: record_seq,
                at_ms,
                record,
            });
        }
        self.replica.seq = seq;
        Ok(())
    }

    /// A pair node that just took the lead seals one [`HA_STATE_ADOPTED`] record with the
    /// sequence it holds, then publishes any alarm whose own state differs from it.
    pub(super) fn on_promoted(&mut self, now: i64, out: &mut Outputs) -> Result<(), EngineError> {
        if self.pair.is_none() {
            return Ok(());
        }
        let payload = AdoptedPayload {
            seq: self.replica.seq,
            term: self.ha.term(),
            alarms: self.replica.book.len(),
        };
        self.audit.seal(out, now, HA_STATE_ADOPTED, &payload)?;
        let tags: BTreeSet<TagId> = self.bindings.keys().copied().collect();
        self.replicate_tags(now, &tags, out);
        Ok(())
    }
}
