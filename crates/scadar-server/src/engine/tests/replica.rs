//! Operator alarm state replicated from a pair leader to its standby.

use scadar_core::{AlarmMachine, AlarmState, HaRole, TagId};
use scadar_worm::WormRecord;

use super::pair::{LEASE, pair_engine};
use super::support::{LEVEL, TestResult, level, ok_reply, op, records, session};
use crate::engine::{
    AlarmStateDelta, AlarmStateSync, Engine, EngineInput, HA_STATE_ADOPTED, OperatorAction,
    Outputs, ShelveState,
};

const TICK: u64 = 100;

fn state(e: &Engine) -> Option<AlarmState> {
    e.alarms().machine(TagId(LEVEL)).map(AlarmMachine::state)
}

fn types(chain: &[WormRecord]) -> Vec<&str> {
    chain.iter().map(|r| r.event_type.as_str()).collect()
}

/// Two pair engines stepped by hand; LEVEL reads 5.0 (in alarm) on both.
struct Pair {
    a: Engine,
    b: Engine,
    now: u64,
    a_alive: bool,
    /// Whether A's replication output reaches B.
    forward: bool,
    a_chain: Vec<WormRecord>,
    b_chain: Vec<WormRecord>,
}

impl Pair {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            a: pair_engine("node-a", "node-b", 10)?,
            b: pair_engine("node-b", "node-a", 0)?,
            now: 10_000,
            a_alive: true,
            forward: true,
            a_chain: Vec::new(),
            b_chain: Vec::new(),
        })
    }

    /// One round, each node ticking; A's replication output is handed to B as deltas at A's term.
    fn round(&mut self, extra_a: Vec<EngineInput>) -> (Outputs, Outputs) {
        let ts = i64::try_from(self.now).unwrap_or(i64::MAX);
        let mut out_a = Outputs::default();
        let mut b_inputs = vec![level(5.0, ts)];
        if self.a_alive {
            let view_b = self.b.ha_view();
            let mut inputs = vec![level(5.0, ts), EngineInput::HaPeer { view: Some(view_b) }];
            inputs.extend(extra_a);
            inputs.push(EngineInput::Tick);
            out_a = self.a.step(self.now, inputs);
            self.a_chain.extend(records(&out_a).into_iter().cloned());
            b_inputs.push(EngineInput::HaPeer {
                view: Some(self.a.ha_view()),
            });
            if self.forward && !out_a.alarm_state.is_empty() {
                b_inputs.push(EngineInput::AlarmState(AlarmStateSync::Deltas {
                    term: self.a.ha().term(),
                    deltas: out_a.alarm_state.clone(),
                }));
            }
        } else {
            b_inputs.push(EngineInput::HaPeer { view: None });
        }
        b_inputs.push(EngineInput::Tick);
        let out_b = self.b.step(self.now, b_inputs);
        self.b_chain.extend(records(&out_b).into_iter().cloned());
        self.now += TICK;
        (out_a, out_b)
    }
}

/// A pair with A leading and B standing by, B holding LEVEL shelved by A for `shelve_ms`.
fn shelved_pair(shelve_ms: i64) -> Result<Pair, Box<dyn std::error::Error>> {
    let mut p = Pair::new()?;
    for _ in 0..30 {
        p.round(vec![]);
    }
    let engineer = session("eng.lee")?;
    let shelve = OperatorAction::Shelve {
        tag_id: LEVEL,
        duration_ms: shelve_ms,
        reason: "maintenance".to_owned(),
    };
    let (shelved, _) = p.round(vec![op(&engineer, 1, shelve)]);
    ok_reply(&shelved, 1)?;
    if state(&p.b) != Some(AlarmState::Shelved) {
        return Err("standby did not adopt the shelve".into());
    }
    Ok(p)
}

fn count(chain: &[WormRecord], event: &str) -> usize {
    chain.iter().filter(|r| r.event_type == event).count()
}

#[test]
fn standby_seals_a_replicated_shelve_expiry_once() -> TestResult {
    let mut p = shelved_pair(1_000)?;
    let held =
        p.b.alarm_states()
            .get("LEVEL")
            .cloned()
            .ok_or("no record")?;
    p.forward = false;
    for _ in 0..30 {
        p.round(vec![]);
    }
    assert_eq!(p.b.ha().role(), HaRole::Standby);
    assert_eq!(count(&p.b_chain, "alarm.shelve_expired"), 1);
    assert_ne!(state(&p.b), Some(AlarmState::Shelved));
    let record = p.b.alarm_states().get("LEVEL").ok_or("no record")?;
    assert!(record.shelve.is_none());

    // The leader's late deltas, still shelved or already cleared, change nothing.
    let seq = p.b.replication_seq();
    let cleared =
        p.a.alarm_states()
            .get("LEVEL")
            .cloned()
            .ok_or("no record")?;
    assert!(cleared.shelve.is_none());
    let term = p.a.ha().term();
    let deltas = vec![
        AlarmStateDelta {
            seq: seq + 1,
            at_ms: 0,
            record: held,
        },
        AlarmStateDelta {
            seq: seq + 2,
            at_ms: 0,
            record: cleared,
        },
    ];
    let before = state(&p.b);
    let now = p.now;
    let out = p.b.step(
        now,
        vec![EngineInput::AlarmState(AlarmStateSync::Deltas {
            term,
            deltas,
        })],
    );
    assert!(out.faults.is_empty());
    for _ in 0..10 {
        p.round(vec![]);
    }
    assert_eq!(count(&p.b_chain, "alarm.shelve_expired"), 1);
    assert!(!types(&p.b_chain).contains(&"alarm.shelve"));
    assert_eq!(state(&p.b), before);
    Ok(())
}

#[test]
fn a_bypass_beyond_the_limit_is_rejected() -> TestResult {
    let mut p = Pair::new()?;
    for _ in 0..30 {
        p.round(vec![]);
    }
    let before = state(&p.b);
    let book = p.b.alarm_states().clone();
    let mut record = book.get("LEVEL").cloned().ok_or("no record")?;
    let now = p.now;
    let ts = i64::try_from(now)?;
    // 8 h limit plus the 100 ms clock skew margin, plus one.
    record.shelve = Some(ShelveState {
        until_ms: ts + 8 * 60 * 60 * 1000 + 100 + 1,
        by: "eng.lee".to_owned(),
        reason: "too long".to_owned(),
    });
    let deltas = vec![AlarmStateDelta {
        seq: p.b.replication_seq() + 1,
        at_ms: ts,
        record,
    }];
    let term = p.a.ha().term();
    let out = p.b.step(
        now,
        vec![EngineInput::AlarmState(AlarmStateSync::Deltas {
            term,
            deltas,
        })],
    );
    assert!(!out.faults.is_empty());
    assert!(out.alarm_state.is_empty());
    assert_eq!(state(&p.b), before);
    assert_eq!(p.b.alarm_states(), &book);
    Ok(())
}

#[test]
fn a_snapshot_clears_state_of_alarms_it_omits() -> TestResult {
    let mut p = shelved_pair(60_000)?;
    let now = p.now;
    let out = p.b.step(
        now,
        vec![EngineInput::AlarmState(AlarmStateSync::Snapshot {
            term: p.a.ha().term(),
            seq: 9,
            records: vec![],
        })],
    );
    assert!(out.faults.is_empty());
    assert_eq!(p.b.replication_seq(), 9);
    // LEVEL still reads in alarm here: the condition stays, unacknowledged.
    assert_eq!(state(&p.b), Some(AlarmState::UnackActive));
    let record = p.b.alarm_states().get("LEVEL").ok_or("no record")?;
    assert!(!record.acked);
    assert!(record.ack_by.is_none() && record.shelve.is_none());
    assert!(record.out_of_service.is_none());
    Ok(())
}

#[test]
fn standby_mirrors_ack_and_shelve_and_keeps_them_after_failover() -> TestResult {
    let mut p = Pair::new()?;
    for _ in 0..30 {
        p.round(vec![]);
    }
    assert_eq!(p.a.ha().role(), HaRole::Active);
    assert_eq!(p.b.ha().role(), HaRole::Standby);
    assert_eq!(state(&p.b), Some(AlarmState::UnackActive));

    let operator = session("op.amina")?;
    let engineer = session("eng.lee")?;
    let (acked, _) = p.round(vec![op(
        &operator,
        1,
        OperatorAction::Ack { tag_id: LEVEL },
    )]);
    ok_reply(&acked, 1)?;
    let delta = acked.alarm_state.first().ok_or("ack not published")?;
    assert!(delta.record.acked);
    assert_eq!(delta.record.ack_by.as_deref(), Some("op.amina"));
    assert_eq!(state(&p.b), Some(AlarmState::AckActive));

    let shelve = OperatorAction::Shelve {
        tag_id: LEVEL,
        duration_ms: 60_000,
        reason: "maintenance".to_owned(),
    };
    let (shelved, _) = p.round(vec![op(&engineer, 2, shelve)]);
    ok_reply(&shelved, 2)?;
    assert_eq!(state(&p.b), Some(AlarmState::Shelved));
    let seq = p.b.replication_seq();
    assert_eq!(seq, p.a.replication_seq());
    // Promotion published the unacknowledged alarm, then the ack and the shelve.
    assert_eq!(seq, 3);
    // The leader sealed the changes; the standby did not.
    let b_types = types(&p.b_chain);
    assert!(!b_types.contains(&"alarm.acknowledge"));
    assert!(!b_types.contains(&"alarm.shelve"));

    // A stale term carrying an unshelved, unacknowledged record is ignored.
    let mut stale =
        p.a.alarm_states()
            .get("LEVEL")
            .cloned()
            .ok_or("no record")?;
    stale.acked = false;
    stale.shelve = None;
    let now = p.now;
    let out = p.b.step(
        now,
        vec![EngineInput::AlarmState(AlarmStateSync::Deltas {
            term: 0,
            deltas: vec![AlarmStateDelta {
                seq: seq + 1,
                at_ms: 0,
                record: stale,
            }],
        })],
    );
    assert!(out.alarm_state.is_empty());
    assert_eq!(p.b.replication_stale(), 1);
    assert_eq!(state(&p.b), Some(AlarmState::Shelved));

    p.a_alive = false;
    for _ in 0..(LEASE / 50) {
        p.round(vec![]);
    }
    assert_eq!(p.b.ha().role(), HaRole::Active);
    assert_eq!(state(&p.b), Some(AlarmState::Shelved));
    let adopted: Vec<&WormRecord> = p
        .b_chain
        .iter()
        .filter(|r| r.event_type == HA_STATE_ADOPTED)
        .collect();
    assert_eq!(adopted.len(), 1);
    let payload = adopted.first().map(|r| r.payload.as_str()).unwrap_or("");
    assert!(payload.contains("\"seq\":3"), "{payload}");
    let record = p.b.alarm_states().get("LEVEL").ok_or("no record")?;
    assert!(record.acked && record.shelve.is_some());
    assert_eq!(record.ack_by.as_deref(), Some("op.amina"));
    Ok(())
}

#[test]
fn snapshot_replaces_state_and_a_leader_ignores_replication() -> TestResult {
    let mut p = Pair::new()?;
    for _ in 0..30 {
        p.round(vec![]);
    }
    let mut record =
        p.a.alarm_states()
            .get("LEVEL")
            .cloned()
            .ok_or("no record")?;
    record.acked = true;
    let snapshot = |term| {
        EngineInput::AlarmState(AlarmStateSync::Snapshot {
            term,
            seq: 7,
            records: vec![record.clone()],
        })
    };
    let now = p.now;
    let out = p.b.step(now, vec![snapshot(p.a.ha().term())]);
    assert_eq!(out.alarm_state.len(), 1);
    assert_eq!(p.b.replication_seq(), 7);
    assert_eq!(state(&p.b), Some(AlarmState::AckActive));
    let before = state(&p.a);
    let out = p.a.step(now, vec![snapshot(99)]);
    assert!(out.alarm_state.is_empty());
    assert_eq!(state(&p.a), before);
    Ok(())
}
