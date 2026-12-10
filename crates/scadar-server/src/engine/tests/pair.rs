//! Two pair engines exchanging lease views through a deterministic harness.

use std::error::Error;

use scadar_core::{CoreError, FencingGuard, HaConfig, HaRole, TagValue};
use scadar_worm::{GENESIS_PREV_HASH, WormRecord};

use super::support::{TestResult, VALVE, level, loaded, op, records, session, setup};
use crate::config::{HaMode, HaSection};
use crate::engine::{
    DriverWrite, Engine, EngineError, EngineInput, HA_ROLE, OperatorAction, PeerView,
};
use scadar_drivers::{Clock, VirtualClock};

const TICK: u64 = 100;
pub(super) const LEASE: i64 = 1_000;
const SKEW: i64 = 100;

pub(super) fn pair_engine(id: &str, peer: &str, priority: u32) -> Result<Engine, Box<dyn Error>> {
    let mut l = loaded("full")?;
    id.clone_into(&mut l.config.node.id);
    l.config.ha = HaSection {
        mode: HaMode::Pair,
        peer_url: Some("http://127.0.0.1:1".to_owned()),
        peer_id: Some(peer.to_owned()),
        poll_ms: 100,
        priority,
        config: Some(HaConfig {
            node_id: id.to_owned(),
            lease_duration_ms: LEASE,
            clock_skew_margin_ms: SKEW,
            min_plc_reachability_pct: 50,
            require_witness: false,
        }),
        ..HaSection::default()
    };
    Ok(Engine::new(&l, setup())?)
}

/// One pair node: its engine, whether it runs, and every record it sealed.
struct Node {
    engine: Engine,
    alive: bool,
    chain: Vec<WormRecord>,
}

/// Two engines on one virtual clock; `link` carries views both ways.
struct Harness {
    clock: VirtualClock,
    a: Node,
    b: Node,
    link: bool,
}

impl Harness {
    fn new() -> Result<Self, Box<dyn Error>> {
        let node = |e| Node {
            engine: e,
            alive: true,
            chain: Vec::new(),
        };
        Ok(Self {
            clock: VirtualClock::new(10_000),
            a: node(pair_engine("node-a", "node-b", 10)?),
            b: node(pair_engine("node-b", "node-a", 0)?),
            link: true,
        })
    }

    fn now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    fn view(&self, of_a: bool) -> Option<PeerView> {
        let node = if of_a { &self.a } else { &self.b };
        (self.link && node.alive).then(|| node.engine.ha_view())
    }

    /// Step both live nodes once with the other's current view, then advance the clock.
    fn round(&mut self, extra_a: Vec<EngineInput>, extra_b: Vec<EngineInput>) -> Steps {
        let now = self.clock.now_ms();
        let ts = self.now();
        let mut steps = Steps::default();
        if self.a.alive {
            let view = self.view(false);
            let mut inputs = vec![level(2.0, ts), EngineInput::HaPeer { view }];
            inputs.extend(extra_a);
            let out = self.a.engine.step(now, inputs);
            self.a.chain.extend(records(&out).into_iter().cloned());
            steps.a_writes = out.driver_writes;
            steps.a_replies = out.replies.into_iter().map(|r| r.result).collect();
        }
        if self.b.alive {
            let view = self.view(true);
            let mut inputs = vec![level(2.0, ts), EngineInput::HaPeer { view }];
            inputs.extend(extra_b);
            let out = self.b.engine.step(now, inputs);
            self.b.chain.extend(records(&out).into_iter().cloned());
            steps.b_writes = out.driver_writes;
            steps.b_replies = out.replies.into_iter().map(|r| r.result).collect();
        }
        self.clock.advance(TICK);
        steps
    }

    fn leaders(&self, now: i64) -> usize {
        [&self.a, &self.b]
            .iter()
            .filter(|n| n.alive && n.engine.ha().can_open_plc_write_socket(now))
            .count()
    }

    /// Run `rounds` rounds; while linked, at most one node may lead after each.
    fn run(&mut self, rounds: u32) -> TestResult {
        for _ in 0..rounds {
            self.round(vec![], vec![]);
            let now = self.now();
            if self.link && self.leaders(now) > 1 {
                return Err(format!("two leaders at {now}").into());
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Steps {
    a_writes: Vec<DriverWrite>,
    b_writes: Vec<DriverWrite>,
    a_replies: Vec<Result<(), EngineError>>,
    b_replies: Vec<Result<(), EngineError>>,
}

fn set_valve(id: u64) -> OperatorAction {
    OperatorAction::Operate {
        tag_id: VALVE,
        command_id: format!("c{id}"),
        value: TagValue::Float(1.0),
        reason: "SETPOINT".to_owned(),
    }
}

/// Role records of `chain`, checked to link from genesis without a gap.
fn role_records(chain: &[WormRecord]) -> Result<Vec<&WormRecord>, Box<dyn Error>> {
    let mut prev = GENESIS_PREV_HASH.to_owned();
    for (expected, r) in (0_u64..).zip(chain) {
        if r.sequence != expected || r.prev_hash != prev {
            return Err(format!("chain breaks at record {expected}").into());
        }
        prev.clone_from(&r.record_hash);
    }
    Ok(chain.iter().filter(|r| r.event_type == HA_ROLE).collect())
}

#[test]
fn one_leader_then_failover_after_lease_with_higher_term() -> TestResult {
    let mut h = Harness::new()?;
    h.run(30)?;
    assert_eq!(h.a.engine.ha().role(), HaRole::Active);
    assert_eq!(h.b.engine.ha().role(), HaRole::Standby);
    assert_eq!(h.b.engine.ha().term(), 2);

    let operator = session("op.amina")?;
    let steps = h.round(vec![], vec![op(&operator, 1, set_valve(1))]);
    assert!(steps.b_writes.is_empty());
    assert!(matches!(
        steps.b_replies.first(),
        Some(Err(EngineError::Core(CoreError::NotActiveLeader)))
    ));

    let last_lease =
        h.a.engine
            .ha()
            .lease_expires_at_ms()
            .ok_or("leader without lease")?;
    h.a.alive = false;
    let died = h.now();
    let mut promoted_at = None;
    for _ in 0..30 {
        h.round(vec![], vec![]);
        if promoted_at.is_none() && h.b.engine.ha().role() == HaRole::Active {
            promoted_at = Some(h.now());
        }
    }
    let promoted_at = promoted_at.ok_or("follower never took over")?;
    assert!(
        promoted_at >= last_lease.saturating_add(SKEW),
        "promoted early"
    );
    let bound = LEASE + SKEW + 3 * i64::try_from(TICK)?;
    assert!(
        promoted_at - died <= bound,
        "took {} ms",
        promoted_at - died
    );
    assert_eq!(h.b.engine.ha().term(), 3);

    let steps = h.round(vec![], vec![op(&operator, 2, set_valve(2))]);
    assert!(matches!(steps.b_replies.first(), Some(Ok(()))));
    assert_eq!(steps.b_writes.first().map(|w| w.fencing_term), Some(3));

    let roles = role_records(&h.b.chain)?;
    let promote = roles.last().ok_or("no role record on B")?;
    assert!(promote.payload.contains("\"kind\":\"promote\""));
    assert!(promote.payload.contains("\"from_role\":\"standby\""));
    assert!(promote.payload.contains("\"to_role\":\"active\""));
    assert!(promote.payload.contains("\"term\":3"));
    assert_eq!(role_records(&h.a.chain)?.len(), 1);
    Ok(())
}

#[test]
fn partitioned_ex_leader_is_fenced_by_plc_and_steps_down_on_heal() -> TestResult {
    let mut h = Harness::new()?;
    h.run(20)?;
    assert_eq!(h.a.engine.ha().role(), HaRole::Active);
    let operator = session("op.amina")?;

    h.link = false;
    let mut both = false;
    for _ in 0..20 {
        h.round(vec![], vec![]);
        both |= h.leaders(h.now()) == 2;
    }
    assert!(both, "partition should let B lead beside A");
    assert_eq!(h.b.engine.ha().term(), 3);

    // The PLC fence register keeps the highest term written: A's stale writes fail.
    let mut plc = FencingGuard::new();
    let steps = h.round(
        vec![op(&operator, 3, set_valve(3))],
        vec![op(&operator, 4, set_valve(4))],
    );
    assert!(matches!(steps.a_replies.first(), Some(Ok(()))));
    let b_write = steps.b_writes.first().ok_or("no write from B")?;
    let a_write = steps.a_writes.first().ok_or("no write from A")?;
    plc.validate_write(b_write.fencing_term)?;
    assert!(matches!(
        plc.validate_write(a_write.fencing_term),
        Err(CoreError::StaleFencingToken { .. })
    ));

    h.link = true;
    h.round(vec![], vec![]);
    assert_eq!(h.a.engine.ha().role(), HaRole::Fenced);
    assert_eq!(h.a.engine.ha().term(), 3);
    h.run(30)?;
    assert_eq!(h.a.engine.ha().role(), HaRole::Standby);
    assert_eq!(h.b.engine.ha().role(), HaRole::Active);
    let roles = role_records(&h.a.chain)?;
    for kind in ["promote", "fence", "clear_fence"] {
        let text = format!("\"kind\":\"{kind}\"");
        assert!(roles.iter().any(|r| r.payload.contains(&text)), "no {kind}");
    }
    Ok(())
}

#[test]
fn simultaneous_promotions_get_distinct_terms_and_the_fence_refuses_the_lower() -> TestResult {
    let mut h = Harness::new()?;
    h.link = false;
    h.run(20)?;
    let (term_a, term_b) = (h.a.engine.ha().term(), h.b.engine.ha().term());
    assert_eq!(h.leaders(h.now()), 2, "both isolated nodes lead");
    assert_eq!(
        (term_a % 2, term_b % 2),
        (0, 1),
        "terms come from disjoint slots"
    );
    assert_ne!(term_a, term_b);

    let operator = session("op.amina")?;
    let steps = h.round(
        vec![op(&operator, 5, set_valve(5))],
        vec![op(&operator, 6, set_valve(6))],
    );
    let a_term = steps
        .a_writes
        .first()
        .ok_or("no write from A")?
        .fencing_term;
    let b_term = steps
        .b_writes
        .first()
        .ok_or("no write from B")?
        .fencing_term;
    let (high, low) = (a_term.max(b_term), a_term.min(b_term));
    assert!(high > low);
    // In either arrival order the PLC keeps only the higher term once it has written.
    let mut plc = FencingGuard::new();
    plc.validate_write(low)?;
    plc.validate_write(high)?;
    assert!(plc.validate_write(low).is_err());
    let mut plc = FencingGuard::new();
    plc.validate_write(high)?;
    assert!(plc.validate_write(low).is_err());

    h.link = true;
    h.run(30)?;
    assert_eq!(h.leaders(h.now()), 1);
    let leader = if h.a.engine.ha().role() == HaRole::Active {
        &h.a
    } else {
        &h.b
    };
    assert_eq!(leader.engine.ha().term(), high);
    Ok(())
}

#[test]
fn startup_waits_for_the_outranking_peer() -> TestResult {
    let mut h = Harness::new()?;
    h.run(3)?;
    assert_eq!(h.b.engine.ha().role(), HaRole::Standby);
    assert_eq!(h.a.engine.ha().role(), HaRole::Active);
    Ok(())
}

#[test]
fn lone_node_waits_one_lease_before_leading() -> TestResult {
    let mut h = Harness::new()?;
    h.b.alive = false;
    let start = h.now();
    let mut led_at = None;
    for _ in 0..20 {
        h.round(vec![], vec![]);
        if led_at.is_none() && h.a.engine.ha().role() == HaRole::Active {
            led_at = Some(h.now());
        }
    }
    let led_at = led_at.ok_or("lone node never led")?;
    assert!(
        led_at - start >= LEASE + SKEW,
        "led after {} ms",
        led_at - start
    );
    Ok(())
}

#[test]
fn wrong_peer_and_standalone_inputs_are_refused() -> TestResult {
    let mut e = pair_engine("node-a", "node-b", 0)?;
    let mut view = pair_engine("node-c", "node-a", 0)?.ha_view();
    let out = e.step(
        1_000,
        vec![EngineInput::HaPeer {
            view: Some(view.clone()),
        }],
    );
    assert!(
        out.faults
            .iter()
            .any(|f| matches!(f, EngineError::WrongPeer { .. }))
    );
    "node-b".clone_into(&mut view.node_id);
    let out = e.step(1_100, vec![EngineInput::HaPeer { view: Some(view) }]);
    assert!(out.faults.is_empty(), "{:?}", out.faults);
    let mut standalone = Engine::new(&loaded("full")?, setup())?;
    let out = standalone.step(1_000, vec![EngineInput::HaPeer { view: None }]);
    assert!(
        out.faults
            .iter()
            .any(|f| matches!(f, EngineError::NotPaired))
    );
    Ok(())
}
